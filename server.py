"""
개인 사이트·서버용 MCP 서버 (mcp.kimsangpil.com). 읽기 전용 도구만 연다.

  [Agent] ─Bearer 키→ [이 서버] ─→ infra-api  /status · /sites   서버 상태, 도메인 응답 코드 (1분·5분마다 수집된 값)
                              ├→ sites.json (호스트 cron 이 10분마다 내보냄) 폴더↔컨테이너↔도메인 표
                              └→ Umami API  /api/websites/…      방문 통계

회사용 서버(mcp_v1, mcp.idisman.co.kr)와 일부러 나눴다. 키를 나눠 주는 대상이 다르고,
서버 상태·방문 통계는 회사 자료보다 개인적인 정보라 같은 도구 목록에 섞이면 안 된다.
이 서버는 아무것도 바꾸지 않는다(재시작·삭제 같은 도구 없음).

실행(로컬):  uv run --env-file .env server.py
"""

from __future__ import annotations

import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

import oauth

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://mcp.kimsangpil.com")
PORT = int(os.environ.get("PORT", "8195"))
INFRA_API_URL = os.environ.get("INFRA_API_URL", "http://infra-api:8130")
SITES_JSON = Path(os.environ.get("SITES_JSON", "/data/export/sites.json"))
UMAMI_URL = os.environ.get("UMAMI_URL", "http://umami:3000")
UMAMI_USERNAME = os.environ.get("UMAMI_USERNAME", "")
UMAMI_PASSWORD = os.environ.get("UMAMI_PASSWORD", "")

OAUTH_PROVIDER = oauth.KeyLoginOAuthProvider(BASE_DIR / "clients.toml", BASE_DIR / "state" / "oauth.json", PUBLIC_URL)

mcp = MCPServer(
    name="my-sites",
    instructions=(
        "김상필 개인 서버(맥 미니 한 대)와 그 위의 사이트들을 살펴보는 읽기 전용 도구입니다. "
        "서버 전체 상태는 server_status, 도메인별 응답 이상은 site_health, "
        "도메인·폴더·컨테이너·포트를 서로 찾을 때는 find_site, 방문 통계는 site_stats, "
        "내 프로젝트 개발 문서·코드(공부용)는 search_dev_docs → read_dev_doc 을 쓰세요. "
        "값은 주기적으로 수집된 것이라 결과의 수집 시각(collected_at·checked_at·generated_at)을 함께 알려 주세요."
    ),
    # OAuth 로그인(oauth.py, mcp_v1 과 같은 코드): ChatGPT 는 "연결" → /login 에 기존 키(mine_…)를 넣는다.
    # API 키 헤더(claude.ai·Claude Code)와 OAuth 토큰을 provider.load_access_token 한 곳에서 확인한다.
    auth_server_provider=OAUTH_PROVIDER,
    auth=AuthSettings(
        issuer_url=PUBLIC_URL,
        resource_server_url=PUBLIC_URL + "/mcp",  # 401 에 이 주소의 메타데이터 위치가 실려 로그인 경로를 찾게 한다
        validate_token_resource=False,
        client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=oauth.SCOPES, default_scopes=oauth.SCOPES),
    ),
)


async def _get_json(url: str, **kwargs) -> dict | list:
    try:
        async with httpx.AsyncClient(timeout=20) as http:
            r = await http.get(url, **kwargs)
    except httpx.HTTPError as exc:
        raise ToolError(f"내부 서비스에 연결할 수 없습니다: {exc.__class__.__name__}")
    if r.status_code != 200:
        raise ToolError(f"내부 서비스 오류 (HTTP {r.status_code})")
    return r.json()


async def _infra(path: str) -> dict:
    # infra-api 의 ALLOWED_HOSTS 에는 컨테이너 이름(infra-api)이 없다. Host 를 localhost 로 보내면
    # infra-api 설정을 고치지 않고 내부망에서 부를 수 있다. (밖에서는 Cloudflare Access 로 막혀 있다)
    return await _get_json(f"{INFRA_API_URL}{path}", headers={"Host": "localhost"})


@mcp.tool()
async def server_status() -> dict:
    """맥 미니 서버의 지금 상태를 봅니다. (infra-api 가 1분마다 모은 값)

    메모리 여유 %, 스왑, 부하, 가동 시간, 메모리를 많이 쓰는 프로세스 상위 5개,
    Ollama 에 올라가 있는 모델, 멈춰 있는 컨테이너, 현재 경보, 최근 24시간 guard 기록(최근 10줄)을 돌려줍니다.
    "서버 괜찮아?", "왜 느려?", "멈춘 컨테이너 있어?" 같은 질문에 씁니다.
    """
    d = await _infra("/status")
    # 설명용 긴 필드(guard_legend 등)는 빼고, 판단에 필요한 것만 넘긴다. 에이전트가 읽을 양을 줄이려는 것.
    return {
        "collected_at": d.get("collected_at"),
        "age_sec": d.get("age_sec"),
        "mem_free_pct": d.get("mem_free_pct"),
        "swap_used_mb": d.get("swap_used_mb"),
        "swap_total_mb": d.get("swap_total_mb"),
        "load1": d.get("load1"),
        "uptime_days": d.get("uptime_days"),
        "top_procs": (d.get("top_procs") or [])[:5],
        "ollama_models": d.get("ollama_models"),
        "containers_total": d.get("containers_total"),
        "containers_not_running": d.get("containers_not_running"),
        "alerts": [{k: a.get(k) for k in ("key", "message", "since")} for a in d.get("alerts") or []],
        "guard_events_24h": (d.get("guard_events_24h") or [])[-10:],
    }


@mcp.tool()
async def site_health(only_failing: bool = True) -> dict:
    """모든 도메인의 응답 코드를 봅니다. (infra-api 가 5분마다 nginx 를 거쳐 점검한 값)

    기본은 문제 있는 도메인만 돌려줍니다(200~399·401·403 이 아닌 것). 전체를 보려면 only_failing=false.
    "500 나는 사이트 있어?", "OO 사이트 살아 있어?" 같은 질문에 씁니다.
    원인을 찾을 때는 find_site 로 그 도메인의 컨테이너·폴더를 확인하세요.

    Args:
        only_failing: true 면 문제 있는 도메인만, false 면 전체.
    """
    d = await _infra("/sites")
    sites = d.get("sites") or []
    return {
        "checked_at": d.get("checked_at"),
        "total": d.get("total"),
        "failing": d.get("failing"),
        "sites": [s for s in sites if not s.get("ok")] if only_failing else sites,
    }


@mcp.tool()
async def find_site(keyword: str = "") -> dict:
    """도메인·폴더·컨테이너·포트·nginx 설정 이름을 서로 찾습니다. (호스트가 10분마다 내보낸 표)

    폴더명·컨테이너명·도메인이 서로 다른 옛 사이트가 많습니다(예: 2026_new_portfolio → portfolio2026_web → kimsangpilcom).
    keyword 는 그중 아무 일부나 넣으면 됩니다(예: "todo", "8055", "funfunhae"). 비우면 전체 표.
    status 가 running 이 아니면 멈춘 컨테이너입니다.

    Args:
        keyword: 찾을 말. 대소문자 구분 없음.
    """
    try:
        d = json.loads(SITES_JSON.read_text())
    except (OSError, ValueError):
        raise ToolError("사이트 표 파일을 읽을 수 없습니다 (호스트 cron 내보내기 확인 필요).")
    rows = d.get("rows", [])
    q = keyword.strip().lower()
    if q:
        rows = [r for r in rows if any(q in str(v).lower() for v in r.values())]
    return {"generated_at": d.get("generated_at"), "count": len(rows), "rows": rows}


# ---------------------------------------------------------------- Umami
_umami_token: str | None = None


async def _umami(path: str, params: dict | None = None) -> dict | list:
    """Umami API 호출. 토큰은 메모리에 들고 있다가 401 이면 한 번 다시 로그인한다."""
    global _umami_token
    if not (UMAMI_USERNAME and UMAMI_PASSWORD):
        raise ToolError("Umami 계정 설정이 없습니다 (.env).")
    for attempt in (1, 2):
        if _umami_token is None:
            async with httpx.AsyncClient(timeout=15) as http:
                r = await http.post(f"{UMAMI_URL}/api/auth/login",
                                    json={"username": UMAMI_USERNAME, "password": UMAMI_PASSWORD})
            if r.status_code != 200:
                raise ToolError(f"Umami 로그인 실패 (HTTP {r.status_code})")
            _umami_token = r.json()["token"]
        async with httpx.AsyncClient(timeout=20) as http:
            r = await http.get(f"{UMAMI_URL}{path}", params=params,
                               headers={"Authorization": f"Bearer {_umami_token}"})
        if r.status_code == 401 and attempt == 1:
            _umami_token = None  # 토큰 만료 → 다시 로그인
            continue
        if r.status_code != 200:
            raise ToolError(f"Umami 오류 (HTTP {r.status_code})")
        return r.json()


def _period(days: int) -> dict:
    now = int(time.time() * 1000)
    return {"startAt": now - days * 86_400_000, "endAt": now}


@mcp.tool()
async def site_stats(site: str = "", days: int = 7) -> dict:
    """사이트 방문 통계를 봅니다. (Umami)

    site 를 주면 그 사이트의 페이지뷰·방문자·방문·이탈과 많이 본 페이지 10개를,
    비우면 전체 사이트를 페이지뷰 순으로 돌려줍니다. 각 숫자 옆 prev 는 바로 앞 같은 기간 값이라
    "지난주보다 늘었나" 를 바로 비교할 수 있습니다.

    Args:
        site: 도메인 일부 (예: "techblog", "funfunhae"). 여러 개 걸리면 후보 목록을 돌려줍니다.
        days: 최근 며칠 (1~90).
    """
    days = max(1, min(days, 90))
    sites = (await _umami("/api/websites", {"pageSize": 200})).get("data", [])
    p = _period(days)

    def _pack(st: dict) -> dict:
        prev = st.get("comparison") or {}
        return {k: {"now": st.get(k), "prev": prev.get(k)} for k in ("pageviews", "visitors", "visits", "bounces")}

    if site.strip():
        hit = [w for w in sites if site.strip().lower() in w["domain"].lower()]
        if not hit:
            raise ToolError(f"'{site}' 가 들어간 사이트가 Umami 에 없습니다.")
        if len(hit) > 1:
            return {"candidates": [w["domain"] for w in hit], "note": "여러 사이트가 걸렸습니다. 더 정확히 지정하세요."}
        w = hit[0]
        st = await _umami(f"/api/websites/{w['id']}/stats", p)
        top = await _umami(f"/api/websites/{w['id']}/metrics", {**p, "type": "path", "limit": 10})
        return {"site": w["domain"], "days": days, **_pack(st), "top_pages": [{"path": t["x"], "views": t["y"]} for t in top]}

    rows = []
    for w in sites:
        st = await _umami(f"/api/websites/{w['id']}/stats", p)
        rows.append({"site": w["domain"], **_pack(st)})
    rows.sort(key=lambda r: r["pageviews"]["now"] or 0, reverse=True)
    return {"days": days, "sites": rows}


# ---------------------------------------------------------------- 공부용 개발 문서
# 호스트 cron(tools/devdocs_export.py)이 허용 목록의 .md 만, 내부 IP·비밀 값을 가린 사본으로 내보낸 폴더를 읽는다.
# 원본 저장소는 컨테이너에 들어오지 않는다.
DEVDOCS = Path(os.environ.get("DEVDOCS_DIR", "/data/export/devdocs"))


def _doc_files(project: str = "") -> list[Path]:
    base = DEVDOCS / project if project else DEVDOCS
    if not base.is_dir():
        raise ToolError(f"'{project}' 문서가 없습니다. 있는 프로젝트: {', '.join(p.name for p in DEVDOCS.iterdir() if p.is_dir())}")
    return sorted(p for p in base.rglob("*") if p.suffix in (".md", ".py") and p.is_file())


def _title(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.startswith("#"):
            return line.lstrip("#").strip()
    return fallback


@mcp.tool()
async def search_dev_docs(query: str = "", project: str = "", limit: int = 8) -> dict:
    """내 프로젝트의 개발 문서(.md)와 코드(.py)에서 찾습니다. 공부용입니다.

    프로젝트: wvp(웹 영상관제, 문서+코드), ivms-knowledge(장비 호환·프로토콜·실측 기록), ax-era(사내 문서 RAG),
    rag-g2(매뉴얼 페이지 그림 검색), mcp-idis(회사용 MCP 서버), mcp-personal(이 서버), infra-api(서버 상태 모니터).
    "왜 이렇게 했나" 는 문서(README·docs 의 '배울 점')에, "어떻게 동작하나" 는 코드에 있습니다.
    검색어의 단어가 많이 나오는 문서 순으로, 문서 경로·제목과 단어가 나온 줄(줄 번호 포함)을 돌려줍니다.
    전체 내용은 read_dev_doc(path) 로 읽으세요. query 를 비우면 그 프로젝트의 문서 목록을 돌려줍니다.
    문서 안의 내부 IP 는 [내부IP], 비밀번호 형태의 값은 [가림] 으로 가려져 있습니다.

    Args:
        query: 찾을 단어들 (예: "DirectIP 로그인", "FEN 홀펀칭", "def search exposure"). 띄어쓰기로 나눠 각각 찾습니다.
        project: 프로젝트 이름으로 좁히기 (비우면 전체).
        limit: 받을 문서 수 (1~20).
    """
    files = _doc_files(project.strip())
    if not query.strip():
        return {"count": len(files), "docs": [str(f.relative_to(DEVDOCS)) for f in files]}
    terms = [t.lower() for t in query.split() if t.strip()]
    hits = []
    for f in files:
        text = f.read_text(errors="replace")
        low = text.lower()
        rel = str(f.relative_to(DEVDOCS))
        # 점수 = 본문에 나온 횟수 + 경로·제목에 나오면 가산. 단어가 하나도 없으면 제외.
        score = sum(low.count(t) for t in terms) + 5 * sum(t in rel.lower() for t in terms)
        if not any(t in low or t in rel.lower() for t in terms):
            continue
        lines = [(i, ln.strip()) for i, ln in enumerate(text.splitlines(), 1) if any(t in ln.lower() for t in terms)]
        hits.append({"path": rel, "title": _title(text, f.name), "score": score,
                     "matches": [{"line": i, "text": ln[:200]} for i, ln in lines[:4]]})
    hits.sort(key=lambda h: h["score"], reverse=True)
    return {"query": query, "count": len(hits), "results": hits[: max(1, min(limit, 20))]}


@mcp.tool()
async def read_dev_doc(path: str, start_line: int = 1, max_lines: int = 300) -> dict:
    """search_dev_docs 가 돌려준 path 의 문서를 읽습니다. 길면 나눠 읽습니다(next_start_line 이 있으면 이어서 읽기).

    Args:
        path: 문서·코드 경로 (예: "wvp/docs/architecture.md", "ax-era/knowledge/services/retrieval.py").
        start_line: 몇째 줄부터 (1부터).
        max_lines: 한 번에 읽을 줄 수 (1~500).
    """
    f = (DEVDOCS / path).resolve()
    # 경로에 "../" 를 넣어 사본 폴더 밖을 읽으려는 것을 막는다.
    if not f.is_relative_to(DEVDOCS.resolve()) or f.suffix not in (".md", ".py") or not f.is_file():
        raise ToolError("그런 문서가 없습니다. search_dev_docs 로 경로를 확인하세요.")
    lines = f.read_text(errors="replace").splitlines()
    s = max(1, start_line)
    e = min(len(lines), s - 1 + max(1, min(max_lines, 500)))
    return {"path": path, "total_lines": len(lines), "start_line": s, "end_line": e,
            "next_start_line": e + 1 if e < len(lines) else None, "text": "\n".join(lines[s - 1: e])}


# ---------------------------------------------------------------- FastAPI 틀 (mcp_v1 과 같은 구조)
mcp_app = mcp.streamable_http_app(
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        allowed_hosts=["mcp.kimsangpil.com", "localhost:*", "127.0.0.1:*"],
        allowed_origins=["https://mcp.kimsangpil.com", "http://localhost:*", "http://127.0.0.1:*"],
    ),
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # ⚠️ 마운트된 하위 앱의 lifespan 은 실행되지 않는다. 빠뜨리면 /mcp 가
    # "Task group is not initialized. Make sure to use run()." 로 전부 실패한다.
    async with mcp.session_manager.run():
        yield


app = FastAPI(title="my-sites MCP", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/")
async def root() -> dict:
    """infra-api 점검이 "/" 를 찌른다. 없으면 404 로 '실패' 경보가 뜬다(mcp_v1 에서 겪음)."""
    return {"service": "my-sites MCP", "mcp": "/mcp"}


@app.get("/healthz")
async def healthz() -> dict:
    return {"ok": True}


oauth.register_login(app, OAUTH_PROVIDER, service="내 서버·사이트", key_hint="mine_")
oauth.register_metadata(app, mcp)  # CIMD 지원 표시를 더한 OAuth 메타데이터(SDK 경로를 가림)
oauth.register_jwt_check(app, OAUTH_PROVIDER, PUBLIC_URL)  # ChatGPT 의 private_key_jwt 서명 확인(/token 앞)

app.mount("/", mcp_app)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT)
