"""
OAuth 로그인 — ChatGPT 처럼 "OAuth 만 되는" 클라이언트를 붙이기 위한 것.

  ChatGPT ─/register(DCR)→ ─/authorize→ 이 서버 /login (기존 API 키를 한 번 붙여 넣음)
          ←── redirect_uri?code=… ── ─/token→ access_token(1시간) + refresh_token

왜 "기존 키 붙여넣기" 인가:
- 새 비밀번호·메일 서버 없이, 이미 나눠 준 키(clients.toml)를 그대로 신분증으로 쓴다.
- OAuth 토큰은 "어느 키로 로그인했나(parent)" 를 기억한다. 토큰을 쓸 때마다 parent 를 clients.toml 에서
  다시 찾아 모드·만료·허용 도구를 그대로 적용한다. 그래서 `issue_key.py remove <이름>` (이 서버에 있으면) 하면 ChatGPT 연결도
  늦어도 1시간 안에(access 만료) 끊기고, 갱신도 거절된다. 사용 기록에도 그 키 이름으로 남는다.
- 토큰 원문은 저장하지 않는다. clients.toml 과 같은 이유로 sha256 해시만 state/oauth.json 에 둔다.

SDK(mcp 2.3)의 create_auth_routes 가 /.well-known/oauth-authorization-server, /authorize, /token, /register 를
만들어 준다. 여기서는 그 뒤에서 불리는 provider 와 /login 화면만 만든다.
흐름 용어: DCR = 클라이언트가 스스로 등록(/register), PKCE = 인가 코드를 가로채도 못 쓰게 하는 장치(SDK 가 검사).
CIMD = 등록 없이 client_id 자리에 "자기 소개 문서 URL" 을 주는 방식(MCP 2025-11 규격). ChatGPT 가 이걸 먼저 찾는다.
SDK 2.3 은 서버 쪽 CIMD 가 없어서 여기서 직접 한다: 메타데이터에 지원 표시 + get_client 에서 그 문서를 읽는다.
private_key_jwt = 클라이언트가 /token 에서 비밀번호 대신 "자기 비밀 키로 서명한 짧은 증명서(JWT)" 를 내는 방식.
ChatGPT 가 이걸 쓴다. SDK 는 이 방식을 몰라서 401 을 냈다 → register_jwt_check 가 /token 앞에서 서명을 확인한다.
"""

from __future__ import annotations

import fcntl
import html
import ipaddress
import json
import os
import secrets
import socket
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import anyio
import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from auth import ApiKeyVerifier, hash_key, load_clients


def expired(c: dict) -> bool:
    # 이 서버의 키에는 아직 만료일이 없다(mcp_v1 의 auth.expired 와 같은 규칙만 맞춰 둠). expires 가 생기면 그대로 동작한다.
    from datetime import date
    return "expires" in c and date.today() > date.fromisoformat(str(c["expires"]))

ACCESS_TTL = 3600            # access_token 1시간. 짧게 두면 키를 지웠을 때 빨리 끊긴다(갱신은 자동이라 사용자는 모름)
REFRESH_TTL = 90 * 86400     # refresh_token 90일. 이 안에 한 번이라도 쓰면 새로 받으니 사실상 계속 연결된다
PENDING_TTL = 600            # 로그인 화면을 열어 두는 시간
AUTH_CODE_TTL = 300          # 인가 코드 → 토큰 교환 시간
MAX_TRIES = 5                # 키를 틀릴 수 있는 횟수(로그인 요청 하나당)
# 서버가 밝히는 OAuth 범위(scope). ChatGPT 는 메타데이터에 scopes_supported 가 없으면 커넥터 생성을 거절한다.
# 실제 권한(사내용·외부용, 허용 도구)은 로그인에 쓴 키가 정하므로, 범위는 "이 MCP 를 쓴다" 하나로 충분하다.
SCOPES = ["mcp"]
CIMD_TTL = 3600              # 읽어 온 CIMD 문서를 다시 읽지 않고 쓰는 시간
CIMD_MAX_BYTES = 16384       # CIMD 문서 크기 상한. 소개 문서는 1KB 남짓이다
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def _public_https(url: str) -> bool:
    """CIMD 문서 주소로 받아도 되는가: https 이고, 이름이 공인 IP 로만 풀려야 한다.

    남이 준 URL 을 서버가 대신 읽으러 가는 기능이라, 'https://내부주소/…' 를 주고 내부망을 두드리게 하는 공격(SSRF)을
    막는다. 사설·루프백·링크로컬 IP 로 풀리면 거절한다.
    """
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        return False
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    return all(ipaddress.ip_address(i[4][0]).is_global for i in infos)


class _Store:
    """state/oauth.json: {"clients": {client_id: 등록정보}, "access": {sha256: {...}}, "refresh": {sha256: {...}}}

    파일 하나에 잠금(flock)을 걸고 읽고 쓴다. 요청이 몇 개 안 되는 서버라 DB 까지는 필요 없다.
    """

    def __init__(self, path: Path):
        self.path = path

    def rw(self, fn):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        with open(self.path, "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                raw = f.read()
                data = json.loads(raw) if raw.strip() else {}
                for k in ("clients", "access", "refresh"):
                    data.setdefault(k, {})
                now = time.time()
                for k in ("access", "refresh"):  # 만료된 토큰은 읽을 때마다 치운다
                    data[k] = {h: v for h, v in data[k].items() if v["expires"] > now}
                out = fn(data)
                f.seek(0)
                f.truncate()
                f.write(json.dumps(data, ensure_ascii=False, indent=1))
                os.chmod(self.path, 0o600)
                return out
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


class KeyLoginOAuthProvider:
    """SDK 의 OAuthAuthorizationServerProvider 규격. 메서드 이름·인자는 SDK 가 정한 것이다."""

    def __init__(self, clients_path: Path, state_path: Path, public_url: str):
        self.clients_path = clients_path
        self.keys = ApiKeyVerifier(clients_path)
        self.store = _Store(state_path)
        self.public_url = public_url.rstrip("/")
        self.pending: dict[str, dict] = {}            # 로그인 요청 id → {client_id, params, expires, tries}
        self.codes: dict[str, AuthorizationCode] = {}  # 인가 코드는 5분짜리라 메모리에만 둔다
        self.cimd_cache: dict[str, tuple[float, OAuthClientInformationFull]] = {}
        self.cimd_jwks: dict[str, str | None] = {}      # CIMD client_id → 서명 확인용 jwks_uri (private_key_jwt 일 때만)
        self.jwk_clients: dict[str, jwt.PyJWKClient] = {}
        self.seen_jti: dict[str, float] = {}             # 이미 쓴 증명서 id → 만료 시각 (재사용 막기)

    def _gc(self) -> None:
        now = time.time()
        for k in [k for k, v in self.pending.items() if v["expires"] < now]:
            del self.pending[k]
        for k in [k for k, v in self.codes.items() if v.expires_at < now]:
            del self.codes[k]

    # ---- 클라이언트 등록 (DCR). 재시작해도 ChatGPT 연결이 유지되게 파일에 둔다.
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_id.startswith("https://"):
            return await self._cimd_client(client_id)
        raw = self.store.rw(lambda d: d["clients"].get(client_id))
        return OAuthClientInformationFull.model_validate(raw) if raw else None

    async def _cimd_client(self, url: str) -> OAuthClientInformationFull | None:
        """CIMD: client_id 가 URL 이면 그 주소의 JSON(이름·redirect_uris)을 읽어 클라이언트 정보로 쓴다.

        등록 단계가 없으니 /register 를 거치지 않는다. 문서 안의 client_id 가 주소와 같아야 한다(남의 문서 도용 방지).
        """
        hit = self.cimd_cache.get(url)
        if hit and hit[0] > time.time():
            return hit[1]
        if not _public_https(url):
            return None
        try:
            # follow_redirects=False: 다른 주소로 넘겨서 위 검사를 우회하지 못하게 한다.
            async with httpx.AsyncClient(timeout=5, follow_redirects=False) as http:
                async with http.stream("GET", url, headers={"Accept": "application/json"}) as r:
                    if r.status_code != 200:
                        return None
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > CIMD_MAX_BYTES:
                            return None
            doc = json.loads(body)
            if not isinstance(doc, dict) or doc.get("client_id") != url or not doc.get("redirect_uris"):
                return None
            doc["scope"] = " ".join(SCOPES)  # 문서에 범위가 없으면 SDK 가 인가 때 범위 요청을 거절한다
            doc.pop("client_secret", None)
            method = doc.get("token_endpoint_auth_method", "none")
            jwks_uri = None
            if method == "private_key_jwt":
                # 서명 확인용 공개 키 주소. client_id 와 같은 호스트여야 한다(남의 키로 서명을 통과시키지 못하게).
                jwks_uri = doc.get("jwks_uri", "")
                if urlparse(jwks_uri).hostname != urlparse(url).hostname or not _public_https(jwks_uri):
                    return None
            elif method != "none":
                return None  # 비밀값 방식은 CIMD 에서 쓸 수 없다(비밀값을 미리 나눈 적이 없으니까)
            # SDK 의 /token 검사는 private_key_jwt 를 몰라서, SDK 에는 "none" 으로 보이고 서명 확인은 register_jwt_check 가 한다.
            doc["token_endpoint_auth_method"] = "none"
            client = OAuthClientInformationFull.model_validate(doc)
        except (httpx.HTTPError, ValueError):
            return None
        self.cimd_cache[url] = (time.time() + CIMD_TTL, client)
        self.cimd_jwks[url] = jwks_uri
        return client

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        info = client_info.model_dump(mode="json", exclude_none=True)
        self.store.rw(lambda d: d["clients"].__setitem__(client_info.client_id, info))

    # ---- 인가: 우리 로그인 화면으로 보낸다
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._gc()
        req = secrets.token_urlsafe(24)
        self.pending[req] = {"client_id": client.client_id, "params": params, "expires": time.time() + PENDING_TTL, "tries": 0}
        return f"{self.public_url}/login?req={req}"

    def complete(self, req: str, parent: str) -> str:
        """키가 맞은 뒤: 인가 코드를 만들어 클라이언트의 redirect_uri 로 돌려보낼 주소를 만든다."""
        p = self.pending.pop(req)
        params: AuthorizationParams = p["params"]
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code, scopes=params.scopes or [], expires_at=time.time() + AUTH_CODE_TTL, client_id=p["client_id"],
            code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly, resource=params.resource,
            subject=parent,
        )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    # ---- 토큰 발급·갱신
    def _parent_ok(self, parent: str) -> dict | None:
        c = load_clients(self.clients_path).get(parent)
        return c if c and not expired(c) else None

    def _issue(self, parent: str, client_id: str, scopes: list[str]) -> OAuthToken:
        if not self._parent_ok(parent):
            raise TokenError("invalid_grant", "로그인에 쓴 키가 삭제됐거나 만료됐습니다. 다시 연결하세요.")
        access, refresh = "oa_" + secrets.token_urlsafe(32), "or_" + secrets.token_urlsafe(32)
        now = time.time()

        def put(d):
            d["access"][hash_key(access)] = {"parent": parent, "client_id": client_id, "expires": now + ACCESS_TTL}
            d["refresh"][hash_key(refresh)] = {"parent": parent, "client_id": client_id, "scopes": scopes,
                                               "expires": now + REFRESH_TTL}
        self.store.rw(put)
        return OAuthToken(access_token=access, expires_in=ACCESS_TTL, refresh_token=refresh, scope=" ".join(scopes) or None)

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
        self._gc()
        c = self.codes.get(authorization_code)
        return c if c and c.client_id == client.client_id else None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        self.codes.pop(authorization_code.code, None)  # 인가 코드는 한 번만 쓴다
        return self._issue(authorization_code.subject, client.client_id, authorization_code.scopes)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        r = self.store.rw(lambda d: d["refresh"].get(hash_key(refresh_token)))
        if not r or r["client_id"] != client.client_id:
            return None
        return RefreshToken(token=refresh_token, client_id=r["client_id"], scopes=r["scopes"],
                            expires_at=int(r["expires"]), subject=r["parent"])

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        # 회전(rotation): 쓴 refresh_token 은 버리고 새로 준다. 새어 나간 토큰을 오래 못 쓰게 하는 표준 방식.
        self.store.rw(lambda d: d["refresh"].pop(hash_key(refresh_token.token), None))
        return self._issue(refresh_token.subject, client.client_id, scopes or refresh_token.scopes)

    # ---- 요청마다 토큰 확인. API 키(Claude Code·claude.ai 헤더 방식)와 OAuth 토큰을 둘 다 받는다.
    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token.startswith("oa_"):
            return await self.keys.verify_token(token)
        a = self.store.rw(lambda d: d["access"].get(hash_key(token)))
        if not a:
            return None
        c = self._parent_ok(a["parent"])
        if not c:
            return None  # 부모 키를 지웠거나 만료 → 바로 401
        # client_id 를 부모 키 이름으로 두면 사용 기록·도구 제한이 API 키와 똑같이 돈다.
        return AccessToken(token=token, client_id=a["parent"], scopes=[c["mode"]], expires_at=int(a["expires"]),
                           claims={"tools": c.get("tools"), "via": "oauth"})

    async def revoke_token(self, token) -> None:
        section = "refresh" if isinstance(token, RefreshToken) else "access"
        self.store.rw(lambda d: d[section].pop(hash_key(token.token), None))


# ---------------------------------------------------------------- /login 화면

_CSS = """:root{--bg:#f8f8f8;--card:#fff;--ink:#111;--ink-2:#555;--line:#e5e7eb;--night:#031118;--teal:#007f88;--err:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#0b1014;--card:#131a20;--ink:#e8eaee;--ink-2:#9aa1ad;--line:#26303a;--teal:#46c9cf;--err:#f97066}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.6 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;word-break:keep-all}
main{max-width:440px;margin:0 auto;padding:56px 16px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 6px}p{margin:0 0 14px;color:var(--ink-2)}label{display:block;font-weight:600;margin:16px 0 8px}
input{width:100%;padding:12px 14px;border:1px solid var(--line);border-radius:8px;font:inherit;background:transparent;color:var(--ink)}
input:focus{outline:0;border-color:var(--teal)}button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:8px;
background:var(--teal);color:#fff;font:inherit;font-weight:600;cursor:pointer}.err{color:var(--err);font-size:15px}
.sub{font-size:14px}"""


def _page(service: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="robots" content="noindex"><title>{html.escape(service)} 연결</title><style>{_CSS}</style></head>'
        f'<body><main><div class="card">{body}</div></main></body></html>', status_code=status)


def register_jwt_check(app: FastAPI, provider: KeyLoginOAuthProvider, issuer: str) -> None:
    """POST /token 앞에서 private_key_jwt 증명서를 확인한다 (RFC 7523).

    CIMD 문서가 private_key_jwt 라고 밝힌 클라이언트는 반드시 client_assertion 을 내야 하고,
    그 JWT 는 ① 문서의 jwks_uri 공개 키로 서명이 맞고 ② iss=sub=client_id ③ aud 가 우리 /token 또는 issuer
    ④ 만료 전 ⑤ 처음 보는 jti 여야 한다. 하나라도 틀리면 여기서 401 로 끝내고 SDK 까지 보내지 않는다.
    """
    token_url = issuer.rstrip("/") + "/token"

    def deny(msg: str) -> JSONResponse:
        return JSONResponse({"error": "invalid_client", "error_description": msg}, status_code=401)

    @app.middleware("http")
    async def jwt_client_auth(request: Request, call_next):
        if request.method != "POST" or request.url.path != "/token":
            return await call_next(request)
        raw = await request.body()  # Starlette 가 읽은 본문을 다음 단계에도 다시 넘겨 준다
        form = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
        cid = form.get("client_id", "")
        if not cid.startswith("https://"):
            return await call_next(request)  # DCR 클라이언트는 SDK 가 검사한다
        client = await provider.get_client(cid)  # 문서를 읽어 cimd_jwks 를 채운다
        jwks_uri = provider.cimd_jwks.get(cid)
        if not client or not jwks_uri:
            return await call_next(request)  # 공개 클라이언트(none): PKCE 만으로 SDK 가 검사
        if form.get("client_assertion_type") != JWT_BEARER or not form.get("client_assertion"):
            return deny("client_assertion 이 필요합니다")
        try:
            jwk_client = provider.jwk_clients.setdefault(jwks_uri, jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600))
            # PyJWKClient 는 동기(urllib)라 스레드에서 돌린다. 공개 키는 1시간 캐시.
            key = await anyio.to_thread.run_sync(jwk_client.get_signing_key_from_jwt, form["client_assertion"])
            claims = jwt.decode(form["client_assertion"], key.key, algorithms=["RS256", "ES256", "PS256"],
                                audience=[token_url, issuer.rstrip("/"), issuer.rstrip("/") + "/"],
                                issuer=cid, options={"require": ["exp", "iss", "sub", "aud", "jti"]}, leeway=30)
        except Exception as exc:  # 서명·만료·대상 불일치, 키 주소 실패 등은 모두 같은 거절로
            return deny(f"client_assertion 확인 실패: {type(exc).__name__}")
        if claims.get("sub") != cid:
            return deny("client_assertion 의 sub 가 client_id 와 다릅니다")
        now = time.time()
        for j in [j for j, exp in provider.seen_jti.items() if exp < now]:
            del provider.seen_jti[j]
        jti = f"{cid}|{claims['jti']}"
        if jti in provider.seen_jti:
            return deny("이미 쓴 client_assertion 입니다")
        provider.seen_jti[jti] = float(claims["exp"]) + 60
        return await call_next(request)


def register_metadata(app: FastAPI, mcp) -> None:
    """/.well-known/oauth-authorization-server 를 SDK 것 대신 내보낸다: 내용은 같고 CIMD 지원 표시만 더한다.

    FastAPI 경로는 MCP 앱 마운트보다 먼저 찾으므로 이 경로가 SDK 의 같은 경로를 가린다.
    SDK 가 만드는 값을 그대로 쓰려고 build_metadata 를 다시 부른다(주소를 손으로 적으면 어긋나기 쉽다).
    """
    from mcp.server.auth.routes import build_metadata
    from mcp.server.auth.settings import RevocationOptions

    a = mcp.settings.auth
    meta = build_metadata(a.issuer_url, a.service_documentation_url, a.client_registration_options,
                          a.revocation_options or RevocationOptions())
    meta.client_id_metadata_document_supported = True
    # 공개 클라이언트(비밀값 없이 PKCE 만)도 받는다는 것을 밝힌다. CIMD·ChatGPT 가 이 방식이다.
    meta.token_endpoint_auth_methods_supported = ["none", "private_key_jwt", "client_secret_post", "client_secret_basic"]
    meta.token_endpoint_auth_signing_alg_values_supported = ["RS256", "ES256", "PS256"]
    body = meta.model_dump(mode="json", exclude_none=True)

    @app.get("/.well-known/oauth-authorization-server")
    async def oauth_metadata() -> JSONResponse:
        return JSONResponse(body, headers={"Cache-Control": "public, max-age=300"})

    # 보호 자원 메타데이터(401 이 가리키는 문서)에도 범위를 밝힌다. SDK 는 required_scopes 를 여기에 쓰는데,
    # required_scopes 를 켜면 API 키(범위 없음)가 막히므로 그 대신 이 경로를 직접 내보낸다.
    from mcp.shared.auth import ProtectedResourceMetadata

    prm = ProtectedResourceMetadata(resource=a.resource_server_url, authorization_servers=[a.issuer_url],
                                    scopes_supported=SCOPES).model_dump(mode="json", exclude_none=True)
    prm_path = "/.well-known/oauth-protected-resource" + (urlparse(str(a.resource_server_url)).path.rstrip("/") or "")

    @app.get(prm_path)
    async def protected_resource_metadata() -> JSONResponse:
        return JSONResponse(prm, headers={"Cache-Control": "public, max-age=300"})


def register_login(app: FastAPI, provider: KeyLoginOAuthProvider, service: str, key_hint: str) -> None:
    """/login 화면. service 는 화면 제목, key_hint 는 키 앞부분 안내(예: "idis_")."""

    def form(req: str, msg: str = "") -> str:
        box = f'<p class="err">{html.escape(msg)}</p>' if msg else ""
        return f"""<h1>{html.escape(service)} 연결</h1>
<p>발급받은 API 키(<code>{html.escape(key_hint)}…</code>)를 한 번 넣으면 연결됩니다. 키는 이 서버에 저장되지 않습니다.</p>{box}
<form method="post" action="/login">
<input type="hidden" name="req" value="{html.escape(req)}">
<label for="key">API 키</label>
<input id="key" name="key" type="password" required maxlength="200" autocomplete="off" autofocus>
<button type="submit">연결</button></form>
<p class="sub">키가 없으면 관리자에게 받으세요.</p>"""

    expired_page = f"""<h1>로그인 시간이 지났습니다</h1>
<p>ChatGPT·Claude 의 커넥터 화면으로 돌아가 <b>연결</b>을 다시 눌러 주세요.</p>"""

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(req: str = "") -> HTMLResponse:
        provider._gc()
        if req not in provider.pending:
            return _page(service, expired_page, 400)
        return _page(service, form(req))

    @app.post("/login")
    async def login_submit(request: Request):
        # 폼 본문을 직접 읽는다(python-multipart 의존성을 늘리지 않으려고). 2KB 넘는 건 잘라 버린다.
        raw = (await request.body())[:2048].decode("utf-8", "replace")
        f = {k: v[0] for k, v in parse_qs(raw).items()}
        req = f.get("req", "")
        provider._gc()
        p = provider.pending.get(req)
        if not p:
            return _page(service, expired_page, 400)
        tok = await provider.keys.verify_token(f.get("key", "").strip())
        if not tok:
            p["tries"] += 1
            if p["tries"] >= MAX_TRIES:  # 키를 마구 넣어 보는 것을 막는다. 이 로그인 요청은 버린다.
                provider.pending.pop(req, None)
                return _page(service, expired_page, 400)
            return _page(service, form(req, f"키가 맞지 않거나 만료됐습니다. ({MAX_TRIES - p['tries']}번 남음)"), 400)
        return RedirectResponse(provider.complete(req, tok.client_id), status_code=302)
