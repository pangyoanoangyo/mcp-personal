#!/opt/homebrew/bin/python3
"""
공부용 개발 문서·코드를 허용 목록대로 골라 복사한다 (호스트 cron 이 10분마다 실행).

  /opt/homebrew/bin/python3 ~/Develop/mcp-personal/tools/devdocs_export.py

왜 복사본인가: 저장소 폴더를 컨테이너에 통째로 마운트하면 setting.toml·패킷 캡처 같은 원본도 컨테이너 안에 들어간다.
도구에 경로 처리 버그가 하나만 있어도 그 파일이 읽힌다. 허용된 .md 만, 그것도 가린 사본만 넘기면 그런 일이 없다.

가리는 것 (나중에 키를 남에게 줄 때를 대비 — WVP 세션 권고)
  - 사설 IPv4 (10.x, 172.16~31.x, 192.168.x) → [내부IP]
  - password/passwd/pwd/token/secret/api_key = 값 → 값을 [가림]
  - 각 프로젝트 .env·setting.toml 에 실제로 들어 있는 비밀 값이 문서·코드 어디에 나오든 → [가림]
    (패턴 추측이 아니라 실제 값과 대조. "-p비밀번호" 처럼 위 패턴에 안 걸리는 꼴도 잡는다)
표준 라이브러리만 쓴다(호스트 python 에 패키지 설치 없음).
"""

import fnmatch
import re
import shutil
import sys
import tomllib
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / "devdocs.toml"
OUT = Path("/Users/sangfeel/infra/export/devdocs")

# \b 를 쓰지 않는다: 파이썬은 한글도 '단어 글자' 로 봐서 "192.168.1.213의" 처럼 조사가 붙으면 경계가 없다고 판단해 놓친다.
# 대신 "앞뒤가 숫자·점이 아님" 으로 경계를 정한다.
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.]\d)")
SECRET = re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*)([\"']?)[^\s\"'`,;]{4,}")


SECRET_KEY_NAME = re.compile(r"(?i)(pass|secret|token|key)")
ALLOWED_SUFFIX = {".md", ".py"}


def harvest_secrets(root: Path, names: list[str]) -> set[str]:
    """.env(KEY=VALUE) 와 setting.toml 에서 이름에 PASS·SECRET·TOKEN·KEY 가 들어간 값을 모은다. 짧은 값(8자 미만)은 오탐이 많아 뺀다."""
    found: set[str] = set()
    for n in names:
        f = root / n
        if not f.is_file():
            continue
        if f.suffix == ".toml":
            def walk(d):
                for k, v in d.items():
                    if isinstance(v, dict):
                        walk(v)
                    elif isinstance(v, str) and SECRET_KEY_NAME.search(k):
                        found.add(v)
            walk(tomllib.loads(f.read_text()))
        else:
            for line in f.read_text(errors="replace").splitlines():
                k, sep, v = line.partition("=")
                if sep and SECRET_KEY_NAME.search(k):
                    found.add(v.strip().strip("\"'"))
    return {v for v in found if len(v) >= 8}


def mask(text: str, secrets: set[str]) -> str:
    for v in sorted(secrets, key=len, reverse=True):  # 긴 값부터: 한 값이 다른 값의 일부일 때 짧은 쪽이 먼저 바꾸면 긴 쪽이 안 잡힌다
        text = text.replace(v, "[가림]")
    text = PRIVATE_IP.sub("[내부IP]", text)
    return SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[가림]", text)


def main() -> None:
    cfg = tomllib.loads(CONFIG.read_text())
    sources, default_ex = cfg["source"], cfg.get("defaults", {}).get("exclude", [])
    # 모든 프로젝트의 비밀 값을 합쳐서 쓴다: 같은 DB 비밀번호가 다른 저장소 문서에 적혀 있을 수 있다.
    secrets = set().union(*(harvest_secrets(Path(s["root"]), s.get("secrets_from", [])) for s in sources))
    tmp = OUT.with_name(OUT.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    n = 0
    for s in sources:
        root = Path(s["root"])
        excl = default_ex + s.get("exclude", [])
        files = sorted({p for pat in s["include"] for p in root.glob(pat) if p.is_file() and p.suffix in ALLOWED_SUFFIX})
        for f in files:
            rel = f.relative_to(root).as_posix()
            if f.name == "CLAUDE.md" or any(fnmatch.fnmatch(rel, e) or fnmatch.fnmatch("/" + rel, e) for e in excl):
                continue
            dst = tmp / s["name"] / f.relative_to(root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(mask(f.read_text(errors="replace"), secrets))
            n += 1
    # 폴더째 바꿔치기: 읽는 쪽(컨테이너)이 반쯤 복사된 상태를 보지 않게. 부모(export)를 마운트하므로 바뀐 폴더가 바로 보인다.
    old = OUT.with_name(OUT.name + ".old")
    shutil.rmtree(old, ignore_errors=True)
    if OUT.exists():
        OUT.rename(old)
    tmp.rename(OUT)
    shutil.rmtree(old, ignore_errors=True)
    print(f"{n} files → {OUT} (가릴 비밀 값 {len(secrets)}개)", file=sys.stderr)


if __name__ == "__main__":
    main()
