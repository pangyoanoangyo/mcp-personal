#!/opt/homebrew/bin/python3
"""
공부용 개발 문서를 허용 목록대로 골라 복사한다 (호스트 cron 이 10분마다 실행).

  /opt/homebrew/bin/python3 ~/Develop/mcp-personal/tools/devdocs_export.py

왜 복사본인가: 저장소 폴더를 컨테이너에 통째로 마운트하면 setting.toml·패킷 캡처 같은 원본도 컨테이너 안에 들어간다.
도구에 경로 처리 버그가 하나만 있어도 그 파일이 읽힌다. 허용된 .md 만, 그것도 가린 사본만 넘기면 그런 일이 없다.

가리는 것 (나중에 키를 남에게 줄 때를 대비 — WVP 세션 권고)
  - 사설 IPv4 (10.x, 172.16~31.x, 192.168.x) → [내부IP]
  - password/passwd/pwd/token/secret/api_key = 값 → 값을 [가림]
표준 라이브러리만 쓴다(호스트 python 에 패키지 설치 없음).
"""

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


def mask(text: str) -> str:
    text = PRIVATE_IP.sub("[내부IP]", text)
    return SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[가림]", text)


def main() -> None:
    sources = tomllib.loads(CONFIG.read_text())["source"]
    tmp = OUT.with_name(OUT.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    n = 0
    for s in sources:
        root = Path(s["root"])
        files = sorted({p for pat in s["include"] for p in root.glob(pat) if p.is_file() and p.suffix == ".md"})
        for f in files:
            if f.name == "CLAUDE.md" or "/.git/" in str(f):
                continue
            dst = tmp / s["name"] / f.relative_to(root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(mask(f.read_text(errors="replace")))
            n += 1
    # 폴더째 바꿔치기: 읽는 쪽(컨테이너)이 반쯤 복사된 상태를 보지 않게. 부모(export)를 마운트하므로 바뀐 폴더가 바로 보인다.
    old = OUT.with_name(OUT.name + ".old")
    shutil.rmtree(old, ignore_errors=True)
    if OUT.exists():
        OUT.rename(old)
    tmp.rename(OUT)
    shutil.rmtree(old, ignore_errors=True)
    print(f"{n} files → {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
