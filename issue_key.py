"""
API 키 발급·목록·삭제.

  uv run issue_key.py add  <이름> read   # 키를 만들고 원문을 한 번만 출력
  uv run issue_key.py list
  uv run issue_key.py remove <이름>             # 그 사용처만 끊는다

이름은 "누구에게 준 키인가" 다 (예: blog-writer, kim-chatbot). 사용처마다 따로 발급해야
한 곳에서 키가 새도 그 키만 지우면 된다. 서버는 매 요청 파일을 다시 읽으므로 재시작은 필요 없다.
"""

import secrets
import sys
import tomllib
from pathlib import Path

from auth import ALLOWED_MODES, hash_key

PATH = Path(__file__).resolve().parent / "clients.toml"


def load() -> dict:
    return tomllib.loads(PATH.read_text()).get("clients", {}) if PATH.exists() else {}


def save(clients: dict) -> None:
    lines = [f'[clients."{n}"]\nkey_sha256 = "{c["key_sha256"]}"\nmode = "{c["mode"]}"\n' for n, c in clients.items()]
    PATH.write_text("\n".join(lines))
    PATH.chmod(0o600)  # 나만 읽게


def main(args: list[str]) -> None:
    clients = load()
    match args:
        case ["add", name, mode] if mode in ALLOWED_MODES:
            if name in clients:
                sys.exit(f"이미 있는 이름입니다: {name}")
            # token_urlsafe(32): 256비트 난수. 추측으로 맞출 수 없는 길이다. "mine_" 은 어디서 쓰는 키인지 알아보기 쉽게.
            key = "mine_" + secrets.token_urlsafe(32)
            clients[name] = {"key_sha256": hash_key(key), "mode": mode}
            save(clients)
            print(f"{name} ({mode}) 키 — 지금 한 번만 보입니다. 상대에게 전달하세요:\n{key}")
        case ["list"]:
            for n, c in clients.items():
                print(f"{n}\t{c['mode']}")
        case ["remove", name] if name in clients:
            del clients[name]
            save(clients)
            print(f"삭제: {name}")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
