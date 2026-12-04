"""
누가 이 MCP 서버를 부를 수 있는가 — API 키 확인.

키는 `clients.toml` 에 **해시(sha256)로만** 저장한다. 원문 키는 발급할 때 한 번만 보여 준다.
원문을 저장하면 이 파일 하나가 새는 순간 모든 키가 새고, 해시만 있으면 새도 쓸 수 없다.
(비밀번호를 해시로 저장하는 것과 같은 이유)

개인용 서버라 키마다 붙는 권한은 하나뿐이다(read: 읽기 도구만).
회사용 서버(mcp_v1)의 team/ext 같은 모드 구분은 여기엔 없다. 나중에 쓰기 도구를 더하면 그때 'write' 를 추가한다.
"""

from __future__ import annotations

import hashlib
import hmac
import tomllib
from pathlib import Path

from mcp.server.auth.provider import AccessToken

ALLOWED_MODES = ("read",)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def load_clients(path: Path) -> dict[str, dict]:
    """clients.toml → {이름: {"key_sha256":…, "mode":…}}. 잘못된 항목이 있으면 시작을 막는다."""
    if not path.exists():
        return {}
    clients = tomllib.loads(path.read_text()).get("clients", {})
    for name, c in clients.items():
        # 설정 실수(오타·hq)를 조용히 넘기면 그 키가 의도와 다른 권한으로 돈다. 그래서 바로 멈춘다.
        if c.get("mode") not in ALLOWED_MODES:
            raise ValueError(f"clients.toml [{name}] mode 는 {ALLOWED_MODES} 중 하나여야 합니다: {c.get('mode')!r}")
        if len(c.get("key_sha256", "")) != 64:
            raise ValueError(f"clients.toml [{name}] key_sha256 이 없습니다")
    return clients


class ApiKeyVerifier:
    """
    MCP SDK 의 TokenVerifier 규격을 따른다. 요청의 `Authorization: Bearer <키>` 를 SDK 가 꺼내
    verify_token() 에 넘기고, None 을 돌려주면 SDK 가 401 로 막는다.
    통과하면 AccessToken 이 요청 동안 보관돼 도구 안에서 get_access_token() 으로 꺼낼 수 있다.
    """

    def __init__(self, path: Path):
        self.path = path

    async def verify_token(self, token: str) -> AccessToken | None:
        digest = hash_key(token)
        # 매번 파일을 다시 읽는다 → 키를 추가·삭제해도 서버 재시작이 필요 없다. 파일이 작아 비용도 없다.
        for name, c in load_clients(self.path).items():
            # compare_digest: 문자열 비교에 걸리는 시간으로 정답을 추측하는 공격(timing attack)을 막는다.
            if hmac.compare_digest(digest, c["key_sha256"]):
                return AccessToken(token=token, client_id=name, scopes=[c["mode"]])
        return None
