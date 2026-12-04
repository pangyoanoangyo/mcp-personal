"""
에이전트처럼 접속해 도구 목록을 받고 네 도구를 한 번씩 불러 보는 스크립트.

  uv run try_client.py <API키>
  MCP_URL=https://mcp.kimsangpil.com/mcp uv run try_client.py <API키>
"""

import asyncio
import json
import os
import sys

import httpx2  # MCP SDK 2.x 가 쓰는 HTTP 클라이언트
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

CALLS = [
    ("server_status", {}),
    ("site_health", {}),
    ("find_site", {"keyword": "todo"}),
    ("site_stats", {"site": "techblog", "days": 7}),
]


async def main(key: str) -> None:
    url = os.environ.get("MCP_URL", "http://localhost:8195/mcp")
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=60)
    async with Client(streamable_http_client(url, http_client=http)) as client:
        print("== 도구 목록")
        for t in (await client.list_tools()).tools:
            print(f"- {t.name}: {t.description.splitlines()[0]}")
        for name, args in CALLS:
            r = await client.call_tool(name, args)
            body = r.content[0].text
            print(f"\n== {name}({args})  is_error={r.is_error}")
            print(body if r.is_error else json.dumps(json.loads(body), ensure_ascii=False)[:700])


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1]))
