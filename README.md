# mcp-personal — 개인 사이트·서버용 MCP 서버

`mcp.kimsangpil.com` · 컨테이너 `mcp-personal`(:8195) · nginx `infra/nginx/conf.d/mcp-personal.conf`

맥 미니 서버와 그 위의 사이트들을 에이전트(claude.ai, Claude Code)에서 살펴보는 **읽기 전용** 도구.
회사 자료용 MCP 서버(`mcp_v1`, mcp.idisman.co.kr)와 키·도메인·컨테이너를 일부러 나눴다.

```
[Agent] ─Bearer 키→ [mcp-personal] ─→ infra-api /status · /sites  (내부망, Host: localhost)
                                  ├→ /data/export/sites.json       (호스트 cron 이 10분마다 내보냄)
                                  └→ Umami API (http://umami:3000)
```

| 도구 | 출처 | 하는 일 |
|---|---|---|
| `server_status()` | infra-api `/status` (1분 주기) | 메모리·스왑·부하, 메모리 상위 프로세스, Ollama 모델, 멈춘 컨테이너, 경보, guard 기록 |
| `site_health(only_failing=true)` | infra-api `/sites` (5분 주기) | 도메인별 응답 코드. 기본은 문제 있는 것만 |
| `find_site(keyword)` | `infra/export/sites.json` (10분 주기) | 도메인↔폴더↔컨테이너↔포트↔conf |
| `site_stats(site, days=7)` | Umami | 사이트별 페이지뷰·방문자(직전 같은 기간과 비교), 많이 본 페이지. site 를 비우면 전체 순위 |

| `search_dev_docs(query, project, limit)` · `read_dev_doc(path, start_line, max_lines)` | `infra/export/devdocs/` (10분 주기) | 내 프로젝트 개발 문서·코드(공부용) 검색·읽기. wvp, ivms-knowledge, ax-era, rag-g2, mcp-idis, mcp-personal, infra-api (.md·.py 252개) |

재시작·삭제 같은 바꾸는 도구는 없다.

### 공부용 개발 문서 (search_dev_docs)

`devdocs.toml` 의 허용 목록에 있는 `.md` 만 `tools/devdocs_export.py`(호스트 cron 10분)가 사본으로 복사한다.
복사하면서 사설 IP → `[내부IP]`, `password/token/secret/api_key = 값` → `[가림]`,
각 프로젝트 `.env`·`setting.toml` 에 있는 **실제 비밀 값**이 어디에 나오든 → `[가림]` (패턴이 아니라 실제 값과 대조).
migrations·tests·.venv·staticfiles 는 뺀다. 원본 저장소는 컨테이너에 들어오지 않는다.
CLAUDE.md 는 넣지 않는다(DB 비밀번호 등). 프로젝트를 더하려면 `devdocs.toml` 에 `[[source]]` 를 추가하면 다음 주기에 반영된다.

배울 점: **정규식 `\b` 는 한글 조사 앞에서 경계를 못 찾는다.** 파이썬은 한글도 단어 글자라 `192.168.1.213의` 에서
숫자와 '의' 사이를 경계로 보지 않아 IP 를 놓쳤다. `(?<![\d.])…(?![\d.]\d)` 처럼 "앞뒤가 숫자·점이 아님" 으로 바꿨다.
확인: `grep -rnoE "(^|[^0-9.])192\.168\.[0-9]+\.[0-9]+" /Users/sangfeel/infra/export/devdocs | wc -l` → 0

## 파일

```
server.py      도구 4개 + FastAPI 틀(/, /healthz, /mcp)
auth.py        API 키 확인 (clients.toml 의 sha256 해시와 대조) — mcp_v1 에서 가져옴
oauth.py       OAuth 로그인 (ChatGPT 용. /login 에서 기존 키 mine_… 를 넣음) — mcp_v1 과 같은 코드
state/         OAuth 상태: 등록된 클라이언트, 토큰 해시 (gitignore)
issue_key.py   키 발급·목록·삭제 (권한은 read 하나)
try_client.py  에이전트처럼 접속해 네 도구를 한 번씩 불러 봄
```

호스트 쪽:
- `/Users/sangfeel/infra/sites --json` 출력 추가 (기존 표 출력은 그대로)
- crontab: `*/10 * * * *` 로 `infra/export/sites.json` 갱신 (tmp 에 쓰고 mv)

## 실행·배포

```bash
cp .env.example .env                          # Umami 계정 채우기
uv run issue_key.py add claude-ai read        # 키 발급 (원문은 한 번만 보임)
docker compose build && docker compose up -d
docker exec central-nginx nginx -s reload     # 컨테이너를 다시 만들면 IP 가 바뀌므로 reload 필수
uv run try_client.py <키>                      # 네 도구 확인
```

## ChatGPT 연결 (OAuth, 2026-12-14)

ChatGPT 커넥터는 헤더에 키를 넣는 칸이 없고 OAuth 만 된다.
1. ChatGPT 설정 → 앱·커넥터(개발자 모드) → 새 커넥터 → 주소 `https://mcp.kimsangpil.com/mcp`, 인증 **OAuth**
2. 연결을 누르면 이 서버의 로그인 화면이 열린다 → 키(`mine_…`)를 한 번 넣는다. 사용처별로 따로 발급하는 게 좋다
   (`uv run issue_key.py add chatgpt read`) — 그래야 ChatGPT 연결만 따로 끊을 수 있다.
3. 그 뒤로 ChatGPT 가 1시간짜리 토큰을 알아서 갱신한다. 로그인에 쓴 키를 지우면 연결도 바로 끊긴다.

CIMD(등록 없이 소개 문서 URL 로 붙는 방식)도 받는다.
원리와 흐름 설명은 mcp-server_v1 README 의 "배울 점 — OAuth" 에 있다(코드가 같다).

## 배울 점

**이미 있는 API 에 기댄다.** 서버 상태는 infra-api 가 1분마다 모으고 있었고, 방문 통계는 Umami 에 API 가 있었다.
MCP 서버가 직접 `docker ps` 를 하려면 컨테이너에 Docker 소켓을 줘야 하는데, 그건 사실상 서버 전체 제어 권한이다.
이미 모인 값을 읽기만 하니 그런 권한이 필요 없다.

**컨테이너에 파일 하나를 마운트하면 교체를 못 본다.** cron 은 새 파일을 쓰고 `mv` 로 바꿔치기한다(읽는 쪽이 반쯤 쓴 파일을
보지 않게). `mv` 는 새 파일(새 inode)로 바꾸는 것이라, 파일 하나만 바인드 마운트하면 컨테이너는 계속 옛 파일을 본다.
그래서 `infra/export` **폴더**를 마운트했다. 확인: `docker exec mcp-personal cat /data/export/sites.json | head -c 80`

**`Host` 헤더로 ALLOWED_HOSTS 를 맞춘다.** infra-api 의 ALLOWED_HOSTS 에는 컨테이너 이름이 없다. 내부망에서
`http://infra-api:8130` 을 부르면서 `Host: localhost` 를 보내면 infra-api 를 고치지 않고 통과한다.

**점검 도구가 찌르는 경로를 만들어 둔다.** infra-api 는 모든 도메인의 `/` 를 점검한다. mcp_v1 에 `/` 가 없어서
404 '실패' 경보가 계속 떴다. 그래서 이 서버엔 처음부터 `/` 를 두었다.

## 알아 둘 위험

- Umami 는 **관리자 계정**으로 부른다(포트폴리오와 같은 계정). 다른 권한으로는 남의 웹사이트 통계가 안 보여서다.
  코드는 읽기 API(GET) 만 부르지만, `.env` 가 새면 Umami 관리자 권한이 샌다. `.env` 는 600 권한, git·이미지에 넣지 않는다.
- 키를 가진 사람은 서버 상태·프로세스 목록·사이트 통계를 본다. 키는 본인용으로만 발급한다.
