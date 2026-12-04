FROM python:3.12-slim
# uv 실행 파일만 복사. uv.lock 그대로 설치(--frozen) → 재빌드 때 의존성이 몰래 올라가지 않는다.
COPY --from=ghcr.io/astral-sh/uv:0.10.7 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY *.py ./
# clients.toml(키 해시)·.env(Umami 계정)는 이미지에 넣지 않고 compose 에서 마운트한다.
CMD ["/app/.venv/bin/python", "server.py"]
