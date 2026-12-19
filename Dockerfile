FROM python:3.13-slim AS base
COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never PATH=/app/.venv/bin:$PATH
COPY pyproject.toml uv.lock README.md .python-version ./
RUN uv sync --locked --no-dev --no-install-project

# Used by compose.test.yaml only.
FROM base AS test
RUN uv sync --locked --no-install-project
COPY . .
RUN uv sync --locked
CMD ["pytest", "-p", "no:cacheprovider"]

FROM base AS app
COPY manage.py ./
COPY fmon ./fmon
COPY docker ./docker
RUN uv sync --locked --no-dev && fmon collectstatic --noinput
# A fixed ID, so the key file on the host can be given to it.
RUN useradd --uid 10001 --create-home fmon && install -d -o fmon -g fmon /run/fmon
USER fmon
ENTRYPOINT ["sh", "/app/docker/entrypoint.sh"]
CMD ["web"]
