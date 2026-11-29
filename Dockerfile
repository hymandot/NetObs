FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_NO_DEV=1
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-install-project --group build
COPY src ./src
RUN uv build --wheel --python /app/.venv/bin/python --no-build-isolation && uv sync --locked --no-install-project && uv pip install --python /app/.venv/bin/python --no-deps dist/*.whl

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS runtime
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETOBS_DATABASE=/var/lib/netobs/netobs.sqlite3
RUN groupadd --gid 10001 netobs && useradd --uid 10001 --gid netobs --no-create-home netobs && install -d -m 0700 -o netobs -g netobs /var/lib/netobs
COPY --from=builder /app/.venv /app/.venv
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["netobs"]
CMD ["serve", "--host", "0.0.0.0"]
