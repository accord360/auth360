FROM ghcr.io/astral-sh/uv:0.13.7 AS uv
FROM python:3.13-slim AS runtime
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY apps/examples/sales-genie/pyproject.toml ./apps/examples/sales-genie/pyproject.toml
RUN uv sync --frozen --no-dev --no-install-workspace
COPY apps/examples/sales-genie/src ./apps/examples/sales-genie/src
RUN uv sync --frozen --no-dev --no-editable && \
    useradd --uid 65532 --create-home genie && \
    mkdir -p /app/data && chown 65532:65532 /app/data && chmod 700 /app/data
USER 65532:65532
EXPOSE 3022
HEALTHCHECK --interval=5s --timeout=3s --retries=15 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3022/health/ready', timeout=2)"]
CMD ["python", "-m", "sales_genie"]
