# Built from the repository's root, because the console uses the secubot package itself.
FROM node:24-slim AS frontend
WORKDIR /build
COPY console/frontend/package.json console/frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY console/frontend ./
RUN npm run build

FROM ghcr.io/astral-sh/uv:0.12.2 AS uv

FROM python:3.13-slim AS backend
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
WORKDIR /build/console
COPY console/pyproject.toml console/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-install-package secubot
COPY pyproject.toml README.md /build/
COPY src /build/src
COPY console/src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim
COPY --from=backend /opt/venv /opt/venv
COPY --from=frontend /build/dist /opt/frontend
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    CONSOLE_ENV=prod \
    CONSOLE_STATIC_DIR=/opt/frontend
USER 1000:1000
EXPOSE 8000
CMD ["secubot-console", "serve", "--host", "0.0.0.0"]
