# syntax=docker/dockerfile:1

ARG BUN_VERSION=1
ARG PYTHON_VERSION=3.15


FROM dhi.io/bun:${BUN_VERSION}-alpine-dev@sha256:322a3fc98ebbfe220a7398b935b9eaea235beb835480678841002c96a0ea58fb AS css-builder

WORKDIR /build
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY static/ static/
COPY templates/ templates/
RUN bun run build:css


FROM dhi.io/grype:0-alpine@sha256:7a577ef06974f2c4593cbd3bc804f27bd644d25215ae8ce7fc32a6b58d4f3367 AS grype


FROM dhi.io/python:${PYTHON_VERSION}-alpine-dev@sha256:c70949774c501bb61a1f9ca1e72051cf4161a227112ee64d4e2422ffbc23bbf9 AS base

ARG APP_USER=appuser
ARG UV_VERSION=~=0.13.0
ARG PIP_VERSION=~=26.2.0
# Build provenance (repository, commit, environment) baked into the image.
# CI (build.yml) passes these as build args; local builds fall back to
# "unknown". OCI labels (org.opencontainers.image.*) are managed by CI via
# docker/metadata-action, so only the runtime-facing env vars are set here.
ARG BUILD_GIT_SHA=unknown
ARG BUILD_DATE=unknown
ARG BUILD_SOURCE_URL=unknown
ARG BUILD_ENV=unknown
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/protos/generated \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:${PATH} \
    APP_USER=${APP_USER} \
    BUILD_GIT_SHA=${BUILD_GIT_SHA} \
    BUILD_DATE=${BUILD_DATE} \
    BUILD_SOURCE_URL=${BUILD_SOURCE_URL} \
    BUILD_ENV=${BUILD_ENV}
WORKDIR /app
RUN apk add --no-cache build-base \
    && addgroup -S ${APP_USER} \
    && adduser -S ${APP_USER} -G ${APP_USER} \
    && python3 -m pip install --no-cache-dir "pip${PIP_VERSION}" \
    && python3 -m pip install --no-cache-dir "uv${UV_VERSION}" \
    && uv venv /opt/venv


FROM base AS build

COPY requirements/remote.txt requirements/
RUN uv pip install --require-hashes --no-cache -r requirements/remote.txt
COPY alembic.ini ./
COPY migrations/ migrations/
COPY . /app/
RUN mkdir -p /app/protos/generated \
    && python3 -m grpc_tools.protoc -Iprotos --python_out=/app/protos/generated --grpc_python_out=/app/protos/generated protos/sbom.proto
COPY --from=css-builder /build/static/css/dist.css /app/static/css/dist.css
COPY --from=grype /usr/bin/grype /usr/local/bin/grype
RUN mkdir -p /home/${APP_USER}/.cache \
    && chown -R ${APP_USER}:${APP_USER} /app /home/${APP_USER}/.cache
EXPOSE 8000
ENTRYPOINT ["python3", "/app/entrypoint.py"]


# Hardened runtime: the DHI Python distroless-ish image (no shell, no package
# manager), running as its built-in non-root user `nonroot`. Everything the app
# needs is copied from `build`: the isolated venv, the baked application, and
# the grype binary. The Grype DB cache lives in the `grype_cache` volume mounted
# at GRYPE_DB_CACHE_DIR (see docker-compose.remote.yml).
FROM dhi.io/python:${PYTHON_VERSION}-alpine3.24@sha256:fff1764de805358395a5a9162d6845943d1f46c1c63c8f396cf26f4141826d0b AS remote

ARG BUILD_GIT_SHA=unknown
ARG BUILD_DATE=unknown
ARG BUILD_SOURCE_URL=unknown
ARG BUILD_ENV=unknown
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/protos/generated \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    BUILD_GIT_SHA=${BUILD_GIT_SHA} \
    BUILD_DATE=${BUILD_DATE} \
    BUILD_SOURCE_URL=${BUILD_SOURCE_URL} \
    BUILD_ENV=${BUILD_ENV}
# Set the user before WORKDIR so /app is created with nonroot ownership
# (WORKDIR uses the current user), keeping the celery beat schedule writable
# regardless of the base image's default user.
USER nonroot
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --from=build /app /app
COPY --from=build /usr/local/bin/grype /usr/local/bin/grype
EXPOSE 8000
ENTRYPOINT ["python3", "/app/entrypoint.py"]
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]


FROM build AS remote-debug

USER ${APP_USER}
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]


FROM build AS development

RUN uv pip install --require-hashes --no-cache -r requirements/dev.txt
USER ${APP_USER}
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]


FROM build AS test

RUN uv pip install --require-hashes --no-cache -r requirements/dev.txt
USER ${APP_USER}
CMD ["pytest", "-v", "--cov=.", "--cov-report=term-missing"]
