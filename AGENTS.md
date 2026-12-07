# Argus SBOM Guard — Agent Guide

## Stack
- **Backend**: Python FastAPI + asyncpg + Celery + RabbitMQ
- **Frontend**: HTMX + Jinja2 + Alpine.js + DaisyUI 5 + Tailwind CSS v4 (SSR)
- **Database**: PostgreSQL 18 + JSONB
- **Deploy**: Docker Compose
- **Reverse Proxy**: Caddy + Coraza WAF (OWASP CRS v4.4.0)
- **Vuln Scanner**: Grype (via Celery) + OSV API
- **Email (dev)**: Mailpit on port 8025
- **Auth**: Passwordless email login + API keys for REST/gRPC

## Pre-commit & quality checks (MANDATORY before every commit)

```bash
# Run all checks
pre-commit run --all-files

# Run tests (always via the standalone test stack, never in the dev app container)
COMPOSE_FILE=docker-compose.test.yml docker compose run --rm app pytest -v

# Only commit if BOTH pass
```

If any hook fails, fix and re-run before committing. Never commit with failing checks.

## Project structure
```
argus-sbomguard/
├── docker-compose.development.yml   # dev entry point (include + override)
├── docker-compose.remote.yml        # remote entry point
├── docker-compose/
│   ├── app.yml                      # app + worker + scheduler
│   ├── caddy.yml                    # Caddy + Coraza WAF
│   ├── mailpit.yml                  # mailpit (dev only)
│   ├── postgresql.yml               # postgres
│   └── rabbitmq.yml                 # rabbitmq
├── .env.example                  # copy to .env before running
├── AGENTS.md
├── justfile                      # shortcut commands
├── config/                       # shared runtime config (otel, rabbitmq)
├── kubernetes/                   # Kustomize base + overlays
├── mkdocs.yml                  # docs config (MkDocs + Material + mike)
├── docs/                        # documentation site source
│   ├── index.md
│   ├── setup.md
│   ├── guide/
│   ├── development/
│   ├── api/
│   └── img/
├── scripts/                      # utility scripts
├── caddy/                        # Caddy + Coraza WAF (Caddyfile, Dockerfile)
├── app/
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── requirements/
│   │   ├── remote.txt            # compiled runtime deps with hashes
│   │   └── dev.txt               # compiled dev deps with hashes
│   ├── entrypoint.py
│   ├── alembic.ini              # points to migrations/
│   ├── migrations/              # DB migrations (sequential 0001, 0002, …)
│   ├── pyproject.toml           # single source of truth for dependencies
│   ├── main.py                  # FastAPI entrypoint + lifespan
│   ├── config.py                # pydantic-settings (reads .env)
│   ├── database.py              # async engine + session factory
│   ├── celery_app.py            # Celery app config
│   ├── middleware/               # AuthMiddleware + API key dependency
│   ├── models/                  # SQLAlchemy ORM (14 tables)
│   ├── api/                     # FastAPI route handlers
│   ├── services/                # Business logic + Celery tasks
│   ├── templates/               # Jinja2 (HTMX pages + partials)
│   ├── static/                  # CSS + images
│   └── tests/                   # pytest + httpx
```

## Commands
```bash
# Start everything
docker compose up -d

# Run DB migrations
docker compose exec app alembic upgrade head

# Create new migration (after model change)
docker compose exec app alembic revision --autogenerate -m "description"

# Run tests — ALWAYS via the standalone test stack, never in the dev app container
# (running pytest in the dev container leaves test logs in the dev services).
# postgres + rabbitmq only, no host port bindings; teardown with down -v.
COMPOSE_FILE=docker-compose.test.yml docker compose run --rm app pytest -v
# or the shortcut (build + run + down -v). The test image CMD runs pytest with
# coverage by default, so `just test-stack` emits a coverage report:
just test-stack

# Run all checks (lint + format + SAST + SCA)
pre-commit run --all-files

# Lint check
docker compose exec app ruff check app/

# Format check
docker compose exec app ruff format app/ --check

# Template format (Jinja, profile from app/pyproject.toml)
docker compose exec app djlint templates --reformat

# Template format check
docker compose exec app djlint templates --check

# SAST (bandit)
docker compose exec app bandit -c pyproject.toml -r app/

# SCA (pip-audit)
docker compose exec app pip-audit --require-hashes --disable-pip -r requirements/remote.txt

# Compile requirements with hashes (requires uv on host: pipx install uv; run after changing deps in pyproject.toml)
just compile-requirements

# Scan compose images with syft
just scan-all

# Pre-commit (install once)
pipx install pre-commit && pre-commit install

# Docs — serve locally
just docs-serve

# Docs — published automatically via CI on tag (v*) and main branch

# Docs — list published versions
just docs-list
```

## Pull requests
- Only open a PR when explicitly requested by the user. Never open one proactively.
- To auto-close an issue on merge, the PR body (and/or the merge commit message) MUST reference it with a closing keyword: `Closes #XX`, `Fixes #XX`, or `Resolves #XX`. Do NOT write "implement #XX" in the PR body — GitHub only auto-closes on those keywords. Use `Closes #107` (etc.) so issues close automatically after merge.

## Git workflow

```bash
# Create a branch
git checkout -b fix/my-fix        # or feat/my-feature

# Stage and commit
git add <file>
git commit -m "type: short description

optional longer body"

# Push and open PR
git push -u origin fix/my-fix
# Option A — with GitHub CLI
gh pr create --fill
# Option B — with curl (reads GITHUB_TOKEN from .env)
source .env 2>/dev/null
curl -s -X POST https://api.github.com/repos/trottomv/argus-sbomguard/pulls \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"fix: short description","head":"fix/my-fix","base":"main","body":"optional body"}'
# Option C — manually: use the URL printed after pushing, or open via browser

After pushing, the URL to open a PR is shown in the terminal output.

## Documentation
- Built with **MkDocs** + **Material theme** + **mkdocstrings** (auto API docs from Google-style docstrings).
- Versioned via **mike**: each release gets a versioned deploy + `latest` alias.
- Config in `mkdocs.yml`. Source in `docs/`.
- After changing docs content, run `just docs-release` (mike deploy + set-default in `.docs-venv`, not `mkdocs build`).
- Served locally with `just docs-serve`.
- **Version selector only appears after deploy** (`just docs-release`), not during `just docs-serve` in local dev — this is expected.

## Language
- **All communication must be in English**: code comments, docstrings, commit messages, PR titles/descriptions, variable names, and this agent's responses. This repository is English-only.
- The agent (opencode) will respond in English unless the user explicitly writes in another language for a specific request.

## Key conventions
- **SBOM formats**: CycloneDX (JSON) primary; SPDX secondary.
- **Auth**: Passwordless email login for HTML UI. API keys (`Authorization: Bearer` header) for REST/gRPC. gRPC metadata `authorization: bearer`. Session via signed cookie (no Starlette SessionMiddleware).
- **JSONB columns**: `sboms.raw_sbom`, `dependencies.metadata`.
- **Async everywhere**: `asyncpg` + SQLAlchemy async session. No sync DB access.
- **Migrations**: The pre-release history was squashed into a single `0001_initial_schema.py` (`revision = "0001"`, `down_revision = None`) ahead of the first stable release; any already-migrated DB must be dropped/recreated (or dump/restored), not upgraded. Future schema changes add sequential `NNNN_description.py` files (`0002_...`, …): always generate via `alembic revision --autogenerate`, then rename the file to `NNNN_<description>.py` and set `revision = "NNNN"` with `down_revision` = the previous revision. Migrations are frozen snapshots: generated/computed columns inline the literal expression. Note that autogenerate does **not** detect changes to a computed/generated column's expression — if you change one in the model, write the migration by hand (e.g. `op.alter_column(..., computed=...)` or drop/re-add the column). This is because PostgreSQL stores the *normalized* `generation_expression` (e.g. `TRIM(BOTH FROM name)`, `::text` casts) which never byte-matches the raw SQL in the model, so Alembic's computed-column comparison can't be a naive string diff (verified empirically). The initial migration also hand-creates the `unaccent` extension and `public.slugify` function the generated `projects.slug` column needs.
- **Celery tasks**: Defined in `services/tasks.py` with `@celery_app.task(name="tasks.*")`.
- **HTMX routes**: Return `TemplateResponse` for pages. API under `/api/v1/`.
- **Buttons**: Primary CTAs use `btn-primary btn-lg` + gradient (`bg-gradient-to-r from-indigo-500 to-purple-600 border-0 text-white`). Destructive use `btn-error`. Modal buttons use solid colors (no gradient). Cancel buttons use `btn-outline`.
- **Cards**: Use `rounded-xl bg-ctp-mantle border border-ctp-surface0 p-6` (not DaisyUI card).
- **Template partials**: Reusable components in `app/templates/partials/`.

## Database — 14 tables
```
users → api_keys / login_tokens
projects → services → sboms → dependencies
vulnerabilities ──M:N (via sbom_vulnerabilities)── sboms
projects → vulnerability_snapshots (daily per-project metrics)
projects → risk_acceptances ── vulnerability (service_id NULL = whole project)
projects → alert_rules → notifications
projects → pull_requests
```

## Services in docker-compose
| Service | Port | Purpose |
|---------|------|---------|
| app | 8000, 50051 | FastAPI + gRPC |
| postgres | 5432 | Database |
| rabbitmq | 5672, 15672 | Celery broker |
| mailpit | 1025, 8025 | Dev SMTP + UI |
| proxy | 80, 443 | Caddy + Coraza WAF |
| worker | — | Celery worker |
| scheduler | — | Celery beat |

## Testing
- `pytest` + `httpx.AsyncClient` in `tests/test_api.py`
- `pytest-asyncio` for async tests
- PostgreSQL 18 for tests (dedicated `argus_test` database, dropped/recreated and migrations applied at session start — see `conftest.py`)
- **Always run tests via the standalone test stack** (`docker-compose.test.yml`), never with `docker compose exec app pytest` — the dev `app` container would otherwise keep test logs in the dev services. Shortcut: `just test-stack`.
- All tests must pass before committing
- **Coverage must stay at 100%** (`fail_under = 100` in `app/pyproject.toml`). The test image CMD runs `pytest --cov=. --cov-report=term-missing` by default, so `just test-stack` fails if coverage drops. CI enforces the same via `.github/workflows/tests.yml`.
- **Coverage scope** (`[tool.coverage.run]`): everything under `app/` is measured — including `tests/` and `migrations/` — except templates, static, generated gRPC protos, `entrypoint.py`, and vendored/non-source paths (node_modules, `__pycache__`, venvs, `cov_annotate/`).
- **`# pragma: no cover` is only allowed where a line is genuinely unreachable in tests**, e.g.:
  - migration `downgrade()` bodies (rollback paths never run in CI),
  - alembic `env.py` offline (`--sql`) mode,
  - cross-process `IntegrityError` race handlers in `services/vulnerability_scanner.py`,
  - a module-level import guard whose dependency is always installed.
  Do not use pragmas to hide testable code — if a line can be reached by a test, test it.

## Gotchas
- `.env` required (copy from `.env.example`).
- `COMPOSE_FILE` must be set in `.env` (default: `docker-compose.development.yml`), as there is no default `docker-compose.yml`.
- DB tables created via `alembic upgrade head` (not auto-create).
- `worker` and `scheduler` run the same image as `app`.
- Mailpit catches all dev emails at `localhost:8025`.
- Migration file may be root-owned after Docker generation — `chown` before committing.
- API key endpoints accept both session cookie (web UI) and `Authorization: Bearer` header (API).
- **PostgreSQL upgrade from 16 to 18**: existing `postgres_data` volumes must be recreated (`docker compose down -v`) or migrated via dump/restore.
