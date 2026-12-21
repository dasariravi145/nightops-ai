# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS omega_deps
WORKDIR /build/omega_runtime
COPY omega_runtime/package.json omega_runtime/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM python:3.12-slim-bookworm AS py_builder
WORKDIR /build
COPY pyproject.toml README.md ./
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir ".[dev]"

FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="NIGHTOPS AI" \
      org.opencontainers.image.description="Local-first autonomous code quality and security engineering command center" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends git tini ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 nightops \
    && useradd --uid 1000 --gid 1000 --home-dir /app --shell /usr/sbin/nologin nightops

COPY --from=omega_deps /usr/local/bin/node /usr/local/bin/node
COPY --from=py_builder /opt/venv /opt/venv

WORKDIR /app
COPY --chown=1000:1000 pyproject.toml sonar-project.properties README.md LICENSE ./
COPY --chown=1000:1000 main.py run_dashboard.py run_scheduler.py run_queue.py run_workflow.py run_onboarding.py approve_proposal.py export_run_evidence.py ./
COPY --chown=1000:1000 agents ./agents
COPY --chown=1000:1000 integrations ./integrations
COPY --chown=1000:1000 dashboard ./dashboard
COPY --chown=1000:1000 omega_runtime ./omega_runtime
COPY --chown=1000:1000 --from=omega_deps /build/omega_runtime/node_modules ./omega_runtime/node_modules
COPY --chown=1000:1000 specs ./specs
COPY --chown=1000:1000 tasks ./tasks
COPY --chown=1000:1000 tests ./tests

RUN mkdir -p /app/logs /app/sandbox \
    && chown -R 1000:1000 /app/logs /app/sandbox

USER 1000:1000
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    NIGHTOPS_CONTAINER_RUNTIME=1 \
    NIGHTSHIFT_OFFLINE_ONLY=1 \
    RUFF_CACHE_DIR=/tmp/.ruff_cache \
    COVERAGE_FILE=/tmp/.coverage \
    PYTEST_ADDOPTS="-o cache_dir=/tmp/.pytest_cache"

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=3); raise SystemExit(0 if r.status == 200 else 1)"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "run_dashboard.py", "--host", "0.0.0.0", "--port", "8765", "--allow-container-bind"]
