# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build

COPY pyproject.toml .
COPY deploy/azure/requirements.lock ./requirements.lock
COPY maverick ./maverick
COPY maverick_dashboard ./maverick_dashboard
COPY runtime/pyproject.toml runtime/README.md ./runtime/
COPY runtime/second_shift_runtime ./runtime/second_shift_runtime
RUN --mount=type=secret,id=pip_ca \
    if [ -f /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi \
    && python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.lock \
    && /opt/venv/bin/pip install --no-cache-dir --no-build-isolation --no-deps './runtime' '.' \
    && /opt/venv/bin/pip uninstall -y pip wheel setuptools 2>/dev/null || true \
    && find /opt/venv -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SECOND_SHIFT_HOME=/var/lib/second-shift PATH="/opt/venv/bin:$PATH"
WORKDIR /opt/second-shift

RUN apt-get update \
    && apt-get install -y --no-install-recommends tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 secondshift \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/second-shift --no-create-home secondshift \
    && install -d -m 0700 -o secondshift -g secondshift /var/lib/second-shift

COPY --from=builder --chmod=0555 /opt/venv /opt/venv
COPY --chmod=0444 deploy/azure/service.toml /opt/second-shift/service.toml
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=4s --start-period=30s \
    CMD ["/opt/venv/bin/python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/livez', timeout=3).close()"]
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/opt/venv/bin/python", "-m", "maverick_dashboard.app", "--host", "0.0.0.0", "--port", "8000"]
