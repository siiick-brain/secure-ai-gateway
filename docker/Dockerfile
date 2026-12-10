# Gateway image. The integration suite runs in this image with the source
# mounted, so tests load the same libraries production does (SoftHSM, psycopg,
# pgvector).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends softhsm2 git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.lock .
RUN pip install --require-hashes -r requirements.lock

# The Debian package leaves /var/lib/softhsm as root:softhsm 2770, which the
# gateway user cannot enter. It owns the token tree instead; the mode stays 2770.
RUN useradd --system --uid 10001 --home-dir /srv gateway \
    && mkdir -p /var/lib/softhsm/tokens /var/lib/audit-checkpoints \
    && chown gateway /var/lib/softhsm /var/lib/softhsm/tokens /var/lib/audit-checkpoints

COPY app ./app
COPY migrations ./migrations
COPY alembic.ini ./

USER gateway
EXPOSE 8000

# Liveness only: /healthz touches no dependency. Uses the interpreter already in
# the image so no curl or wget is added to the attack surface.
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2); sys.exit(r.status != 200)"]

# Each worker is a separate process. Revocation, grants, audit and rate limits
# live in PostgreSQL, so the worker count changes throughput, not policy.
# serve() checks the key provider and signer before forking workers, so a
# misconfigured container exits instead of respawning workers.
CMD ["python", "-m", "app.main"]
