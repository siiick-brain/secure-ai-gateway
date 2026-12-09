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

RUN useradd --system --uid 10001 --home-dir /srv gateway \
    && mkdir -p /var/lib/softhsm/tokens \
    && chown gateway /var/lib/softhsm/tokens

COPY app ./app
COPY migrations ./migrations
COPY alembic.ini ./

USER gateway
