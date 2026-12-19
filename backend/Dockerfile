FROM python:3.11-slim

# Refresh the Debian packages reported by the container security scan.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
        libc-bin libc6 libssl3t64 libzstd1 login.defs openssl openssl-provider-legacy passwd \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

RUN groupadd --system --gid 10001 redpath \
    && useradd --system --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin redpath

WORKDIR /app
COPY requirements.txt ./
# Replace the base image's setuptools and its bundled Python libraries.
RUN printf '%s\n' 'setuptools==84.2.1 --hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2' > /tmp/redpath-setuptools.txt \
    && python -m pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes --requirement /tmp/redpath-setuptools.txt \
    && rm /tmp/redpath-setuptools.txt \
    && python -m pip install --no-cache-dir --requirement requirements.txt \
    && python -m pip check

COPY app ./app
RUN mkdir -p /app/data \
    && chown -R 10001:10001 /app

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live', timeout=3)" \
    || exit 1

ENTRYPOINT ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
