FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

# System libraries required by WeasyPrint (PDF generation)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libffi-dev \
    shared-mime-info \
    fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY backend/requirements-prod.txt /app/requirements-prod.txt
COPY backend/requirements-linux.txt /app/requirements-linux.txt
RUN pip install --no-cache-dir -r /app/requirements-prod.txt -r /app/requirements-linux.txt

COPY backend/app /app/app
COPY backend/pyproject.toml /app/pyproject.toml
COPY rules /app/rules
COPY samples /app/samples

RUN groupadd -r trustpatch && useradd -r -g trustpatch -d /app -s /sbin/nologin trustpatch \
    && mkdir -p /app/data /app/data/artifacts \
    && chown -R trustpatch:trustpatch /app

USER trustpatch

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips=*"]
