FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    QACVL_DATA_DIR=/var/data \
    QACVL_HOST=0.0.0.0 \
    QACVL_MCP_PATH=/mcp

# The port is not pinned here.  A managed host routes to the PORT it
# sets, and the server reads that when QACVL_PORT is absent.
EXPOSE 8000

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY qacvl ./qacvl
COPY protocol ./protocol
COPY tests ./tests
COPY README.md ./

VOLUME ["/var/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${QACVL_PORT:-8000}/health" || exit 1

CMD ["python", "-m", "qacvl.server"]