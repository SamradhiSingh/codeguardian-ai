# CodeGuardian AI - analysis-mcp with Semgrep, Bandit, Ruff, pip-audit and Gitleaks (build from the repository root)
FROM python:3.11-slim
ARG GITLEAKS_VERSION=8.28.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8102 DATA_DIR=/data WORK_DIR=/data/work SEMGREP_CONFIG=p/python
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates && rm -rf /var/lib/apt/lists/* \
 && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt semgrep==1.189.0
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY evaluation/seeded_repo ./evaluation/seeded_repo
RUN useradd -m -u 10001 appuser && mkdir -p /data/work && chown -R appuser /app /data
USER appuser
EXPOSE 8102
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8102/health')"
CMD ["python", "mcp_servers/analysis_mcp/server.py"]
