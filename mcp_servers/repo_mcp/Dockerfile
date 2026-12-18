# CodeGuardian AI - repo-mcp (MCP server) (build from the repository root: docker build -f mcp_servers/repo_mcp/Dockerfile .)
FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8101 DATA_DIR=/data WORK_DIR=/data/work
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY services ./services
COPY evaluation/seeded_repo ./evaluation/seeded_repo
RUN useradd -m -u 10001 appuser && mkdir -p /data/work && chown -R appuser /app /data
USER appuser
EXPOSE 8101
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://localhost:'+os.environ['PORT']+'/health')"
CMD ["python", "mcp_servers/repo_mcp/server.py"]
