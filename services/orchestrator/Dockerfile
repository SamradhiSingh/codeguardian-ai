# CodeGuardian AI - orchestrator (API, webhook, LangGraph) (build from the repository root: docker build -f services/orchestrator/Dockerfile .)
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 DATA_DIR=/data WORK_DIR=/data/work
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY services ./services
COPY evaluation/seeded_repo ./evaluation/seeded_repo
RUN useradd -m -u 10001 appuser && mkdir -p /data/work && chown -R appuser /app /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://localhost:'+os.environ['PORT']+'/health')"
CMD ["sh", "-c", "uvicorn services.orchestrator.main:app --host 0.0.0.0 --port $PORT"]
