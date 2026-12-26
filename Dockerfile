FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements-saas.txt ./requirements-saas.txt
RUN pip install --no-cache-dir -r requirements-saas.txt \
    && useradd --system --uid 10001 --home-dir /app guardian \
    && mkdir -p /app/data && chown -R guardian:guardian /app
COPY guardian ./guardian
COPY server ./server
USER guardian
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"
CMD ["uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8000"]
