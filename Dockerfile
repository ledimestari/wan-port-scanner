FROM python:3.12-slim

WORKDIR /app
COPY app/ /app/

RUN useradd --system --uid 10001 --no-create-home wan-port-scanner \
    && mkdir -p /data \
    && chown wan-port-scanner /data

USER wan-port-scanner
ENV DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    WEB_PORT=8080
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=10s --start-period=20s \
  CMD python3 -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('WEB_PORT','8080')+'/api/status',timeout=5)"

CMD ["python3", "app.py"]
