FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY sync.py opnsensetechnitiumdnssync.png ./
RUN chmod a+r sync.py opnsensetechnitiumdnssync.png

ENV PYTHONUNBUFFERED=1

EXPOSE 8099

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, sys, urllib.request; os.getenv('DASHBOARD_ENABLED', 'true').lower() != 'true' and sys.exit(0); sys.exit(0 if urllib.request.urlopen('http://localhost:%s/health' % os.getenv('DASHBOARD_PORT', '8099'), timeout=4).status == 200 else 1)" || exit 1

USER nobody

ENTRYPOINT ["python", "sync.py"]
