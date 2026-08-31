FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app

RUN pip install --no-cache-dir boto3>=1.35.0

COPY services/auto-scanner/scanner.py /srv/app/scanner.py

EXPOSE 8083

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8083/', timeout=2).status==200 else 1)"]

CMD ["python", "scanner.py"]
