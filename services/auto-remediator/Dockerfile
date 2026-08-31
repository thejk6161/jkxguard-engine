FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app

RUN pip install --no-cache-dir \
    redis[hiredis]>=5.2.0 \
    boto3>=1.35.0

COPY services/auto-remediator/fix_handlers.py /srv/app/fix_handlers.py

EXPOSE 8085

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8085/', timeout=2).status==200 else 1)"]

CMD ["python", "fix_handlers.py"]
