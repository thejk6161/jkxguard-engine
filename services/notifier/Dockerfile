FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app

RUN pip install --no-cache-dir redis[hiredis]>=5.2.0

COPY services/notifier/notifier.py /srv/app/notifier.py

EXPOSE 8084

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8084/', timeout=2).status==200 else 1)"]

CMD ["python", "notifier.py"]
