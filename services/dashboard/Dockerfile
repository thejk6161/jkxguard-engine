FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app

RUN pip install --no-cache-dir \
    fastapi>=0.115.0 \
    uvicorn[standard]>=0.32.0 \
    redis[hiredis]>=5.2.0

COPY services/dashboard/dashboard.py /srv/app/dashboard.py

EXPOSE 8082

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8082/healthz', timeout=2).status==200 else 1)"]

CMD ["uvicorn", "dashboard:app", "--host", "0.0.0.0", "--port", "8082", "--no-access-log"]
