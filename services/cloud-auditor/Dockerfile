FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/app

# Install only what the auditor needs.
RUN pip install --no-cache-dir \
    redis[hiredis]>=5.2.0 \
    boto3>=1.35.0

COPY services/cloud-auditor/audit_engine.py /srv/app/audit_engine.py

EXPOSE 8081

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8081/', timeout=2).status==200 else 1)"]

ENTRYPOINT ["python"]
CMD ["audit_engine.py"]
