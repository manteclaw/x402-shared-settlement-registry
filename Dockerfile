FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
WORKDIR /app
COPY registry_server.py /app/registry_server.py
ENV PORT=8080 REGISTRY_DB=/data/registry.sqlite3
RUN groupadd -g 10001 app && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin app && mkdir -p /data && chown -R app:app /app /data
EXPOSE 8080
CMD ["python", "registry_server.py"]
