FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
COPY registry_server.py /app/registry_server.py
ENV PORT=8080 REGISTRY_DB=/data/registry.sqlite3
RUN groupadd -g 10001 app && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin app && mkdir -p /data && chown -R app:app /app /data
EXPOSE 8080
CMD ["python", "registry_server.py"]
