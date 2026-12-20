# Exposure stage 3 - Python standard library only, no runtime dependencies.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /srv
COPY app ./app

# State (journal + snapshot) lives here and must survive a container restart.
RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8080
CMD ["python", "-m", "app"]
