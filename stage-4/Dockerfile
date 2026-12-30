# Exposure stage 4 - Python standard library only, no runtime dependencies.
# 3.14 gets bug fixes until October 2027 and security fixes until October 2030; the digest pins the
# exact image: update both together.
FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /srv
COPY app ./app

# State (journal + snapshot) lives here and must survive a container restart.
# The service runs as an unprivileged user that can write nothing else.
RUN useradd --system --uid 10001 --no-create-home exposure && install -d -o exposure -g exposure /data
VOLUME ["/data"]

USER exposure
EXPOSE 8080
CMD ["python", "-m", "app"]
