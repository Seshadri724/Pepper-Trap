# PepperTrap runtime image.  One image runs the sender, decoy, detector and
# helper scripts; the Compose service chooses the command.
FROM python:3.12-slim-bookworm

ARG PEPPERTRAP_UID=10001
ARG PEPPERTRAP_GID=10001

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid "${PEPPERTRAP_GID}" peppertrap \
    && useradd --uid "${PEPPERTRAP_UID}" --gid "${PEPPERTRAP_GID}" \
       --create-home --shell /usr/sbin/nologin peppertrap

WORKDIR /app

COPY pyproject.toml README.md ./
COPY services ./services
COPY scripts ./scripts

RUN python -m pip install --no-cache-dir . \
    && mkdir -p /data /certs /var/log/peppertrap /backup \
    && chown -R peppertrap:peppertrap /app /data /certs /var/log/peppertrap /backup

USER ${PEPPERTRAP_UID}:${PEPPERTRAP_GID}

EXPOSE 8080 8443 9100 9101

# The concrete command is set per service in docker-compose.yml.
CMD ["python", "-m", "services.detector"]
