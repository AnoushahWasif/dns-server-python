# The DNS sensor. The server uses only the standard library, so the image is Python and the
# app/ folder, nothing installed. Pinned by digest; Dependabot can move it.
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# pip is never used at run time, and it vendors an old setuptools that the image scan flags,
# so it goes, along with the copy ensurepip keeps.
RUN python -m pip uninstall --yes --no-input pip \
    && rm -rf /usr/local/lib/python3.14/ensurepip/_bundled \
    && useradd --system --uid 10001 --no-create-home --home-dir /data sensor \
    && mkdir -p /data /config \
    && chown sensor /data

COPY app/ /app/app/
COPY examples/ /app/examples/

# Not root. Docker lets containers bind ports under 1024 without it
# (net.ipv4.ip_unprivileged_port_start=0 by default since Docker 20.10).
USER sensor
WORKDIR /data
VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 8053/tcp

# A TCP connect, not a DNS query: a query would be logged every 30 seconds into the browsing
# log. The UDP loop is the main thread, so if it dies the whole container stops anyway.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 53), 3).close()"]

ENTRYPOINT ["python", "-m", "app.main"]
CMD ["--config", "/config/sensor.toml"]
