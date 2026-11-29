# Pin del digest TRAS la primera build: docker inspect --format='{{index .RepoDigests 0}}' debian:bookworm-slim
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

ENV DEBIAN_FRONTEND=noninteractive \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers

# Herramientas del sistema + dependencias de Chromium headless.
# libatomic1: lo exige el node empaquetado en Playwright antes de que --with-deps pueda actuar.
# tcpdump solo para las pruebas de medición; se puede quitar de la imagen definitiva.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libatomic1 \
        wrk \
        python3 python3-pip python3-venv \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Playwright + Chromium horneado en build. Versión fijada (última publicada en PyPI a 2026-11-13).
ARG PLAYWRIGHT_VERSION=1.65.1
RUN python3 -m venv /opt/pw \
    && /opt/pw/bin/pip install --no-cache-dir "playwright==${PLAYWRIGHT_VERSION}" \
    && /opt/pw/bin/playwright install --with-deps chromium

ENV PATH="/opt/pw/bin:${PATH}"
WORKDIR /lab
CMD ["sleep", "infinity"]
