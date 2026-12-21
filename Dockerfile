FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update \
 && apt-get install -y --no-install-recommends openconnect ca-certificates tini \
    iproute2 iptables wireguard-tools dnsmasq-base \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && playwright install --with-deps --only-shell chromium \
 && rm -rf /var/lib/apt/lists/*

COPY app/ .
RUN chmod +x tunscript.sh

VOLUME /data
EXPOSE 8000 8080 1080 51820/udp
ENTRYPOINT ["tini", "--"]
CMD ["python", "main.py"]
