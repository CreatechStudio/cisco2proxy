# Throwaway AnyConnect-compatible server for testing: password + TOTP login, an internal web server and DNS name.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ocserv openssl dnsmasq python3 iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY ocserv.conf /etc/ocserv/ocserv.conf
COPY start.sh /start.sh
CMD ["sh", "/start.sh"]
