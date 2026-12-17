FROM python:3.12-alpine
RUN apk add --no-cache curl ca-certificates \
 && ARCH=$(uname -m) \
 && case "$ARCH" in x86_64) CF=amd64;; aarch64) CF=arm64;; armv7l) CF=arm;; *) CF=amd64;; esac \
 && curl -fsSL -o /usr/local/bin/cloudflared "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF}" \
 && chmod +x /usr/local/bin/cloudflared
COPY bridge_headless.py /bridge_headless.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 8125
CMD ["/entrypoint.sh"]
