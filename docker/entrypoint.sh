#!/bin/sh
set -e
if [ -n "$CLOUDFLARE_TUNNEL_TOKEN" ]; then
  echo "[tunnel] Cloudflare 正式隧道（固定域名）"
  cloudflared tunnel --no-autoupdate run --token "$CLOUDFLARE_TUNNEL_TOKEN" &
elif [ "$CLOUDFLARE_QUICK_TUNNEL" = "true" ]; then
  echo "[tunnel] Cloudflare 临时隧道，地址看日志（429 时自动重试）"
  ( while true; do cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8125; echo "[tunnel] 退出，60秒后重试"; sleep 60; done ) &
fi
exec python3 /bridge_headless.py
