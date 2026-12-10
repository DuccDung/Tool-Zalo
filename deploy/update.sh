#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/tool-zalo}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Vui long chay bang quyen root (sudo bash ${APP_DIR}/deploy/update.sh)." >&2
  exit 1
fi

cd "${APP_DIR}"
echo "==> Keo code moi nhat tu GitHub..."
git pull --ff-only origin main

echo "==> Cai dependency & build..."
npm ci
npm run build
npm prune --omit=dev

chown -R toolzalo:toolzalo "${APP_DIR}/data"
chmod 700 "${APP_DIR}/data"

install -m 644 "${APP_DIR}/deploy/99-tool-zalo-lowlatency.conf" /etc/sysctl.d/99-tool-zalo-lowlatency.conf
if modprobe tcp_bbr >/dev/null 2>&1 && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  printf '\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' >> /etc/sysctl.d/99-tool-zalo-lowlatency.conf
fi
sysctl --system >/dev/null 2>&1 || true

cp "${APP_DIR}/deploy/tool-zalo.service" /etc/systemd/system/tool-zalo.service
systemctl daemon-reload
systemctl restart tool-zalo

sleep 1
systemctl --no-pager --lines=5 status tool-zalo || true
