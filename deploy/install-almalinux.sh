#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/tool-zalo}"
APP_PORT="${APP_PORT:-3000}"
REPO_URL="${REPO_URL:-https://github.com/DuccDung/Tool-Zalo.git}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Vui long chay script nay bang quyen root (sudo bash ...)." >&2
  exit 1
fi

echo "==> [1/6] Cai dat git, Node.js 22 va npm (AlmaLinux 9 AppStream)..."
dnf module reset -y nodejs >/dev/null 2>&1 || true
dnf module enable -y nodejs:22
dnf install -y git nodejs npm

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [[ "${NODE_MAJOR}" -lt 22 ]]; then
  echo "Loi: Can Node.js >= 22, hien tai la $(node -v)." >&2
  exit 1
fi
echo "    Node.js: $(node -v) | npm: $(npm -v)"

echo "==> [2/6] Tao user he thong 'toolzalo'..."
if ! id -u toolzalo >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --shell /sbin/nologin toolzalo
fi

echo "==> [3/6] Tai ma nguon vao ${APP_DIR}..."
if [[ -d "${APP_DIR}/.git" ]]; then
  git -C "${APP_DIR}" fetch origin main
  git -C "${APP_DIR}" pull --ff-only origin main
else
  git clone --branch main "${REPO_URL}" "${APP_DIR}"
fi

echo "==> [4/6] Cai dependency & build (chi giu runtime deps)..."
cd "${APP_DIR}"
npm ci
npm run build
npm prune --omit=dev

mkdir -p "${APP_DIR}/data"
chown -R toolzalo:toolzalo "${APP_DIR}/data"
chmod 700 "${APP_DIR}/data"

if [[ ! -f "${APP_DIR}/.env" ]]; then
  cp "${APP_DIR}/.env.example" "${APP_DIR}/.env"
  sed -i "s/^PORT=.*/PORT=${APP_PORT}/" "${APP_DIR}/.env"
  chown root:toolzalo "${APP_DIR}/.env"
  chmod 640 "${APP_DIR}/.env"
  echo "    Da tao ${APP_DIR}/.env (PORT=${APP_PORT})"
else
  echo "    Giu nguyen ${APP_DIR}/.env hien co"
fi

echo "==> [5/6] Cai dat systemd service & tinh chinh mang TCP do tre thap..."
install -m 644 "${APP_DIR}/deploy/99-tool-zalo-lowlatency.conf" /etc/sysctl.d/99-tool-zalo-lowlatency.conf
if modprobe tcp_bbr >/dev/null 2>&1 && grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
  printf '\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' >> /etc/sysctl.d/99-tool-zalo-lowlatency.conf
fi
sysctl --system >/dev/null 2>&1 || true

cp "${APP_DIR}/deploy/tool-zalo.service" /etc/systemd/system/tool-zalo.service
chmod 644 /etc/systemd/system/tool-zalo.service
systemctl daemon-reload
systemctl enable tool-zalo
systemctl restart tool-zalo

CURRENT_PORT="$( (grep -E '^PORT=' "${APP_DIR}/.env" || true) | tail -n 1 | cut -d'=' -f2 | tr -d '[:space:]' )"
CURRENT_PORT="${CURRENT_PORT:-${APP_PORT}}"
echo "==> [6/6] Mo cong ${CURRENT_PORT}/tcp tren firewalld (neu dang bat)..."
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port="${CURRENT_PORT}/tcp" >/dev/null
  firewall-cmd --reload >/dev/null
  echo "    Da mo cong ${CURRENT_PORT}/tcp tren firewalld"
else
  echo "    firewalld khong chay (khong can mo them tren VPS)"
fi

sleep 1
echo "==> Kiem tra trang thai service & /health..."
systemctl --no-pager --lines=5 status tool-zalo || true
echo ""
curl -fsS "http://127.0.0.1:${CURRENT_PORT}/health" && echo ""
PUBLIC_IP="$(curl -4 -fsS --max-time 3 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
echo ""
echo "HOAN TAT! Mo trinh duyet truy cap: http://${PUBLIC_IP}:${CURRENT_PORT}"
echo "Xem log truc tiep: journalctl -u tool-zalo -f"
