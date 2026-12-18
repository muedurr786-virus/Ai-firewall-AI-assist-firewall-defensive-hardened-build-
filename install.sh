#!/usr/bin/env bash
# Installs ai-firewall as a hardened systemd service (Linux, monitor mode).
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
[[ $EUID -ne 0 ]] && { echo "run with sudo"; exit 1; }

python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install -U pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

id -u aifw >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin aifw
chown -R aifw:aifw "$APP_DIR"
chmod 750 "$APP_DIR"

UNIT=/etc/systemd/system/aifirewall.service
sed "s|/opt/ai-firewall|${APP_DIR}|g" "$APP_DIR/aifirewall.service" > "$UNIT"
if [[ "$APP_DIR" == /home/* ]]; then
  sed -i '/^ProtectHome=/d' "$UNIT"
  echo "[!] app lives under /home -> ProtectHome dropped (consider moving to /opt)"
fi

systemctl daemon-reload
echo
echo "Next steps:"
echo "  1) put CIC-IDS2017 CSVs in $APP_DIR/data/ then:"
echo "     sudo $APP_DIR/.venv/bin/python train_model.py data"
echo "  2) sudo $APP_DIR/.venv/bin/python ai_firewall.py --selftest"
echo "  3) sudo systemctl enable --now aifirewall      (MONITOR mode)"
echo "  To enforce later: edit ExecStart in $UNIT (add --enforce),"
echo "  then: sudo systemctl daemon-reload && sudo systemctl restart aifirewall"