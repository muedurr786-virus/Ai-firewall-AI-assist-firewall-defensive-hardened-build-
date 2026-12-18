#!/usr/bin/env bash
# Removes the service and every firewall rule the tool ever created.
set -uo pipefail
[[ $EUID -ne 0 ]] && { echo "run with sudo"; exit 1; }
systemctl disable --now aifirewall 2>/dev/null || true
rm -f /etc/systemd/system/aifirewall.service
systemctl daemon-reload
iptables -D INPUT -j AI_FW 2>/dev/null || true
iptables -F AI_FW 2>/dev/null || true
iptables -X AI_FW 2>/dev/null || true
userdel aifw 2>/dev/null || true
echo "ai-firewall service removed (project files kept)."