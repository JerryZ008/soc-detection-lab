#!/usr/bin/env bash
# Purpose: apply the four quick fixes from the E8 report: full patching, remove the compromised account,
#          remove passwordless sudo, make SSH key-only.
# Runs on: the target (ubuntu-srv), with sudo, and only with --apply. Then rerun scripts/e8_evidence.sh.
# Output:  each step and its result on screen.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lab.env"
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
[[ "${1:-}" == --apply ]] || { echo "Dry run. Re-run with --apply to change this host." >&2; exit 0; }

# Why these guards: removing NOPASSWD and password SSH can lock you out if LAB_USER has no
# password for sudo or no SSH key. Stop before changing anything if either is missing.
passwd -S "$LAB_USER" | awk '{exit ($2=="P")?0:1}' || { echo "Set a password for $LAB_USER first (sudo passwd $LAB_USER)." >&2; exit 1; }
[[ -s "$(getent passwd "$LAB_USER" | cut -d: -f6)/.ssh/authorized_keys" ]] || { echo "$LAB_USER has no authorized_keys; add your key first." >&2; exit 1; }

echo "[1/4] Patching (full upgrade)"
DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -y -qq upgrade

echo "[2/4] Removing $VICTIM_USER"
if id "$VICTIM_USER" &>/dev/null; then pkill -KILL -u "$VICTIM_USER" || true; userdel -r "$VICTIM_USER" 2>/dev/null || userdel "$VICTIM_USER"; fi

echo "[3/4] Removing passwordless sudo"
{ grep -rlE '^[^#]*NOPASSWD' /etc/sudoers.d 2>/dev/null || true; } | while read -r f; do
  mv "$f" "/root/$(basename "$f").disabled"; echo "  moved $f to /root"
done
visudo -c >/dev/null

echo "[4/4] SSH key-only"
rm -f /etc/ssh/sshd_config.d/01-soclab-weak.conf
# Why 00-: sshd keeps the first value it reads, so this file must sort before 50-cloud-init.conf.
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/00-soclab-hardening.conf
sshd -t || { echo "sshd config check failed; not reloading." >&2; exit 1; }
systemctl reload ssh
echo "  sshd now: $(sshd -T | grep -E '^passwordauthentication ')"
echo "Done. Keep this SSH session open, test a new key login, then run: sudo scripts/e8_evidence.sh"
