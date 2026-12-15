#!/usr/bin/env bash
# Purpose: recreate the lab target's deliberate weaknesses (weak-password account, SSH password login,
#          passwordless sudo) so the scenarios and the E8 checks have something to find.
# Runs on: the target (ubuntu-srv), with sudo. Lab VM only.
# Output:  a summary on screen. The weak password is chosen at random here and never printed or saved.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lab.env"
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
[[ "$(hostname)" == "$AGENT_NAME" ]] || { echo "Refusing: this host is not $AGENT_NAME." >&2; exit 2; }

apt-get install -y -qq openssh-server nginx >/dev/null

# Why random from the list: the brute force must be able to succeed, but no fixed password
# for this account is ever written into the repository.
# Why the second half of the list: hydra tries in order, so 15+ failures come first and 5763 (8 in 120s) always fires.
pw=$(tail -n +16 "$ROOT/lab/weak-passwords.txt" | shuf -n1)
id "$VICTIM_USER" &>/dev/null || useradd -m -s /bin/bash "$VICTIM_USER"
echo "$VICTIM_USER:$pw" | chpasswd; unset pw

# Why a 01- drop-in: sshd uses the first value it reads, so this must sort before 50-cloud-init.conf.
rm -f /etc/ssh/sshd_config.d/00-soclab-hardening.conf
echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/01-soclab-weak.conf
sshd -t || { echo "sshd config check failed; not reloading." >&2; exit 1; }
systemctl reload ssh

echo "$LAB_USER ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-jerry-lab
chmod 440 /etc/sudoers.d/90-jerry-lab
visudo -cf /etc/sudoers.d/90-jerry-lab >/dev/null

echo "Target ready: $VICTIM_USER has a weak password (not shown), SSH allows passwords,"
echo "$LAB_USER has passwordless sudo. Patch lag cannot be recreated; e8_evidence.sh records the real state."
