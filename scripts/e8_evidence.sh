#!/usr/bin/env bash
# Purpose: collect the configuration evidence behind each Essential Eight rating in reports/.
# Runs on: each lab host (ubuntu-srv, then wazuh-lab), with sudo. Read-only apart from "apt-get update".
# Output:  evidence/e8-<host>-<time>.txt with one PASS/FAIL/INFO line per check plus the raw output under it.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
OUT="evidence/e8-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ).txt"
LAB_USER=${LAB_USER:-jerry}; VICTIM_USER=${VICTIM_USER:-awong}
check() {  # $1 = id, $2 = PASS/FAIL/INFO, $3 = what it means, then the raw evidence on stdin
  { printf '%-5s %-4s %s\n' "$1" "$2" "$3"; sed 's/^/      | /'; } >> "$OUT"
}
echo "host $(hostname)  $(date -u +%FT%TZ)  $(. /etc/os-release; echo "$PRETTY_NAME")" > "$OUT"

# Patch applications / operating systems (E8 #2 and #6). Why update first: otherwise the count is stale.
apt-get update -qq
n=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
apt list --upgradable 2>/dev/null | head -20 | check P1 "$([[ $n -eq 0 ]] && echo PASS || echo FAIL)" "$n packages pending"
cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null | check P2 INFO "unattended-upgrades schedule"
grep -E '^\s*"\$\{distro_id\}:\$\{distro_codename\}-(security|updates)"' /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null \
  | check P3 "$(grep -qE '^\s*"\$\{distro_id\}:\$\{distro_codename\}-updates"' /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null && echo PASS || echo FAIL)" "auto-upgrade covers -updates, not only -security"

# Restrict administrative privileges (E8 #5)
getent passwd "$VICTIM_USER" | check A1 "$(getent passwd "$VICTIM_USER" >/dev/null && echo FAIL || echo PASS)" "compromised account $VICTIM_USER removed"
nopw=$(grep -rlE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null)
echo "${nopw:-none}" | check A2 "$([[ -z "$nopw" ]] && echo PASS || echo FAIL)" "no passwordless sudo entries"
id "$LAB_USER" 2>&1 | check A3 INFO "group memberships of $LAB_USER"

# Multi-factor authentication proxy on the hosts: SSH key-only (E8 #7)
pa=$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2}')
sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitrootlogin) ' \
  | check M1 "$([[ $pa == no ]] && echo PASS || echo FAIL)" "SSH password login disabled (key only)"

# Application control (E8 #1): AppArmor as the Linux equivalent
aa-status 2>&1 | head -8 | check C1 INFO "AppArmor profiles loaded / enforcing"

# Regular backups (E8 #8): look for any scheduled backup job. Why the exclusion: every Ubuntu
# ships dpkg-db-backup.timer, which saves only the package database and is not a data backup.
bk=$( (systemctl list-timers --all --no-pager; crontab -l -u root; ls /etc/cron.*) 2>/dev/null \
  | grep -iE 'backup|restic|borg|duplicity|rsnapshot|timeshift' | grep -v 'dpkg-db-backup' )
echo "${bk:-no backup job found}" | check B1 "$([[ -n "$bk" ]] && echo PASS || echo FAIL)" "scheduled backup job present"

cat "$OUT"; echo "Saved: $OUT"
