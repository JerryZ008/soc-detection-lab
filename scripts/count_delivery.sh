#!/usr/bin/env bash
# Purpose: delivery rate. Compare sshd events on the target with sshd alerts the manager recorded.
# Runs on: the Wazuh manager (wazuh-lab), with sudo; reads the target's journal over SSH as LAB_USER.
# Output:  target count, SIEM count and rate for failed and accepted logins since arg 1 (UTC, e.g. 2026-12-20T08:00:00Z).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lab.env"
SINCE=${1:?usage: count_delivery.sh <start UTC, e.g. 2026-12-20T08:00:00Z>}
OUT="$ROOT/evidence/delivery-$(date -u +%Y%m%dT%H%M%SZ).txt"
# Why an end time: the SSH login this script makes is itself an sshd event; stop counting before it.
UNTIL=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Ground truth: what sshd wrote on the target. Why the group check: without adm or
# systemd-journal, journalctl shows only the user's own entries and the count is silently 0.
utc() { date -u -d "$1" '+%Y-%m-%d %H:%M:%S UTC'; }
j="journalctl _COMM=sshd --since '$(utc "$SINCE")' --until '$(utc "$UNTIL")' --no-pager -o cat"
tgt=$(ssh -i "$SSH_KEY" -o BatchMode=yes "$LAB_USER@$TARGET_IP" \
  "if id -nG | grep -qwE 'adm|systemd-journal'; then $j; else sudo -n $j; fi") \
  || { echo "Cannot read the target journal: add $LAB_USER to the adm group on the target." >&2; exit 1; }
t_fail=$(grep -c 'Failed password' <<<"$tgt" || true)
t_ok=$(grep -c 'Accepted ' <<<"$tgt" || true)

# What reached the SIEM. Why full_log: each event gives exactly one alert, whichever rule won,
# so counting by rule id would miss events that 5763, 40112 or 100101 absorbed.
read -r s_fail s_ok < <(sudo python3 - "$SINCE" "$UNTIL" "$AGENT_NAME" <<'PY'
import json, sys, datetime as dt
since, until = (dt.datetime.fromisoformat(x.replace("Z", "+00:00")) for x in sys.argv[1:3])
agent = sys.argv[3]; f = a = 0
for line in open("/var/ossec/logs/alerts/alerts.json", errors="replace"):
    try: e = json.loads(line)
    except ValueError: continue
    if e.get("agent", {}).get("name") != agent: continue
    if not since <= dt.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z") < until: continue
    log = e.get("full_log", "")
    f += "Failed password" in log; a += "Accepted " in log
print(f, a)
PY
)
{ echo "$SINCE to $UNTIL  agent $AGENT_NAME"
  printf 'failed logins:   target %4d  SIEM %4d\n' "$t_fail" "$s_fail"
  printf 'accepted logins: target %4d  SIEM %4d\n' "$t_ok" "$s_ok"
} | tee "$OUT"
echo "Saved: $OUT"
