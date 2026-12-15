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

# Ground truth: what sshd wrote on the target.
tgt=$(ssh -i "$SSH_KEY" -o BatchMode=yes "$LAB_USER@$TARGET_IP" \
  "journalctl _COMM=sshd --since '$(date -u -d "$SINCE" '+%Y-%m-%d %H:%M:%S UTC')' --no-pager -o cat")
t_fail=$(grep -c 'Failed password' <<<"$tgt" || true)
t_ok=$(grep -c 'Accepted ' <<<"$tgt" || true)

# What reached the SIEM. Why full_log: each event gives exactly one alert, whichever rule won,
# so counting by rule id would miss events that 5763, 40112 or 100101 absorbed.
read -r s_fail s_ok < <(sudo python3 - "$SINCE" "$AGENT_NAME" <<'PY'
import json, sys, datetime as dt
since = dt.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")); agent = sys.argv[2]; f = a = 0
for line in open("/var/ossec/logs/alerts/alerts.json", errors="replace"):
    try: e = json.loads(line)
    except ValueError: continue
    if e.get("agent", {}).get("name") != agent: continue
    if dt.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z") < since: continue
    log = e.get("full_log", "")
    f += "Failed password" in log; a += "Accepted " in log
print(f, a)
PY
)
{ echo "since $SINCE  agent $AGENT_NAME"
  printf 'failed logins:   target %4d  SIEM %4d\n' "$t_fail" "$s_fail"
  printf 'accepted logins: target %4d  SIEM %4d\n' "$t_ok" "$s_ok"
} | tee "$OUT"
echo "Saved: $OUT"
