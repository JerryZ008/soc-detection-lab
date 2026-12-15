#!/usr/bin/env bash
# Purpose: scenario 03, benign automation: LAB_USER logs in with a key every 3 seconds, 20 times.
# Runs on: the attack host (wazuh-lab), against TARGET_IP only.
# Output:  evidence/scenario03-<time>/ with start/end time and how many logins succeeded.
# shellcheck source=scenarios/_scope.sh
source "$(dirname "$0")/_scope.sh"
require_lab_target "${1:-$TARGET_IP}"
N=${N:-20}

# Why: this host is also the brute-force source. A login within 240s of scenario 01 is exactly the
# case built-in rule 40112 is meant to flag, so wait it out to test the benign baseline on its own.
last=""; for d in "$ROOT"/evidence/scenario01-*; do [[ -d $d ]] && last=$d; done
if [[ -n "$last" && -f "$last/end_utc" ]]; then
  wait_s=$(( 300 - ( $(date -u +%s) - $(date -u -d "$(cat "$last/end_utc")" +%s) ) ))
  (( wait_s > 0 )) && { echo "Waiting ${wait_s}s so scenario 01 is outside the 240s correlation window..."; sleep "$wait_s"; }
fi

start_evidence scenario03
ok=0
for _ in $(seq 1 "$N"); do
  ssh -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=5 "$LAB_USER@$TARGET_IP" true && ok=$((ok+1))
  sleep 3
done
echo "$ok of $N logins succeeded" | tee "$OUT/result"
end_evidence
echo "Expect in the SIEM: only 5715 (level 3), no 40112 and no 100101."
