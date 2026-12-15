#!/usr/bin/env bash
# Purpose: experiment A/B. Replay sample 01 with built-in rules only (A), then with this repo's rules (B).
# Runs on: the Wazuh manager (wazuh-lab), with sudo. Restarts wazuh-manager twice, restores the rules file.
# Output:  the rule that fired for the final login in A and in B, plus full logs in evidence/experiment_ab-<time>/.
set -euo pipefail
cd "$(dirname "$0")/.."
RULES=/var/ossec/etc/rules/local_rules.xml
OUT="evidence/experiment_ab-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$OUT"
sudo cp "$RULES" "$OUT/local_rules.before.xml"
trap 'sudo cp "$OUT/local_rules.before.xml" "$RULES"; sudo systemctl restart wazuh-manager' EXIT

run() {  # $1 = label, $2 = rules file to install
  sudo cp "$2" "$RULES"; sudo chown wazuh:wazuh "$RULES"
  sudo systemctl restart wazuh-manager; sleep 20   # Why: logtest needs analysisd fully loaded
  # shellcheck disable=SC2024  # intended: read the sample and write evidence as the normal user
  sudo /var/ossec/bin/wazuh-logtest < detections/tests/01_bruteforce_then_success.log > "$OUT/$1.txt" 2>&1
  id=$(grep -E "^[[:space:]]+id: '" "$OUT/$1.txt" | tail -1 | grep -oE '[0-9]+' || true)
  echo "$1: final login matched rule ${id:-NONE (check $OUT/$1.txt and ossec.log)}"
}

# Why A keeps only Wazuh's own example rule: it shows what the shipped ruleset does on its own.
# (An empty <group> is rejected by analysisd, so the stock example rule stays.)
cat > "$OUT/builtin_only.xml" <<'XML'
<group name="local,syslog,sshd,">
  <rule id="100001" level="5">
    <if_sid>5716</if_sid>
    <srcip>1.1.1.1</srcip>
    <description>sshd: authentication failed from IP 1.1.1.1.</description>
  </rule>
</group>
XML
run A_builtin_only "$OUT/builtin_only.xml" | tee "$OUT/summary.txt"
run B_with_100101 detections/local_rules.xml | tee -a "$OUT/summary.txt"
echo "Expected on 4.14.7: A = 40112, B = 100101. Evidence: $OUT"
