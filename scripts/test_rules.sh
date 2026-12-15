#!/usr/bin/env bash
# Purpose: replay the fixed log samples in detections/tests through wazuh-logtest and check which rule fires.
# Runs on: the Wazuh manager (wazuh-lab), with sudo. No attack traffic is generated.
# Output:  PASS/FAIL per case on screen; full logtest output in evidence/test_rules-<time>/.
set -euo pipefail
cd "$(dirname "$0")/.."
LOGTEST=${LOGTEST:-"sudo /var/ossec/bin/wazuh-logtest"}   # override to test against a container
OUT="evidence/test_rules-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$OUT"
pass=0; fail=0

while IFS=$'\t' read -r sample expected need5763 _what; do
  [[ -z "$sample" || "$sample" == \#* ]] && continue
  # Why: each logtest run is a fresh session, so correlation state from one case cannot leak into the next.
  $LOGTEST < "detections/tests/$sample" > "$OUT/${sample%.log}.txt" 2>&1
  # logtest prints one "id: 'NNNN'" line per event under Phase 3; keep them in order.
  chain=$(grep -E "^[[:space:]]+id: '" "$OUT/${sample%.log}.txt" | sed -E "s/.*id: '([0-9]+)'.*/\1/" | tr '\n' ' ' || true)
  last=$(awk '{print $NF}' <<<"$chain")
  ok=yes
  [[ "$last" == "$expected" ]] || ok=no
  # Why: a "did not fire" result only means something if the brute-force rule did fire first.
  # Otherwise a decoding problem would make the test pass for the wrong reason.
  if [[ "$need5763" == yes ]] && ! grep -qw 5763 <<<"$chain"; then ok=no; fi
  if [[ "$ok" == yes ]]; then pass=$((pass+1)); r=PASS; else fail=$((fail+1)); r=FAIL; fi
  printf '%s  %-34s expected %-6s got %-6s 5763 seen: %s\n' "$r" "$sample" "$expected" "$last" \
    "$(grep -qw 5763 <<<"$chain" && echo yes || echo no)" | tee -a "$OUT/summary.txt"
done < detections/tests/expected.tsv

echo "passed $pass, failed $fail. Evidence: $OUT" | tee -a "$OUT/summary.txt"
[[ $fail -eq 0 ]]
