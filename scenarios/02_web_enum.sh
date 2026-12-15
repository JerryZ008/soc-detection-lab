#!/usr/bin/env bash
# Purpose: scenario 02, web directory enumeration against nginx on the lab target (gobuster).
# Runs on: the attack host (wazuh-lab), against TARGET_IP only.
# Output:  evidence/scenario02-<time>/ with request count, status-code counts and start/end time.
# shellcheck source=scenarios/_scope.sh
source "$(dirname "$0")/_scope.sh"
require_lab_target "${1:-$TARGET_IP}"
command -v gobuster >/dev/null || { echo "Install gobuster first: sudo apt install gobuster" >&2; exit 1; }
WL=${WORDLIST:-}
for w in /usr/share/wordlists/dirb/common.txt /usr/share/dirb/wordlists/common.txt; do [[ -z "$WL" && -f $w ]] && WL=$w; done
[[ -f "$WL" ]] || { echo "No dirb common.txt found; sudo apt install dirb, or set WORDLIST=" >&2; exit 1; }

start_evidence scenario02
wc -l < "$WL" > "$OUT/wordlist_lines"
# Why -s 200,204,301,302,403: record only what exists; the 404s are what the SIEM counts.
# Why two forms: Ubuntu 22.04's apt package is gobuster 2.x (-m dir); Kali and newer use 3.x (dir).
codes=200,204,301,302,403; touch "$OUT/found.txt"
if gobuster dir -h >/dev/null 2>&1; then
  gobuster dir -u "http://$TARGET_IP/" -w "$WL" -t 20 -q --no-error -o "$OUT/found.txt" -s "$codes" -b "" || true
else
  gobuster -m dir -u "http://$TARGET_IP/" -w "$WL" -t 20 -q -o "$OUT/found.txt" -s "$codes" || true
fi
end_evidence
echo "Paths that existed: $(wc -l < "$OUT/found.txt"). Expect in the SIEM: 31101 per request, then 31151 (level 10)."
