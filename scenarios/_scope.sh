#!/usr/bin/env bash
# Purpose: shared scope check, sourced by every scenario script. Not run directly.
# Runs on: the attack host (wazuh-lab).
# Output:  exits with an error unless the target is the lab target inside LAB_CIDR.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lab.env" 2>/dev/null || { echo "Copy lab.env.example to lab.env and edit it first." >&2; exit 1; }

require_lab_target() {  # $1 = IP the scenario is about to hit
  # Why: an attack script must never be pointed at anything but the lab target, even by a typo.
  [[ "$1" == "$TARGET_IP" ]] || { echo "Refusing: $1 is not TARGET_IP ($TARGET_IP)." >&2; exit 2; }
  python3 - "$1" "$LAB_CIDR" <<'PY' || { echo "Refusing: $1 is outside $LAB_CIDR or not a private address." >&2; exit 2; }
import ipaddress, sys
ip, net = ipaddress.ip_address(sys.argv[1]), ipaddress.ip_network(sys.argv[2], strict=False)
sys.exit(0 if ip in net and ip.is_private and net.is_private else 1)
PY
}

start_evidence() {  # $1 = scenario name; sets OUT and records the start time (UTC)
  OUT="$ROOT/evidence/$1-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$OUT"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/start_utc"
}
end_evidence() { date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/end_utc"; echo "Evidence: $OUT"; }
