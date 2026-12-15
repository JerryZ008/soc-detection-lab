#!/usr/bin/env bash
# Purpose: switch the agent's log source from journald to /var/log/auth.log + /var/log/syslog (or back with --revert),
#          so count_delivery.sh can be measured before and after.
# Runs on: the target (ubuntu-srv), with sudo. Restarts wazuh-agent.
# Output:  the localfile blocks now in ossec.conf. A backup is kept as ossec.conf.before-switch.
set -euo pipefail
CONF=/var/ossec/etc/ossec.conf
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
if [[ "${1:-}" == --revert ]]; then
  cp /var/ossec/etc/ossec.conf.before-switch "$CONF"
else
  [[ -f "$CONF.before-switch" ]] || cp "$CONF" "$CONF.before-switch"
  # Why: on a host with journalctl, the 4.14 agent installer collects journald and skips auth.log
  # (src/init/inst-functions.sh). Reading both would double-count, so replace one with the other.
  python3 - "$CONF" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
block = re.compile(r"\s*<localfile>\s*<log_format>journald</log_format>\s*<location>journald</location>\s*</localfile>")
files = "".join(f"\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>{f}</location>\n  </localfile>\n"
                for f in ("/var/log/auth.log", "/var/log/syslog") if f"<location>{f}</location>" not in s)
if not block.search(s): sys.exit("No journald localfile block found; nothing changed.")
open(p, "w").write(block.sub(files, s, count=1))
PY
fi
systemctl restart wazuh-agent
grep -A2 '<localfile>' "$CONF" | grep -E 'log_format|location'
