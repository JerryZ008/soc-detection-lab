# Alert #003 — High-Frequency Successful Authentication (Benign Automation)

**Run:** rerun in containers, December 2026 (2026-12-15 10:17:23–10:18:26 UTC, about a minute).
The August 2026 VM run is summarised at the end.
**Wazuh rule:** 5715 (level 3) "sshd: authentication success" ×20
**Source IP:** 192.168.127.131 (single source)
**Target:** ubuntu-srv 192.168.127.132 (agent 001)
**Account:** jerry (key-based, single account)

## What triggered it
20 successful SSH key logins from one source against ubuntu-srv in about a minute, all
20 delivered to the SIEM. On volume alone this superficially resembles credential
stuffing with valid credentials, or an attacker operating with a stolen key.

Wazuh raised **only** rule 5715 (level 3) ×20 — no 40112, no 100101, no frequency-based
or high-severity alert. The default ruleset has no "multiple successful logins"
frequency rule *by design*, because high-frequency success is almost always automation
(monitoring / CI / health checks) and such a rule would be nearly all false positives.

## Analysis
Three hard indicators, each ruling out an attacker:
- **All successful, zero failures.** A real intrusion almost always leaves
  failed/anomalous states nearby (unlike Alert #001, which had 30 failures first).
  Clean success from the first try is the signature of a process using credentials it
  already legitimately holds.
- **Single known account, single source.** Not the multi-user / multi-host spread
  typical of credential stuffing.
- **Fixed regular interval (about every 3 seconds) and identical behaviour.** Same
  account, same key, same session shape, no command variation, no path probing between
  sessions. A person does not authenticate on a metronome; an attacker would show
  exploratory behaviour.
Attributed to an automated health-check script (`scenarios/03_benign_automation.sh`).

## Verdict
**False positive — benign automation. Close, do not escalate.**

The instructive point is *why* it looked suspicious: volume alone is a weak signal.
Regularity and behavioural uniformity are what distinguish automation from an attacker
with working credentials.

## Action taken
Closed, no escalation. Documented the automation as a known-good baseline so a future
analyst seeing the same pattern has the context.

## Notes for tuning — rule 100101 and other accounts
This scenario exposed a false-positive surface in the first version of rule 100101
(August 2026). That version correlated on `same_srcip` only, **not on user**: a brute
force against `awong` followed by a legitimate login as `jerry` from the same IP would
have been flagged as a compromise.

**Fixed in December 2026.** The current 100101 adds `same_user`, so it fires only when
the account that logged in is the account that was guessed. The test sample
`detections/tests/02_other_user_same_ip.log` covers exactly this case: it now gives
40112 (level 12) for the analyst to check, not 100101.

More generally: do not whitelist the source IP outright (that would hide a real
attacker on that host). Baseline the automation's pattern — timing, account, session
shape — and alert on deviation. **Baseline the behaviour, alert on the anomaly.**

## August 2026 VM run (for comparison)
The original run (2026-08-15 10:06:22–10:07:16 UTC) recorded 19 logins at about
3-second intervals, also as 5715 (level 3) only.
