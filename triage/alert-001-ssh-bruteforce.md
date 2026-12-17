# Alert #001 — SSH Brute Force Against ubuntu-srv (Successful Compromise)

**Run:** rerun in containers, December 2026 (2026-12-15 10:11:31–10:12:23 UTC, 52 seconds).
The August 2026 VM run is summarised at the end.
**Wazuh rules:** 5763 (level 10) "sshd: brute force trying to get access to the system"
→ 40111 (level 10) "multiple authentication failures"
→ **100101 (level 13) "brute force followed by successful login to the same account"**
**Supporting rule:** 5760 (level 5) per failed login
**MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing; T1078 — Valid Accounts
**Source IP:** 192.168.127.131 (attack host)
**Target:** ubuntu-srv 192.168.127.132, ssh/22 (Wazuh agent 001, reading the systemd journal)
**Targeted account:** awong

## What triggered it
hydra made 30 password guesses against one account (`awong`) from one source in 52
seconds, four in parallel. Wazuh raised 5763 once eight failures from the same IP fell
inside 120 seconds, then 40111. When the guess hit, the successful login to the same
account from the same IP raised 100101 at level 13. The rate and the single target
account rule out a locked-out user: this is automated password guessing.

## Analysis
- **Rate:** 30 guesses in 52 seconds — automated tooling (hydra).
- **Pattern:** repeated guesses against one account — password guessing against a
  known/enumerated user, consistent with T1110.001.
- **Source:** 192.168.127.131, with no legitimate prior auth history as `awong`.
- **Compromise confirmed.** hydra reported a valid pair, the target journal shows an
  accepted password login for `awong` from .131, and 100101 fired for that login.
- **Delivery checked at the source** (`scripts/count_delivery.sh`): failed logins
  31 on the target / 31 in the SIEM, accepted logins 3 / 3. Repeated with the agent
  reading `auth.log` instead of the journal: failed 30 / 30, accepted 1 / 1, and the
  same 5763 → 40111 → 100101 chain.

## Verdict
**True positive — brute force SUCCEEDED. Account `awong` is compromised.**

## Action taken
1. Confirmed the compromise on the host: accepted password login for `awong` right
   after the burst (`scripts/confirm_auth.sh` shows the same on any rerun).
2. Would immediately disable/reset `awong`, terminate active sessions, and hunt for
   post-access activity (new processes, persistence, lateral movement).
3. Escalate to L2 with source IP, timeframe, and confirmation of successful login.
4. Hardening tracked in the E8 report (remove `awong`, key-only SSH).

## Notes for tuning — rule 100101
Built-in rule 40112 (level 12) already flags "authentication failures followed by a
success" from the same IP, whatever the account. Rule 100101 is a child of 40112 that
adds `same_user`: it raises the alert to level 13 only when the account that logged in
is the account being guessed. A login to a different account from the same IP stays at
40112 for the analyst to check (see alert-003).

The first version of 100101 (August 2026) matched 5763 with `if_matched_sid`. Testing in
December showed that this stops 40112 from seeing 5763 events at all, so it removed a
built-in detection. Details and the A/B test are in the README.

## August 2026 VM run (for comparison)
The original run (2026-08-15 08:59:52–09:00:44 UTC) recorded 32 failed attempts, 43
alerts including 5763, 2502, 5551 and 40111 at level 10, and 2 accepted logins for
`awong` in `auth.log`. At the time I found no high-severity alert on the successful
login. The container rerun did not reproduce that; its cause is unknown.
