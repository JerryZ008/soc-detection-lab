# Alert #002 — Web Directory Enumeration Against ubuntu-srv

**Run:** rerun in containers, December 2026 (2026-12-15 10:13:58 UTC, about one second).
The August 2026 VM run is summarised at the end.
**Wazuh rule:** 31151 (level 10) "Multiple web server 400 error codes from same source ip" ×134
**Supporting rules:** 31101 (per-request 400-class error) ×1,632, 31516 (suspicious URL
access) ×3, 31104 (common web attack) ×1
**MITRE ATT&CK:** T1595.003 — Active Scanning: Wordlist Scanning
**Source IP:** 192.168.127.131 (gobuster 2.0.1, Ubuntu 22.04 package)
**Target:** ubuntu-srv 192.168.127.132, nginx, http/80 (agent 001)

## What triggered it
A single source sent 4,614 HTTP requests in about a second, one for each line of the
dirb `common.txt` wordlist (`/.bash_history`, `/.ssh`, `/.config` …), and almost all
returned 404. That is automated directory/content discovery, not user browsing.

## Analysis
- **Intent:** clearly automated (4,614 requests in about a second) wordlist scan —
  reconnaissance, the earliest stage of an attack chain.
- **Success:** gobuster found no path (its results file is empty). No configuration
  files, backups or admin interfaces were exposed.
- **Wazuh classification:** beyond the volumetric 404 rule, Wazuh flagged 3 paths as
  "suspicious URL access" and 1 as a "common web attack" pattern — signal that the scan
  targeted known-sensitive filenames.
- **Detection reliability:** the SIEM did not see the whole scan. The agent's log
  collector dropped 2,843 of 4,615 nginx events during the burst, so about 38% were
  delivered. The alert still fired because 31151 needs only a handful of errors, but
  counting the scan's size from SIEM data alone would undercount it by more than half.
  Compare Alert #001, where every sshd event was delivered.

## Verdict
**True positive (reconnaissance) — low impact, no compromise. Monitor, do not escalate.**

Genuinely malicious in intent but low in consequence: pure enumeration, nothing
exposed. Escalating every scan would bury an L2 team in noise. Correct L1 action is to
log, watchlist the source, and escalate only if activity progresses beyond enumeration.

## Action taken
1. Logged source and pattern; added 192.168.127.131 to a watchlist for follow-on activity.
2. Set escalation trigger: any non-404 success to a sensitive path from this source, or
   a shift from enumeration to exploitation attempts.
3. No immediate escalation.

## Notes for tuning
Severity (level 10 on the aggregate rule) is proportionate. A correlation rule that
escalates when the *same* source moves from 404-heavy scanning to a successful 200 on
a sensitive (non-root) path would add real value, in the same way 100101 builds on
40112 for SSH. Separately, the agent's event queue and rate limits are worth tuning so a
burst does not drop most of the evidence.

## August 2026 VM run (for comparison)
The original run (around 2026-08-15 09:59:28 UTC, gobuster 3.6, 20 threads) recorded
about 4,615 requests, one non-404 response (HTTP 200 on `/`), 31516 ×13 and 31104 ×5. At
the time the nginx log looked lossless; the container rerun did not reproduce that.
