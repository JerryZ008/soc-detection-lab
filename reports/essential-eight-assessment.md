# Essential Eight Maturity Assessment — SOC Detection Lab
 
**Assessment date:** August 2026 (VMs); evidence collected again in a container rerun, December 2026 (section 3.9)
**Assessor:** Jerry Zhang
**Scope:** Self-built Linux SOC lab — 2× Ubuntu 22.04 hosts (`wazuh-lab`, `ubuntu-srv`),
SSH, nginx, and a Wazuh 4.x SIEM.
**Framework:** ASD Essential Eight Maturity Model.
 
---
 
## 1. Scope & Applicability Statement
 
This report assesses a self-built Linux security lab against the ASD Essential Eight
Maturity Model. **An important caveat governs the whole assessment:** the Essential
Eight was designed primarily for Microsoft Windows and Microsoft 365 environments.
Several mitigations (application control via AppLocker/WDAC, Office macro configuration,
user application hardening of Office/browsers) map awkwardly or not at all onto a Linux
environment.
 
Rather than force a score onto every control, this assessment states applicability
explicitly for each mitigation: **directly applicable** controls are scored against
evidence from the lab; **Windows-specific** controls are marked Not Applicable with a
justification and, where relevant, the Linux-equivalent control is noted. The intent is
to demonstrate correct use of the framework *including an understanding of its
boundaries* — not to inflate a score.
 
This is a learning lab, not a production environment. A low overall maturity is expected
and is not the point; the value is in the assessment method, the evidence, and the
prioritised remediation.
 
---
 
## 2. Methodology
 
- **Reference:** ASD Essential Eight Maturity Model (November 2023 version, the current version at the time of the December 2026 rerun).
- **Scoring:** each mitigation rated Maturity Level 0–3, supported by concrete evidence
  gathered from the lab hosts.
- **Evidence sources:** host configuration (`apt`, `sudoers`, SSH config,
  `unattended-upgrades`), and detection telemetry from the Wazuh SIEM. Since December
  2026 the configuration evidence is collected by `scripts/e8_evidence.sh`, which prints
  one PASS/FAIL line per check with the raw output under it.
- **Out of scope:** cloud identity is hosted separately in Microsoft Entra ID (assessed
  briefly under MFA, mitigation 7); this Linux lab does not cover it in full.
---
 
## 3. Control-by-Control Assessment
 
### 3.1 Application Control
**Applicability:** Partial (Windows-oriented). Linux equivalent: package-manager
restriction, AppArmor/SELinux enforcement.
**Current state:** No application allow-listing in place; AppArmor present but not in
strict enforcing mode for lab services.
**Maturity: Level 0.**
**Gap / remediation:** enable AppArmor enforcing profiles for exposed services (nginx,
sshd); document an approved-software baseline.
 
### 3.2 Patch Applications
**Applicability:** Applicable.
**Current state:** `wazuh-lab` fully patched (0 packages pending after
`apt update && apt upgrade`). `ubuntu-srv` has **55 packages pending** — only
`apt update` plus targeted agent/nginx installs were run, never a full upgrade.
**Maturity: Level 1.**
**Gap / remediation:** run full `apt upgrade` on `ubuntu-srv`; establish a consistent
patch window across both hosts.
 
### 3.3 Configure Microsoft Office Macro Settings
**Applicability:** **Not Applicable.** This control concerns Microsoft Office macro
execution, which does not exist in this Linux environment (no Office suite installed).
**Maturity: N/A.**
**Note:** correctly scoping this as N/A — rather than forcing a "Level 3" — is itself
part of applying the framework accurately.
 
### 3.4 User Application Hardening
**Applicability:** Partial (Windows/browser-oriented).
**Current state:** minimal attack surface (headless servers, no browser/Office); however
no formal hardening baseline documented.
**Maturity: Level 1.**
**Gap / remediation:** disable unnecessary services; document a hardening baseline.
 
### 3.5 Restrict Administrative Privileges
**Applicability:** Applicable.
**Current state:** several negative findings from the lab —
- `jerry` holds full admin (in `sudo`, `adm`, `lxd` groups) **with passwordless sudo**
  (`NOPASSWD:ALL` in `/etc/sudoers.d/90-jerry-lab`). *This NOPASSWD entry was added for
  lab automation and is not a system default — it is disclosed here as an
  assessment-of-the-as-built-state, not of a hardened baseline.*
- account `awong` (uid 1001) **still exists on `ubuntu-srv`** — the weak-password
  account that was compromised during brute-force testing (Alert #001).
**Maturity: Level 0.**
**Gap / remediation:** remove the `awong` account; remove the `NOPASSWD` entry so sudo
requires authentication; review group memberships against least privilege.
### 3.6 Patch Operating Systems
**Applicability:** Applicable.
**Current state:** both hosts run Ubuntu 22.04 with `unattended-upgrades` installed and
enabled (`Update-Package-Lists "1"`, `Unattended-Upgrade "1"`, timer enabled). **However**
`unattended-upgrades` by default applies only `-security` updates, not `-updates` (feature/
bug fixes) — which is why `ubuntu-srv` carries 55 pending non-security packages despite
automation being on.
**Maturity: Level 1** (automated security patching present; overall patch baseline lags,
no unified patch window).
**Gap / remediation:** bring `ubuntu-srv` current; extend the automation policy to cover
`-updates` where appropriate; define a patch cadence.
 
### 3.7 Multi-Factor Authentication
**Applicability:** Applicable.
**Current state:**
- SSH on the lab hosts uses key-based auth for `jerry`, **but password authentication
  remains enabled** — `awong` was compromised precisely because SSH accepted password
  login (Alert #001).
- A key alone is one factor (something you have), so key-only SSH is a step toward MFA,
  not MFA. No second factor is required on the lab hosts.
- Cloud identity in Microsoft Entra ID has **MFA enforced via Security Defaults** across
  all users (separate to this Linux lab).
**Maturity: Level 0** on the lab hosts (no MFA); MFA is enforced on the cloud identity
plane.
**Gap / remediation:** set `PasswordAuthentication no` in SSH (key-only) first, which
closes the brute-force vector demonstrated in Alert #001; then add a second factor for
SSH (for example a passphrase-protected hardware key, or key plus a one-time code).

### 3.8 Regular Backups
**Applicability:** Applicable.
**Current state:** no backup mechanism configured for either host or for the Wazuh data.
**Maturity: Level 0.**
**Gap / remediation:** implement scheduled backups of critical configuration and SIEM
data; test restoration.
 
### 3.9 Evidence from the December 2026 container rerun
In December 2026 the lab was rebuilt in containers (Ubuntu 22.04 target, with
`lab/setup_target.sh` recreating the August VM's as-built weaknesses) and
`scripts/e8_evidence.sh` was run on `ubuntu-srv` before and after
`scripts/harden.sh --apply`. Package counts differ from
August because the base image and the date differ.

| Check | Mitigation | Before hardening | After hardening |
|---|---|---|---|
| P1 no packages pending | Patch OS / Apps | FAIL (19 pending) | PASS (0 pending) |
| P3 auto-upgrade covers `-updates` | Patch OS | FAIL | FAIL |
| A1 compromised account `awong` removed | Restrict Admin | FAIL | PASS |
| A2 no passwordless sudo | Restrict Admin | FAIL | PASS |
| M1 SSH password login disabled | MFA (step toward) | FAIL | PASS |
| B1 scheduled backup job | Backups | FAIL | FAIL |

After hardening, key login still worked and password login was refused. P3 and B1 are
left as they are on purpose: `harden.sh` does not change the update policy or invent a
backup job. The ratings in section 4 describe the as-built state (before hardening).

---
 
## 4. Maturity Summary
 
| # | Mitigation | Applicability | Current Level | Target | Priority |
|---|---|---|---|---|---|
| 1 | Application Control | Partial | 0 | 1 | Medium |
| 2 | Patch Applications | Applicable | 1 | 2 | **High** |
| 3 | Office Macro Settings | N/A | — | — | — |
| 4 | User Application Hardening | Partial | 1 | 2 | Low |
| 5 | Restrict Admin Privileges | Applicable | 0 | 2 | **High** |
| 6 | Patch Operating Systems | Applicable | 1 | 2 | **High** |
| 7 | Multi-Factor Authentication | Applicable | 0 | 1 | **High** |
| 8 | Regular Backups | Applicable | 0 | 1 | Medium |
 
---
 
## 5. Gap Analysis & Remediation Roadmap
 
Prioritised, with the four highest-impact / lowest-effort items first (quick wins):
 
| Gap | Remediation | Mitigation | Effort |
|---|---|---|---|
| `ubuntu-srv` 55 pending updates | Run full `apt upgrade`; extend auto-update to `-updates` | Patch OS / Apps | Low |
| Compromised `awong` account still present | Remove the account | Restrict Admin / MFA | Low |
| Passwordless sudo for `jerry` | Remove `NOPASSWD` — require authentication | Restrict Admin | Low |
| SSH permits password auth | Set `PasswordAuthentication no` (key-only), then add a second factor | MFA | Low |
 
These four map directly to the negative findings surfaced by the detection lab:
Alert #001's successful compromise was only possible *because* of items 2–4 in this
table. **The detection side (SIEM, custom rules, triage) proved the attack; the E8
assessment explains the configuration weaknesses that let it succeed.** That linkage —
detection findings driving hardening priorities — is the core value of pairing the two.
 
---
 
## 6. Conclusion
 
As a learning environment, the lab sits at low overall maturity, which is expected. The
assessment demonstrates: correct application of the Essential Eight model, including
principled Not-Applicable scoring for Windows-specific controls; evidence-based rating
of each applicable mitigation; and a prioritised, actionable remediation roadmap tied to
real findings from the detection lab. The four quick-win items would materially raise
maturity across Patch and Restrict Admin, take the first step toward MFA, and close the exact weaknesses
that made the lab's simulated compromise succeed.

*This assessment was conducted on a personal lab environment for skills demonstration.*
