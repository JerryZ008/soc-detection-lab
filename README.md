# SOC Detection Lab — Wazuh SIEM, Custom Detections & Essential Eight

> A self-built blue-team lab: deploy a SIEM, run real attacks against a monitored host,
> triage the resulting alerts, write and test a custom detection rule, and assess the
> environment against the ASD Essential Eight.
>
> The focus is **security operations** — watching a live environment, judging real vs.
> false alerts, escalating or closing with justification, and turning findings into
> detection and hardening improvements.

**Stack:** Wazuh 4.14.7 (SIEM) · Ubuntu 22.04 · hydra · gobuster · Microsoft Entra ID (identity)

**Where the numbers come from.** I first ran the lab on two VMs in August 2026. In
December 2026 I rebuilt it so every claim maps to a script, and **reran everything in
containers** (same Wazuh version, same IPs, same scripts). Unless a line says
"August 2026", the numbers below are from that **December 2026 container rerun**.
The scripts, the rule revision and the container rerun were built with help from an AI
assistant (Claude); I reviewed and merged each change. See [`REPRODUCE.md`](REPRODUCE.md)
to run it yourself.

---

## Environment

| Host | Role | Detail |
|---|---|---|
| `wazuh-lab` (192.168.127.131) | SIEM + attack host | Wazuh 4.14.7 manager; hydra/gobuster run from here |
| `ubuntu-srv` (192.168.127.132) | Monitored target | Wazuh agent 001 (reads the systemd journal by default), sshd, nginx |

Attacks originate from the SIEM host against the monitored target; detection is via the
agent on `ubuntu-srv`. In August these were two Ubuntu VMs on Apple Silicon; in the
December rerun they were Docker containers (the target runs systemd, so the agent reads
the journal as it does on a VM).

**Scope note:** this lab is Linux-only. Windows/AD/Sysmon detections are intentionally
out of scope due to Apple-Silicon virtualisation constraints (no ARM64 Windows Server
eval image). Cloud identity is handled separately in Microsoft Entra ID (MFA enforced via
Security Defaults).

![Wazuh agent connected and reporting](screenshots/wazuh-agents.png)

---

## What this lab demonstrates

Three attack scenarios, each producing a triage note with a different verdict — because
real L1 work is not "everything is an attack"; the skill is telling them apart and
justifying the call.

| # | Scenario | Key alerts (Dec 2026 rerun) | Verdict | Action | Triage |
|---|---|---|---|---|---|
| 01 | SSH brute force (hydra) | 5763 (L10) → 40111 (L10) → **100101 (L13)** | **True positive — compromised** | Escalate | [alert-001](triage/alert-001-ssh-bruteforce.md) |
| 02 | Web directory enumeration (gobuster) | 31151 (L10) ×134, 31101 ×1,632 | **True positive — recon** | Monitor only | [alert-002](triage/alert-002-web-enumeration.md) |
| 03 | High-frequency key logins (automation) | 5715 (L3) ×20 only | **False positive** | Close | [alert-003](triage/alert-003-benign-automation.md) |

One escalation, one monitor-only, one close — a realistic distribution across the L1
judgement spectrum.

---

## The core finding — a custom rule that hid a built-in one

**What I saw in August 2026.** The SSH brute force succeeded (weak-password account
`awong` was compromised, confirmed in `auth.log`), yet I found no high-severity alert on
the successful login. I wrote a first version of rule 100101 to "close the gap": a
successful login (5715) after a brute-force alert (5763) from the same IP.

**What testing showed in December 2026.** The gap was not where I thought:

1. Wazuh already ships rule **40112** (level 12): "multiple authentication failures
   followed by a success" from the same IP. With built-in rules only, it fires on the
   brute-force-then-login sequence.
2. My first 100101 used `if_matched_sid 5763`. In Wazuh 4.14, once any rule references
   5763 that way, analysisd keeps 5763 events only in that rule's list, so **40112 could
   no longer see them**. My rule silently disabled the built-in detection.
3. Why August showed no high alert is **not reproduced**. In the container rerun every
   sshd event was delivered and the chain fired every time. The cause of the August
   result is unknown.

The revised rule builds on 40112 instead of replacing it, and adds the account check
the first version lacked — [`detections/local_rules.xml`](detections/local_rules.xml):

```xml
<rule id="100101" level="13" timeframe="240">
  <if_sid>40112</if_sid>                                   <!-- built-in: failures then success, same IP -->
  <if_matched_group>authentication_failures</if_matched_group>
  <same_srcip />
  <same_user />                                            <!-- the guessed account is the one that logged in -->
  <description>sshd: brute force followed by successful login to the same account - likely compromise</description>
  <mitre><id>T1110.001</id><id>T1078</id></mitre>
</rule>
```

| Test (`detections/tests/`, `wazuh-logtest` on 4.14.7) | Result |
|---|---|
| Brute force on awong, then awong logs in from the same IP | **100101 (L13)** |
| Brute force on awong, then jerry logs in from the same IP | 40112 (L12), left for the analyst |
| Brute force on awong, then awong logs in from another IP | 5715 (L3) |
| Key logins with no failures | 5715 (L3) |

`scripts/test_rules.sh` passes 4 of 4, and `scripts/experiment_ab.sh` shows the A/B:
built-in rules alone give 40112; with the first 100101 installed, that alert disappears.

![Custom rule 100101 firing in wazuh-logtest](screenshots/logtest-100101.png)
*Screenshot from August 2026, first version of the rule.*

---

## Two detection-engineering lessons

**1. Test a custom rule against the built-in rules, not just against itself.** The first
100101 fired correctly in logtest, so it looked right. Only an A/B run with and without
it showed it had switched off 40112. A rule that passes its own test can still remove
coverage elsewhere.

**2. The log source decides reliability, and the bottleneck may be the agent.** In the
December container rerun, sshd events were delivered in full whether the agent read the
journal or `auth.log` (failed 31/31 and accepted 3/3 on the journal; failed 30/30 and
accepted 1/1 on `auth.log`). The web scan was the opposite: gobuster sent 4,614 requests
in about a second and the agent's log collector dropped 2,843 nginx events, so only
about 38% reached the SIEM. In August I recorded the reverse pattern (SSH success events
1 of 12, nginx lossless); I could not reproduce that and do not know its cause. What
both runs agree on: count delivery at the source (`scripts/count_delivery.sh`) before
trusting what the SIEM shows.

---

## Essential Eight assessment

The lab is assessed against the ASD Essential Eight Maturity Model (November 2023) —
[`reports/essential-eight-assessment.md`](reports/essential-eight-assessment.md).
It states applicability per control (Windows-specific mitigations scored N/A rather than
inflating a number), rates each applicable mitigation against evidence collected by
`scripts/e8_evidence.sh`, and ties the top gaps back to the detection findings: the
weaknesses that let Alert #001's compromise succeed (weak-password account, password
SSH auth, passwordless sudo, patch lag) are the top remediation items. In the December
rerun, `scripts/harden.sh --apply` turned four of the six checks from FAIL to PASS.

**Detection proves the attack; the E8 assessment explains the configuration weaknesses
that let it succeed.**

---

## Detection evidence

Screenshots below are from the August 2026 VM run.

![SSH brute force alerts, rule 5763](screenshots/ssh-alert.png)

![Web enumeration alerts, rule 31151](screenshots/webscan-alert.png)

---

## Repository structure

```
soc-detection-lab/
├── README.md
├── REPRODUCE.md                        how to rerun every claim, step by step
├── lab.env.example                     lab settings (copy to lab.env)
├── triage/
│   ├── alert-001-ssh-bruteforce.md     true positive → escalate
│   ├── alert-002-web-enumeration.md    true positive (recon) → monitor
│   └── alert-003-benign-automation.md  false positive → close
├── detections/
│   ├── local_rules.xml                 custom rule 100101
│   └── tests/                          4 sample logs + expected results
├── scripts/                            rule tests, A/B experiment, delivery count, E8 evidence, hardening
├── scenarios/                          the three attack scenarios (refuse any target outside the lab)
├── lab/                                target setup and log-source switch
├── evidence/                           outputs saved by the scripts
├── reports/
│   └── essential-eight-assessment.md   E8 maturity assessment
└── screenshots/
```

---

## Ethics

All attacks were performed against my own lab hosts on an isolated network (VMs in
August 2026, containers in December 2026). No production systems were involved. The
scenario scripts refuse any target outside the lab network. Weak credentials used for
demonstration are not reproduced here.

---

*Personal skills-development lab. Canberra, 2026.*
