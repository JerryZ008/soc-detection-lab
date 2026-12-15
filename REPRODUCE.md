# Reproducing the lab

Every claim in the README, the triage notes and the E8 report maps to a script below and to the
output it saves in `evidence/`. Numbers in the docs are updated only from those saved outputs.

## Lab

| Host | Role | Runs |
|---|---|---|
| `wazuh-lab` 192.168.127.131 | Wazuh 4.14.7 manager (all-in-one), attack host | `scripts/test_rules.sh`, `scripts/experiment_ab.sh`, `scenarios/*`, `scripts/count_delivery.sh` |
| `ubuntu-srv` 192.168.127.132 | Monitored target, Wazuh agent 001, sshd, nginx | `lab/*`, `scripts/confirm_auth.sh`, `scripts/e8_evidence.sh`, `scripts/harden.sh` |

Both are Ubuntu 22.04 VMs on an isolated host-only network. The scenario scripts refuse any
target other than `TARGET_IP`, and `TARGET_IP` must be a private address inside `LAB_CIDR`.

Setup on both hosts: put this repository on the VM, then `cp lab.env.example lab.env` and edit it.
The attack host needs `hydra`, `gobuster` and a dirb `common.txt` wordlist (`sudo apt install hydra gobuster dirb`).

If the VMs are gone, build them from scratch: Wazuh's all-in-one install on `wazuh-lab`
(https://documentation.wazuh.com/4.14/quickstart.html), the Wazuh agent on `ubuntu-srv` pointed at
`wazuh-lab`, then `sudo lab/setup_target.sh` on `ubuntu-srv`.

## 1. Detection rules (no attack traffic)

On `wazuh-lab`:

```bash
sudo cp detections/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo systemctl restart wazuh-manager
scripts/experiment_ab.sh    # A: built-in rules only, B: with 100101 (restores your rules file afterwards)
scripts/test_rules.sh       # 4 fixed samples, expected results in detections/tests/expected.tsv
```

Expected on 4.14.7: A = 40112, B = 100101, and 4 of 4 tests pass.

| Sample | Expected | Tests |
|---|---|---|
| 01 brute force on awong, then awong logs in from the same IP | 100101 (level 13) | true positive |
| 02 brute force on awong, then jerry logs in from the same IP | 40112 (level 12) | `same_user` |
| 03 brute force on awong, then awong logs in from another IP | 5715 (level 3) | `same_srcip` |
| 04 ten key logins, no failures | 5715 only | volume alone does not alert |

Cases 01 to 03 also require 5763 to have fired, so a "did not fire" result cannot come from a log
line that was never decoded.

## 2. Scenarios and delivery

```bash
# wazuh-lab
date -u +%Y-%m-%dT%H:%M:%SZ          # note this start time, call it T1
scenarios/01_ssh_bruteforce.sh
scenarios/02_web_enum.sh
scenarios/03_benign_automation.sh    # waits until scenario 01 is 5 minutes old
scripts/count_delivery.sh T1         # target sshd events vs. SIEM alerts

# ubuntu-srv
scripts/confirm_auth.sh "<T1 in local time, e.g. 2026-12-20 19:00>"
```

Then switch the agent from journald to `/var/log/auth.log` and measure again:

```bash
# ubuntu-srv
sudo lab/switch_log_source.sh        # --revert puts the original ossec.conf back
# wazuh-lab: note a new start time T2, rerun scenario 01, then
scripts/count_delivery.sh T2
```

Why: on a host that has `journalctl`, the 4.14 agent installer collects journald and skips
`/var/log/auth.log` (`src/init/inst-functions.sh` in the Wazuh source). The original run saw 1 of 12
successful logins arrive. The two measurements show whether the log source explains that.

## 3. Essential Eight evidence and hardening

```bash
# ubuntu-srv, then wazuh-lab
sudo scripts/e8_evidence.sh
# ubuntu-srv only
sudo scripts/harden.sh --apply       # stops first if jerry has no sudo password or no SSH key
sudo scripts/e8_evidence.sh          # P1, A1, A2 and M1 should change from FAIL to PASS
```

`harden.sh` turns off SSH password login. Keep your current SSH session open and test a new
key-based login before closing it.

## Re-running scenario 01 after hardening

`harden.sh` removes `awong`. Run `sudo lab/setup_target.sh` to put the weak account back first.
It picks a new random password from `lab/weak-passwords.txt` and never prints or saves it.
