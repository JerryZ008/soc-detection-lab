#!/usr/bin/env bash
# Purpose: answer "did the brute force succeed?" from the target's own sshd log, not from the SIEM.
# Runs on: the target (ubuntu-srv). Arg 1: start time, e.g. "2026-12-20 19:00" (default: 1 hour ago).
# Output:  failed and accepted logins per user and source IP, then a one-line verdict.
set -euo pipefail
SINCE=${1:-"1 hour ago"}
# Why journalctl: it reads sshd's messages at the source, before any forwarding that could drop them.
journalctl _COMM=sshd --since "$SINCE" --no-pager -o cat 2>/dev/null |
awk '
  /Failed password for/   { u=$0; sub(/.*Failed password for (invalid user )?/,"",u); split(u,a," "); f[a[1]" "a[3]]++ }
  /Accepted [a-z]+ for/   { u=$0; sub(/.*Accepted [a-z]+ for /,"",u); split(u,a," "); s[a[1]" "a[3]]++ }
  END {
    printf "%-12s %-16s %8s %9s\n", "user", "source_ip", "failed", "accepted"
    for (k in f) seen[k]=1; for (k in s) seen[k]=1
    for (k in seen) { split(k,b," "); printf "%-12s %-16s %8d %9d\n", b[1], b[2], f[k], s[k]
      if (f[k] >= 8 && s[k] > 0) hit = hit b[1] " from " b[2] "; " }
    if (hit) print "VERDICT: compromised. Accepted login after 8+ failures: " hit
    else     print "VERDICT: no account had a successful login after 8+ failures from the same IP."
  }'
