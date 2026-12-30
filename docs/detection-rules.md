# Detection rules v1.0

A finding is an investigation lead. Verify identity, system context and business
activity independently. No rule establishes compromise or initiates a response.
All six rules are enabled by default.

| Rule | Default condition | Group | Severity |
| --- | --- | --- | --- |
| LS-001 | 5 authentication failures in 60 s | IP, account, host | medium |
| LS-002 | Failures for 5 distinct accounts in 300 s | IP | high |
| LS-003 | Success with at least 3 preceding failures in 300 s | IP, account, host | high |
| LS-004 | Success outside weekday 08:00–18:00 UTC | One observation | low |
| LS-005 | 5 SSH failures in 60 s | IP, host | medium |
| LS-006 | 20 firewall denials in 60 s | IP | medium |

## Shared semantics

Authentication means the exact v1 action `login`, `ssh_password` or
`ssh_publickey` with the appropriate success or failure outcome. Unknown
outcomes cannot count as authentication failures. IP grouping uses normalized
IPv4 or IPv6. Usernames and hosts are case-sensitive. Only LS-004 can operate
without an IP. Where permitted, a missing account or host is grouped only with
other missing values. This can combine unrelated attempts. Inspect data quality
before escalation.

The sliding interval includes both endpoints. A failure exactly 60 seconds old
still contributes to a 60-second window. LS-001, LS-002, LS-005 and LS-006
emit on crossing from below to at least the threshold. Additional observations
above threshold do not emit again until expiry drops the count below threshold.
Each finding captures the state at its trigger. Counts do not grow afterward.

## LS-001 · Repeated authentication failures

Five failed logins at seconds 0, 10, 20, 30 and 60 for one context trigger
a lead. Splitting them across hosts does not. Check for a stale stored password
or a retrying service. When LS-005 is enabled it owns SSH bursts. Disabling
LS-005 routes SSH failures through LS-001's account-specific grouping.

## LS-002 · Possible password spraying

Five different named accounts from one IP may qualify across hosts. Twenty
retries for one user still count as one distinct account. Missing usernames
and SSH public-key attempts are excluded. The explanation gives the distinct
count while `observed_count` includes repeated qualifying attempts.
Check whether the IP represents a common gateway, proxy or outage. A shared
password cannot be established from these logs. A distributed or slow pattern
may never cross the threshold.

## LS-003 · Success following failures

Require all three grouping fields. Three failed sign-ins and a subsequent
success within five minutes qualify even across authentication methods.
Each success clears that exact sequence, including below-threshold failures.
A success by a different user or host does not consume it. With equal timestamps
the success must appear later in file order. The observed count includes the
success in addition to failures. Review MFA records, session history and user
confirmation. A corrected typo is a common alternative explanation.

## LS-004 · Off-hours authentication

Evaluate each distinct success against its configured local wall time.
Start is inclusive and end exclusive. By default Saturday and Sunday are
nonworking days. For an overnight shift the day of the start controls both
portions. Friday 22:00 through Saturday 05:59 is working time on a weekday
22:00–06:00 schedule. Convert from UTC using the installed timezone database,
including daylight-saving transitions. Both instances of a repeated local hour
use the same schedule. Unusual time alone is weak evidence. Confirm on-call
rotations, holidays, travel, service accounts and maintenance.

## LS-005 · Repeated SSH authentication failures

Count failures from `ssh_password` and `ssh_publickey` together for one IP
and host, including attempts with different usernames. Investigate client key
selection or a rotation rollout first. LS-002 may independently identify a
multi-account pattern and LS-003 may flag a later success. Neither is a second
generic burst lead.

## LS-006 · Excessive firewall denials

Use the exact `firewall_deny` action, including the synthetic firewall parser's
unknown outcome. ALLOW does not contribute. Review policy changes, routes and
expected client traffic. The source format lacks destination and port evidence.
Deny counts alone cannot establish a scan, exploitation or connection success.

## Indicative MITRE ATT&CK references

- [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) is a possible
  explanation for repeated attempts in LS-001, LS-003 and LS-005. Key retries
  in particular can have benign causes.
- [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
  motivates LS-002's account diversity check. The credential used is unknown.
- [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) is only a
  hypothesis for LS-003 when the subsequent successful session is unexplained.
  Legitimate access remains possible. LS-004 and LS-006 have no technique mapping.

These links are documentation references. Runtime evaluation uses local constants.
