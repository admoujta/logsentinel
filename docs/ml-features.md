# Behavioral features, source-window/1.0

A sample represents one source address within one digest and one complete UTC
bucket. Width is a positive integer divisor of 60 minutes, default 5. Buckets
start at aligned minutes and exclude their right edge. Physical ordinals are
one-based in UTC then record order. The same address in two exports has two
samples. If the address is missing, fall back to exact host and account,
host alone, then an unknown group. These fallback groups can combine people.
Identifiers select groups only. They never become numeric categories or text
features.

Use the [detection authentication actions](detection-rules.md) and firewall
denials. Other actions stay in the verified totals and do not create samples.
Remove identical observations within one file and timestamp using action,
outcome, IP, user and host. A repeated tick can hide separate attempts.

| Feature | Value before preprocessing |
| --- | --- |
| failures, successes | Authentication counts by outcome |
| failures_per_success_plus_one | Failures divided by successes plus one in the denominator |
| distinct_accounts | Count of distinct complete host and account pairs in local authentication records |
| max_sources_per_account | Maximum distinct authentication IPs for any such pair in the complete bucket across files |
| auth_per_minute | Authentication attempts including unknown outcomes divided by bucket width |
| mean_gap_seconds | Last minus first authentication time divided by count minus one, zero for fewer than two |
| off_hours_auth | Authentications on weekends or outside weekdays 08:00–18:00 UTC |
| denials_per_minute | Firewall denials divided by bucket width |
| source_volume_shift, host_volume_shift, account_volume_shift | Largest absolute natural log of (1 + current count) / (1 + historical active-bucket mean) among established keys in that dimension |
| account_idle_days | Largest elapsed days since an established host-account pair's last active training bucket |

Volume counts all eligible observations per key across the bucket, including
other sources. Use exact host-qualified accounts, preserving domains and
case. History requires three earlier active training buckets by default.
Update it only after closing a complete fitting bucket. Freeze it during
calibration and investigation. Gaps measure time since training activity,
not observed inactivity during the intervening period.

Missing dimensions contribute zero to the corresponding empty counts and
deviations. The missing list identifies fields absent from any member.
Established dimensions have at least one supported key. Others are cold
or unknown. Neither these indicators nor a novelty flag enter the estimator.
References identify the local sample. For peer counts also inspect the
other samples from the same bucket and the verified source manifest.
Shared gateways, scheduled maintenance, service traffic, clock errors,
overlapping exports and changed routines all limit interpretation.
