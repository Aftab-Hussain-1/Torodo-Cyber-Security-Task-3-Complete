# DNS Hunt Detection Rules

All rules run on de-duplicated, time-normalised records and exclude `known_services.csv`. Alert counts below are measured against this week's supplied data.

## H1 — periodic beaconing

- **Logic:** group by hostname and registered domain; alert when an unapproved domain has at least 100 queries over more than 24 hours and median inter-query gap between 240 and 360 seconds.
- **Allow-list:** all `known_services.csv` domains; additionally review scheduled vendor jobs and the documented kiosk API heartbeat.
- **Pseudo-code:** `if count>=100 and span>24h and 240<=median(gaps)<=360: alert(host,domain)`
- **This week:** 1 alert(s): BGM-CTR-02 → cdn-mirror-sync.example. False alarms after allow-list and change review: 0.

## H2 — DGA-like bursts

- **Logic:** per endpoint/day, alert when at least 15 distinct high-entropy registered domains receive NXDOMAIN and at least one high-entropy candidate resolves successfully on that endpoint/day.
- **Threshold:** at least 15 unique NXDOMAIN domains; label length at least 10; Shannon entropy at least 3.0 bits/character.
- **Allow-list:** `known_services.csv`, internal `gcl.internal`, and approved software/update domains.
- **Pseudo-code:** `if unique_high_entropy_nxdomain_domains_per_host_day>=15 and any_high_entropy_noerror_same_day: alert(host,day)`
- **This week:** 3 daily alert(s): 2026-11-19, 2026-11-20, 2026-11-21 on HQ-LT-ACC07. False alarms after allow-list and asset/change review: 0.

## H3 — DNS tunnelling / encoded TXT exfiltration

- **Logic:** alert when one endpoint sends at least 50 TXT queries to a non-allow-listed registered domain and the query names contain long encoded labels; check sequence-like labels and sustained volume.
- **Threshold:** 50 TXT queries per host/domain, encoded label length at least 40, sequential chunk identifiers.
- **Allow-list:** `avshield.example` reputation TXT checks and other approved TXT services in `known_services.csv`.
- **Pseudo-code:** `if txt_count>=50 and long_encoded_labels and sequential_ids: alert(host,domain)`
- **This week:** 1 alert(s): HQ-SRV-RPT01 → cloudsync-backup.example (1062 TXT queries). False alarms after AV reputation allow-list: 0.

## Operational notes

These are hunt thresholds, not universal signatures. Tune against a longer baseline, retain resolver-side query/response metadata, and correlate with endpoint telemetry before automatic blocking.
