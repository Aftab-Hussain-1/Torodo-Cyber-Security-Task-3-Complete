# Task 3: Threat Hunt in DNS Logs

**Organisation:** Ghatpath Coach Lines (fictional)  
**Hunt window:** 16–22 November 2026 (IST)  
**Classification:** Internal training exercise  
**Method:** Offline analysis of supplied synthetic DNS, asset, DHCP, known-service and change-log files.

## Executive summary

- Confirmed suspicious beaconing from **BGM-CTR-02** to `cdn-mirror-sync.example` (1,562 queries; median gap 297.1 seconds).
- Confirmed DGA-like activity on **HQ-LT-ACC07** on 19, 20 and 21 November; three successful candidate domains were observed among high-entropy failures.
- Confirmed DNS TXT tunnelling/exfiltration from **HQ-SRV-RPT01** to `cloudsync-backup.example`; 72,657 bytes reconstructed in memory.
- A rare invoice-themed domain was queried twice by HQ-LT-ACC07 shortly before its DGA burst.
- Four benign look-alikes were documented; 57 exact depot-log duplicates and five damaged records were excluded.

## Scope and method

The hunt used only the files supplied in this kit. No domain or IP from the logs was resolved, browsed, pinged, scanned or submitted to an external service. The analysis script `analysis/run_hunt.py` performs exact-line de-duplication, parses both formats, normalises DNS names, converts timestamps to UTC-aware datetimes, attributes each IP to the hostname using the time-specific DHCP lease/static asset records, filters the stated IST hunt window, and produces `findings.csv`, `blocklist.txt`, `detections.md` and `analysis/metrics.json`.

The depot resolver timestamps are local IST and are converted to UTC for comparison. HQ timestamps are UTC. All findings below are displayed in IST. `registered_domain()` uses the two-label shortcut specified by this sanitised `.example` / `.gcl.internal` dataset.

## H1 — Beaconing

**Verdict: malicious — BGM-CTR-02 / `cdn-mirror-sync.example`.**

The Belagavi counter PC made 1,562 successful A queries to the same unapproved registered domain from 17 November 14:25:07 IST through 22 November 23:59:12 IST. The median interval was 297.1 seconds, close to a five-minute cadence, and the activity continued over multiple days and outside ordinary working hours. The domain is not in `known_services.csv` and no change-log entry explains it. This matches the slow-PC report for BGM-CTR-02, which began on Tuesday, and the restart recorded under CHG-2026-121 on 20 November did not explain away the continued DNS activity.

A key benign comparison is the kiosk heartbeat to `api.ghatpath.example`: that service is explicitly documented in `known_services.csv`, and CHG-2026-109 changed kiosk heartbeats to five-minute intervals. The beacon candidate uses a different, unapproved domain, so the expected heartbeat does not explain it.

| Device | Registered domain | Queries | First seen (IST) | Last seen (IST) | Median gap |
|---|---|---:|---|---|---:|
| BGM-CTR-02 | cdn-mirror-sync.example | 1,562 | 17 Nov 14:25:07 | 22 Nov 23:59:12 | 297.1 s |

## H2 — Domain generation (DGA)

**Verdict: malicious — HQ-LT-ACC07.**

HQ-LT-ACC07 generated bursts of high-entropy, random-looking registered domains that mostly returned NXDOMAIN. In each of the three burst days, at least one rare high-entropy candidate also resolved successfully. The successful candidates and counts are:

| Date (IST) | Resolved candidate | Successful queries | Distinct high-entropy NXDOMAIN names |
|---|---|---:|---:|
| 19 Nov | bzd4oepvbncride.example | 25 | 22 |
| 20 Nov | vxecauqwrzert.example | 27 | 30 |
| 21 Nov | ijskfrgluefp.example | 13 | 15 |

The broader NXDOMAIN bursts ran 19 Nov 10:02:03–18:01:50 (575 NXDOMAINs), 20 Nov 09:49:00–18:28:19 (838), and 21 Nov 09:53:48–13:55:35 (221). These are not explained by the company's known services. The analysis associates activity by DHCP lease interval, not IP alone: the same laptop moved from `10.10.1.189` (16–18 Nov) to `10.10.1.37` (19 Nov), `10.10.1.112` (20 Nov) and `10.10.1.64` (21 Nov). Its hostname and MAC remain HQ-LT-ACC07 across those leases.

## H3 — DNS tunnelling / exfiltration

**Verdict: malicious — HQ-SRV-RPT01 / `cloudsync-backup.example`.**

On 21 November, HQ-SRV-RPT01 issued 1,062 TXT queries to the unapproved domain between 01:12:03 and 02:35:17 IST. The query names contain Base32-encoded payload labels and sequential chunk identifiers. The first marker identifies the transfer as `bookings_nov2026.csv`; 1,038 sequential payload chunks were reconstructed in memory and the end marker was `01038`.

The reconstructed byte stream was **72,657 bytes** and parsed as a CSV with a header and **1,200 data rows**. Its column headings indicate booking IDs, travel dates, routes, coaches, seats, fares, booking channels and passenger reference IDs. This is business and passenger-related booking data. The decoded content was not saved to disk or committed to this repository, in accordance with the brief. Only the file marker, size, row count and data category are recorded here.

The legitimate backup service in `known_services.csv` is `vaultbox.example`, used by HQ-SRV-FILE01 with an hourly check and a nightly upload. The observed transfer is from HQ-SRV-RPT01 to a different, unlisted domain, with high-volume TXT chunks; it does not match the documented VaultBox behaviour.

## H4 — Rare and new domains

**Verdict: malicious / investigate — HQ-LT-ACC07 / `invoice-viewer-pro.example`.**

HQ-LT-ACC07 queried `invoice-viewer-pro.example` successfully twice at approximately 09:58:14 IST on 19 November, including a `cdn.` subdomain. The domain is not listed as an approved service and there is no matching change-log entry. This occurred about four minutes before the same endpoint began its DGA-like burst at 10:02:03. The timing and invoice-themed name make it a strong lead for investigation, although DNS evidence alone cannot prove what content was accessed or whether credentials were entered. Preserve browser and endpoint artefacts before reimaging the laptop.

## Compromised-device timelines (IST)

### BGM-CTR-02 — suspected beaconing

- 17 Nov 14:25:07 — first observed query to `cdn-mirror-sync.example`.
- 17–22 Nov — 1,562 successful A queries, median interval 297.1 seconds.
- 20 Nov 06:10 — device restarted under CHG-2026-121; DNS activity continued later in the hunt window.
- 22 Nov 23:59:12 — last observed query in the supplied window.

### HQ-LT-ACC07 — rare domain followed by DGA behaviour

- 19 Nov 09:58:14 — two successful lookups to `invoice-viewer-pro.example`.
- 19 Nov 10:02:03–18:01:50 — first high-entropy NXDOMAIN burst, with `bzd4oepvbncride.example` resolving.
- 20 Nov 09:49:00–18:28:19 — second burst, with `vxecauqwrzert.example` resolving.
- 21 Nov 09:53:48–13:55:35 — third burst, with `ijskfrgluefp.example` resolving.
- DHCP attribution confirms the same hostname despite IP changes during the week.

### HQ-SRV-RPT01 — DNS TXT exfiltration

- 21 Nov 01:11:41 — initial A lookup to `cloudsync-backup.example`.
- 21 Nov 01:12:03–02:35:17 — 1,062 TXT queries carrying the encoded file transfer.
- Reassembly: 1,038 ordered chunks; 72,657 bytes; 1,200 CSV data rows.

## Benign look-alikes ruled out

1. **BGM-CTR-02 → ghatpath.example:** 573 queries match the documented kiosk API heartbeat, including the five-minute interval introduced by CHG-2026-109. This is not the unapproved beacon domain.
2. **Printers → wpad.gcl.internal:** 4,698 NXDOMAIN lookups match the documented WPAD misconfiguration / INC-2291. They are expected internal failures, not DGA names.
3. **BGM-CTR-01 → avshield.example TXT:** 249 short TXT reputation checks match the antivirus vendor's documented hash lookup behaviour. They do not contain long encoded multi-label chunks.
4. **HQ-LT-FLE25 → hoetltools.example:** one isolated NXDOMAIN typo-like lookup, with no repeat or subsequent suspicious sequence. It is not comparable to the repeated rare-domain-then-DGA sequence on HQ-LT-ACC07.
5. **Payment partner change:** `sahyapay.example` appears after CHG-2026-118 and belongs to the new payment partner; it must not be blocked as malicious. The legacy `paysetu.example` remains in use for refunds during the stated transition period.
6. **HQ server patching:** CHG-2026-123 explains normal server restarts during the 21 November patch window, but does not explain the separate TXT payload from HQ-SRV-RPT01.

## Log quality and handling

| Source | Valid unique records | Exact duplicates removed | Damaged lines |
|---|---:|---:|---:|
| dns-hq.jsonl.gz | 82,834 | 0 | 3 |
| dns-depots.log.gz | 37,771 | 57 | 2 |

The merged hunt window contains 120,605 parsed records after exact duplicate removal and damaged-line exclusion. All records in the window were attributed to a hostname (zero unmapped). The 57 depot duplicates were removed by comparing complete raw lines before parsing; the HQ file contained no exact duplicate lines. Five malformed records were dropped because required JSON or key/value fields were missing or invalid.

The HQ resolver records are UTC with a `Z` suffix. The depot resolver is local IST without a zone marker; those timestamps were assigned IST and converted to UTC for cross-source comparisons. Depot query names were lowercased and trailing dots removed before counting because DNS names are case-insensitive. DHCP lease timestamps are UTC and use start-inclusive/end-exclusive intervals. Static device addresses came from `assets.csv`. No data gaps were inferred solely from an absence of queries; the supplied logs cover the hunt period but do not provide an independent resolver-health heartbeat.

## Recommendations

1. Isolate BGM-CTR-02, HQ-LT-ACC07 and HQ-SRV-RPT01 from production networks pending incident-response review; preserve volatile and disk evidence first.
2. Collect endpoint telemetry, browser history, process execution, scheduled tasks, persistence artefacts and authentication logs for the three devices. Determine the initial access path and whether other devices share the same indicators.
3. Review the booking export and the reporting server's access controls. Treat the 72,657-byte booking dataset as potentially disclosed; follow the organisation's data-handling and notification process.
4. Add the 70 DGA candidates, `cdn-mirror-sync.example`, `cloudsync-backup.example` and `invoice-viewer-pro.example` to a proposed blocklist after analyst validation. The supplied `blocklist.txt` contains registered domains observed in the logs and excludes known-service domains. Do not automatically block `sahyapay.example`, `ghatpath.example`, `avshield.example` or other approved services.
5. Retain full DNS query names, query types, response codes, response sizes, resolver timestamps and client IPs. Synchronise resolver clocks, keep DHCP lease history, and forward DNS logs to a central searchable store.
6. Deploy the rules in `detections.md` in monitor-only mode first, establish a multi-week baseline, and correlate DNS alerts with endpoint telemetry before automatic containment.

## Reproduction

From the repository root, run:

```bash
python analysis/run_hunt.py
python starter/test_dnshunt.py -v
python tools/check_hunt.py findings.csv blocklist.txt
```

The analysis script reconstructs the transfer in memory only. It writes only summary metrics and the required deliverables; it does not write the decoded CSV payload.
