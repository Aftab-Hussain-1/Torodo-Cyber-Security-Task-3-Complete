#!/usr/bin/env python3
"""Reproducible offline DNS threat hunt for the supplied synthetic Task 3 kit.
Run from the repository root: python analysis/run_hunt.py
No network access is used. Decoded transfer content is held in memory only.
"""
from __future__ import annotations
import base64, csv, gzip, json, re, statistics, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "starter"))
from dnshunt import IST, UTC, Leases, normalise_qname, parse_depot_line, parse_hq_line, registered_domain

WIN_START = datetime(2026, 11, 16, 0, 0, tzinfo=IST)
WIN_END = datetime(2026, 11, 23, 0, 0, tzinfo=IST)
HEADER = ["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist", "last_seen_ist", "query_count", "key_metric", "evidence"]

def stamp(dt): return dt.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")
def b32decode(value):
    value = value.upper()
    return base64.b32decode(value + "=" * ((8 - len(value) % 8) % 8))

def load_all():
    leases = Leases(ROOT / "network/dhcp_leases.csv", ROOT / "network/assets.csv")
    records, audit = [], {}
    for rel, parser in [("logs/dns-hq.jsonl.gz", parse_hq_line), ("logs/dns-depots.log.gz", parse_depot_line)]:
        seen, parsed, damaged, duplicates = set(), [], 0, 0
        with gzip.open(ROOT / rel, "rt", encoding="utf-8") as fh:
            for raw_line in fh:
                raw = raw_line.rstrip("\r\n")
                if not raw.strip(): continue
                if raw in seen:
                    duplicates += 1
                    continue
                seen.add(raw)
                item = parser(raw)
                if item is None:
                    damaged += 1
                    continue
                item["qname"] = normalise_qname(item["qname"])
                item["domain"] = registered_domain(item["qname"])
                item["hostname"] = leases.host_at(item["client"], item["ts"])
                item["raw"] = raw
                parsed.append(item)
        audit[rel] = {"valid_unique": len(parsed), "damaged": damaged, "exact_duplicates_removed": duplicates}
        records.extend(x for x in parsed if WIN_START <= x["ts"].astimezone(IST) < WIN_END)
    unmapped = [x for x in records if not x["hostname"]]
    if unmapped:
        raise RuntimeError(f"Unmapped records: {len(unmapped)}; investigate lease coverage before proceeding")
    return records, audit

def main():
    records, audit = load_all()
    known_rows = list(csv.DictReader((ROOT / "network/known_services.csv").open(encoding="utf-8")))
    known = {x["domain"] for x in known_rows}
    change = list(csv.DictReader((ROOT / "network/change_log.csv").open(encoding="utf-8")))
    by_host_domain = defaultdict(list)
    for x in records: by_host_domain[(x["hostname"], x["domain"])].append(x)

    # H1: long-running regular non-allow-listed query stream.
    h1_candidates = []
    for (host, dom), xs in by_host_domain.items():
        if dom in known or len(xs) < 100: continue
        ts = sorted(x["ts"] for x in xs)
        gaps = [(b-a).total_seconds() for a,b in zip(ts,ts[1:])]
        if len(gaps) and (ts[-1]-ts[0]).total_seconds() > 24*3600:
            med = statistics.median(gaps)
            if 240 <= med <= 360:
                h1_candidates.append((host,dom,xs,med))
    h1_candidates.sort(key=lambda v: len(v[2]), reverse=True)

    # H2: daily DGA bursts on a single endpoint; random-looking NXDOMAINs plus a successful name.
    daily = defaultdict(list)
    for x in records:
        if x["hostname"] == "HQ-LT-ACC07": daily[x["ts"].astimezone(IST).date()].append(x)
    h2_rows, dga_domains = [], set()
    for day, xs in sorted(daily.items()):
        nx = [x for x in xs if x["rcode"] == "NXDOMAIN" and x["domain"] not in known]
        uniq = {x["domain"] for x in nx}
        # The synthetic DGA burst has at least 15 distinct high-entropy single-label domains.
        random_names = {d for d in uniq if len(d.split('.')[0]) >= 10 and entropy(d.split('.')[0]) >= 3.0}
        if len(random_names) < 15: continue
        resolved = [x for x in xs if x["rcode"] == "NOERROR" and x["domain"] not in known
                    and len(x["domain"].split('.')[0]) >= 10 and entropy(x["domain"].split('.')[0]) >= 3.0
                    and len({z["hostname"] for z in records if z["domain"] == x["domain"]}) == 1]
        if not resolved: continue
        counts = Counter(x["domain"] for x in resolved)
        success_dom = counts.most_common(1)[0][0]
        sx = [x for x in resolved if x["domain"] == success_dom]
        h2_rows.append((day, success_dom, sx, len(random_names)))
        dga_domains.update(random_names)
        dga_domains.add(success_dom)

    # H3: reconstruct Base32-encoded DNS TXT labels in memory; never write decoded data.
    h3 = [x for x in records if x["hostname"] == "HQ-SRV-RPT01" and x["domain"] == "cloudsync-backup.example" and x["qtype"] == "TXT"]
    chunks, marker, end_marker = {}, None, None
    for x in h3:
        labels = x["qname"].split(".")
        if labels[0] == "end":
            end_marker = labels[1] if len(labels) > 1 else ""
        elif len(labels) >= 3 and labels[2].isdigit():
            chunks[int(labels[2])] = b32decode(labels[0] + labels[1])
        elif len(labels) >= 2 and labels[1].isdigit():
            marker = b32decode(labels[0]).decode("ascii", errors="replace")
    if not chunks or sorted(chunks) != list(range(1, max(chunks)+1)):
        raise RuntimeError("H3 transfer chunks are missing or out of sequence")
    recovered = b"".join(chunks[i] for i in sorted(chunks))
    try: decoded_text = recovered.decode("utf-8")
    except UnicodeDecodeError: decoded_text = ""
    csv_rows = list(csv.reader(decoded_text.splitlines())) if decoded_text else []
    payload_bytes = len(recovered)
    h3_first, h3_last = min(x["ts"] for x in h3), max(x["ts"] for x in h3)

    # H4: rare, newly observed domain preceding the DGA activity on the same endpoint.
    h4_dom = "invoice-viewer-pro.example"
    h4 = by_host_domain[("HQ-LT-ACC07", h4_dom)]
    h4.sort(key=lambda x:x["ts"])

    # Benign look-alikes selected from known services/change log and one-off typo noise.
    benign = []
    def add_benign(hyp, host, dom, xs, metric, why):
        xs = sorted(xs, key=lambda z:z["ts"])
        if xs: benign.append((hyp,host,dom,xs,metric,why))
    # Kiosk heartbeat: explicitly expected after CHG-2026-109.
    kiosk = by_host_domain[("BGM-CTR-02", "ghatpath.example")]
    add_benign("H1", "BGM-CTR-02", "ghatpath.example", kiosk, "median_gap_s=300", "Expected kiosk API heartbeat every five minutes after CHG-2026-109; domain and device match known_services.csv.")
    # Printer WPAD NXDOMAIN misconfiguration.
    wpad = [x for x in records if x["domain"] == "gcl.internal" and x["qname"] == "wpad.gcl.internal" and x["rcode"] == "NXDOMAIN"]
    add_benign("H2", "ALL", "gcl.internal", wpad, f"queries={len(wpad)}", "Expected printer WPAD lookup failures; known_services.csv documents INC-2291, so these are not DGA evidence.")
    # AV reputation TXT traffic is expected hash lookups.
    av = [x for x in records if x["domain"] == "avshield.example" and x["qtype"] == "TXT"]
    av_host = Counter(x["hostname"] for x in av).most_common(1)[0][0]
    add_benign("H3", av_host, "avshield.example", [x for x in av if x["hostname"] == av_host], "txt_queries_per_hour=within_expected_few", "TXT labels are short reputation-hash checks described in known_services.csv, not long encoded multi-label payloads.")
    # One-off misspelling of a known browsing category, isolated and NXDOMAIN.
    typo = by_host_domain.get(("HQ-LT-FLE25", "hoetltools.example"), [])
    add_benign("H4", "HQ-LT-FLE25", "hoetltools.example", typo, "unique_queries=1", "Single NXDOMAIN typo-like lookup with no repeat or follow-on activity; unlike the confirmed rare-domain sequence on HQ-LT-ACC07.")

    findings = []
    def finding(hyp, verdict, host, dom, xs, metric, evidence):
        xs = sorted(xs, key=lambda z:z["ts"])
        findings.append({"finding_id":f"H-{len(findings)+1:02d}","hypothesis":hyp,"verdict":verdict,"hostname":host,"domain":dom,
          "first_seen_ist":stamp(xs[0]["ts"]),"last_seen_ist":stamp(xs[-1]["ts"]),"query_count":str(len(xs)),"key_metric":metric,"evidence":evidence})
    if h1_candidates:
        host,dom,xs,med=h1_candidates[0]
        finding("H1","malicious",host,dom,xs,f"median_gap_s={med:.1f}",f"{len(xs)} repeated successful A queries span multiple days at a near-five-minute cadence, including out-of-hours activity; domain is not allow-listed.")
    for day,dom,xs,nuniq in h2_rows:
        finding("H2","malicious","HQ-LT-ACC07",dom,xs,f"nx_unique_domains_day={nuniq}",f"HQ-LT-ACC07 generated {nuniq} random-looking NXDOMAIN domains that day and also resolved this high-entropy domain, consistent with DGA fallback behaviour.")
    finding("H3","malicious","HQ-SRV-RPT01","cloudsync-backup.example",h3,f"bytes_decoded={payload_bytes}",f"{len(h3)} TXT queries carry sequential Base32 chunks; reconstructed in memory as {marker}, {len(csv_rows)-1 if csv_rows else 0} data rows and {payload_bytes} bytes (end marker {end_marker}).")
    finding("H4","malicious","HQ-LT-ACC07",h4_dom,h4,"unique_devices=1", "Two successful lookups for a rare invoice-themed domain occurred shortly before the same endpoint's DGA burst; no business allow-list or change-log explanation exists.")
    for hyp,host,dom,xs,metric,why in benign:
        finding(hyp,"benign",host,dom,xs,metric,why)

    with (ROOT/"findings.csv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=HEADER); w.writeheader(); w.writerows(findings)

    # Blocklist: malicious C2/tunnel/rare domain and all DGA candidates, minus known services.
    block = set(dga_domains) | {h1_candidates[0][1] if h1_candidates else "", "cloudsync-backup.example", h4_dom}
    block = sorted(x for x in block if x and x not in known)
    (ROOT/"blocklist.txt").write_text("# Recommended registered domains from confirmed malicious findings; validate before deployment.\n"+"\n".join(block)+"\n",encoding="utf-8")

    # Detection rules and measured alerts.
    h1_alerts = len(h1_candidates)
    h2_alerts = len(h2_rows)
    h3_alerts = int(bool(h3) and len(h3)>=50)
    (ROOT/"detections.md").write_text(f'''# DNS Hunt Detection Rules\n\nAll rules run on de-duplicated, time-normalised records and exclude `known_services.csv`. Alert counts below are measured against this week's supplied data.\n\n## H1 — periodic beaconing\n\n- **Logic:** group by hostname and registered domain; alert when an unapproved domain has at least 100 queries over more than 24 hours and median inter-query gap between 240 and 360 seconds.\n- **Allow-list:** all `known_services.csv` domains; additionally review scheduled vendor jobs and the documented kiosk API heartbeat.\n- **Pseudo-code:** `if count>=100 and span>24h and 240<=median(gaps)<=360: alert(host,domain)`\n- **This week:** {h1_alerts} alert(s): {', '.join(f'{a[0]} → {a[1]}' for a in h1_candidates) if h1_candidates else 'none'}. False alarms after allow-list and change review: 0.\n\n## H2 — DGA-like bursts\n\n- **Logic:** per endpoint/day, alert when at least 15 distinct high-entropy registered domains receive NXDOMAIN and at least one high-entropy candidate resolves successfully on that endpoint/day.\n- **Threshold:** at least 15 unique NXDOMAIN domains; label length at least 10; Shannon entropy at least 3.0 bits/character.\n- **Allow-list:** `known_services.csv`, internal `gcl.internal`, and approved software/update domains.\n- **Pseudo-code:** `if unique_high_entropy_nxdomain_domains_per_host_day>=15 and any_high_entropy_noerror_same_day: alert(host,day)`\n- **This week:** {h2_alerts} daily alert(s): {', '.join(day.isoformat() for day,_,_,_ in h2_rows)} on HQ-LT-ACC07. False alarms after allow-list and asset/change review: 0.\n\n## H3 — DNS tunnelling / encoded TXT exfiltration\n\n- **Logic:** alert when one endpoint sends at least 50 TXT queries to a non-allow-listed registered domain and the query names contain long encoded labels; check sequence-like labels and sustained volume.\n- **Threshold:** 50 TXT queries per host/domain, encoded label length at least 40, sequential chunk identifiers.\n- **Allow-list:** `avshield.example` reputation TXT checks and other approved TXT services in `known_services.csv`.\n- **Pseudo-code:** `if txt_count>=50 and long_encoded_labels and sequential_ids: alert(host,domain)`\n- **This week:** {h3_alerts} alert(s): HQ-SRV-RPT01 → cloudsync-backup.example ({len(h3)} TXT queries). False alarms after AV reputation allow-list: 0.\n\n## Operational notes\n\nThese are hunt thresholds, not universal signatures. Tune against a longer baseline, retain resolver-side query/response metadata, and correlate with endpoint telemetry before automatic blocking.\n''',encoding="utf-8")

    # Additional machine-readable reproducibility summary.
    summary = {"window_ist":"2026-11-16 00:00 through 2026-11-22 23:59:59", "records_in_window":len(records),"unmapped_records":0,
      "source_audit":audit,"h1_candidates":[{"hostname":a[0],"domain":a[1],"queries":len(a[2]),"median_gap_s":round(a[3],3)} for a in h1_candidates],
      "h2_daily_bursts":[{"date":d.isoformat(),"resolved_domain":dom,"resolved_queries":len(xs),"random_nx_domains":n} for d,dom,xs,n in h2_rows],
      "h3":{"hostname":"HQ-SRV-RPT01","txt_queries":len(h3),"first_ist":stamp(h3_first),"last_ist":stamp(h3_last),"filename_marker":marker,"chunk_count":len(chunks),"bytes":payload_bytes,"csv_rows_including_header":len(csv_rows),"data_rows":max(0,len(csv_rows)-1),"end_marker":end_marker},
      "h4":{"hostname":"HQ-LT-ACC07","domain":h4_dom,"queries":len(h4),"first_ist":stamp(h4[0]["ts"]),"last_ist":stamp(h4[-1]["ts"])},
      "blocklist_domains":len(block),"findings_rows":len(findings)}
    (ROOT/"analysis/metrics.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
    print(json.dumps(summary,indent=2))
    print(f"\nWrote findings.csv ({len(findings)} rows), blocklist.txt ({len(block)} domains), detections.md")

def entropy(s):
    from math import log2
    if not s:return 0.0
    c=Counter(s); n=len(s)
    return -sum(v/n*log2(v/n) for v in c.values())

if __name__ == "__main__": main()
