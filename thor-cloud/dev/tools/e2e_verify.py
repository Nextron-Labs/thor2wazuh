#!/usr/bin/env python3
"""End-to-end verification of the lab: indexed THOR Cloud alerts vs the THOR reports.

Waits until the number of indexed THOR Cloud alerts is stable, then checks:
* the alerts per THOR level rule equal the events per level of the reports (Debug and non-v2 excluded);
* one scan summary (115012) per readable report, one skip (115014) per encrypted report, and no 115006,
  115007, 115011, 115013, 115016 or 115090;
* no duplicate thor_cloud.event.id (exact, over every indexed alert of the run);
* no drops: the relay's logcollector, the relay agent's buffer rules 202-204, analysisd;
* no Filebeat indexing error since the start of the run, and the typed fields have their template type.

  e2e_verify.py --since <ISO time of the run's start, UTC> [--reports DIR] [--wait SECONDS]

Lab defaults: indexer https://127.0.0.1:9201 (INDEXER_URL), admin:SecretPassword (INDEXER_AUTH), containers
thorwz-wazuh.manager-1 and thorwz-thor-cloud-relay-1. Exit status 1 if a check fails.
"""
import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "collector"))
sys.path.insert(0, str(HERE.parent / "mock_api"))
from mock_thor_cloud import is_encrypted, report_files, reports_dir  # noqa: E402
from thor_cloud import normalize  # noqa: E402

INDEXER = os.environ.get("INDEXER_URL", "https://127.0.0.1:9201")
AUTH = base64.b64encode(os.environ.get("INDEXER_AUTH", "admin:SecretPassword").encode()).decode()
MANAGER, RELAY = "thorwz-wazuh.manager-1", "thorwz-thor-cloud-relay-1"
ALERTS = "/wazuh-alerts-4.x-*"
LEVEL_RULE = {"Alert": "115001", "Warning": "115002", "Notice": "115003", "Error": "115004", "Info": "115005"}
MUST_BE_ZERO = ("115006", "115007", "115011", "115013", "115016", "115090")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def es(path, body=None):
    req = urllib.request.Request(INDEXER + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Basic {AUTH}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=120) as r:
        return json.load(r)


def expected(reports: Path) -> Counter:
    counts = Counter()
    for path in report_files(reports):
        if is_encrypted(path):
            counts["encrypted_scans"] += 1
            continue
        counts["scans"] += 1
        for line in path.open(encoding="utf-8", errors="replace"):
            if line.strip():
                raw = json.loads(line)
                if not normalize.is_debug(raw) and normalize.is_supported_version(raw):
                    counts[LEVEL_RULE[raw["level"]]] += 1
    return counts


def run_filter(since):
    return [{"term": {"data.integration": "thor-cloud"}}, {"range": {"timestamp": {"gte": since}}}]


def by_rule(since):
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": run_filter(since)}},
            "aggs": {"r": {"terms": {"field": "rule.id", "size": 50}}}}
    out = es(ALERTS + "/_search", body)
    return {b["key"]: b["doc_count"] for b in out["aggregations"]["r"]["buckets"]}, out["hits"]["total"]["value"]


def duplicate_event_ids(since):
    """Exact: a composite aggregation pages through every event id (a terms aggregation is not exact
    across the shards of the alerts index)."""
    dups, after = 0, None
    while True:
        composite = {"size": 10000, "sources": [{"id": {"terms": {"field": "data.thor_cloud.event.id"}}}]}
        if after:
            composite["after"] = after
        out = es(ALERTS + "/_search", {"size": 0, "query": {"bool": {"filter": run_filter(since)}},
                                       "aggs": {"ids": {"composite": composite}}})["aggregations"]["ids"]
        dups += sum(b["doc_count"] - 1 for b in out["buckets"] if b["doc_count"] > 1)
        after = out.get("after_key")
        if not out["buckets"] or not after:
            return dups


def agent_buffer_alerts(since):
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
        {"terms": {"rule.id": ["202", "203", "204"]}}, {"term": {"agent.name": "thor-cloud-relay"}},
        {"range": {"timestamp": {"gte": since}}}]}}}
    return es(ALERTS + "/_search", body)["hits"]["total"]["value"]


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=Path, default=reports_dir())
    ap.add_argument("--since", required=True, help="start of the run (UTC), e.g. 2000-01-01T00:00:00Z")
    ap.add_argument("--wait", type=int, default=1800)
    args = ap.parse_args()

    exp = expected(args.reports)
    prev, stable, deadline = -1, 0, time.time() + args.wait
    while time.time() < deadline:
        es(ALERTS + "/_refresh", {})
        rules, total = by_rule(args.since)
        stable = stable + 1 if total == prev else 0
        print(f"indexed thor-cloud alerts: {total}", flush=True)
        if stable >= 3:
            break
        prev = total
        time.sleep(10)

    failures = []

    def check(name, got, want):
        print(f"  {name}: {got} (expected {want})")
        if got != want:
            failures.append(f"{name}: {got} != {want}")

    print("\nalerts per rule:")
    for level, rule in LEVEL_RULE.items():
        check(f"{rule} THOR {level}", rules.get(rule, 0), exp[rule])
    check("115012 scan summaries", rules.get("115012", 0), exp["scans"])
    check("115014 skipped scans (encrypted)", rules.get("115014", 0), exp["encrypted_scans"])
    for rule in MUST_BE_ZERO:
        check(rule, rules.get(rule, 0), 0)
    print(f"  115010 heartbeats: {rules.get('115010', 0)}")

    print("\nduplicates and drops:")
    check("duplicate event ids", duplicate_event_ids(args.since), 0)
    state = docker("exec", RELAY, "cat", "/var/ossec/var/run/wazuh-logcollector.state").stdout
    drops = sum(t.get("drops", 0) for f in json.loads(state)["global"]["files"] if "thor-cloud-" in f["location"]
                for t in f.get("targets", []))
    check("relay logcollector drops", drops, 0)
    check("relay agent buffer alerts (rules 202-204)", agent_buffer_alerts(args.since), 0)
    analysisd = docker("exec", MANAGER, "cat", "/var/ossec/var/run/wazuh-analysisd.state").stdout
    dropped = [line.split("=")[1].strip("'") for line in analysisd.splitlines() if line.startswith("events_dropped=")]
    check("analysisd events dropped", int(dropped[0]) if dropped else -1, 0)
    log = docker("logs", "--since", args.since, MANAGER)
    errors = [line for line in (log.stdout + log.stderr).splitlines()
              if "Cannot index event" in line or "mapper_parsing_exception" in line]
    check("Filebeat indexing errors", len(errors), 0)
    for line in errors[:3]:
        print("     ", line[:300])

    print("\nmappings:")
    fields = "data.thor.score,data.thor.time,data.thor.reasons.score,data.thor.remote_ip,data.thor_cloud.original," \
             "data.thor_cloud.collector.counts.emitted,data.thor_cloud.truncated.fields"
    indices = es(ALERTS + "/_search", {"size": 0, "query": {"bool": {"filter": run_filter(args.since)}},
                                       "aggs": {"i": {"terms": {"field": "_index", "size": 10}}}})
    indices = ",".join(b["key"] for b in indices["aggregations"]["i"]["buckets"]) or "wazuh-alerts-4.x-*"
    seen = {}
    for index in es(f"/{indices}/_mapping/field/{fields}").values():
        for name, m in index["mappings"].items():
            seen.setdefault(name, set()).add(list(m["mapping"].values())[0]["type"])
    for name in sorted(seen):
        print(f"  {name}: {sorted(seen[name])}")
    if seen.get("data.thor.score") != {"long"}:
        failures.append(f"data.thor.score mapped as {seen.get('data.thor.score')}, not long")

    print("\nRESULT:", "PASS" if not failures else "FAIL")
    for failure in failures:
        print("  -", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
