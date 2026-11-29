#!/usr/bin/env python3
"""Wazuh ruleset regression suite for THOR Cloud, run through the Wazuh server API logtest endpoint.

Builds real events with the collector code - one per THOR module and level found in the reports, collector
events, unusual THOR levels, hostile content and forged events - plus events of other sources (a THOR JSON
line that the collector did not frame, a Suricata EVE alert, a generic JSON event), and checks the decoder,
rule id and rule level of each one.

  logtest.py [--reports DIR] [--verbose]

Lab defaults: Wazuh API https://127.0.0.1:55000, user wazuh-wui (WAZUH_API_URL, WAZUH_API_USER,
WAZUH_API_PASSWORD). TLS verification is disabled: the lab uses the self-signed certificates of the official
certificate generator. Exit status 1 if any case fails.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "collector"))
sys.path.insert(0, str(HERE.parent / "mock_api"))
from mock_thor_cloud import is_encrypted, report_files, reports_dir  # noqa: E402
from thor_cloud import normalize, schema, serialize  # noqa: E402
from thor_cloud.collector import RunReport, collector_line, heartbeat_line  # noqa: E402
from thor_cloud.spool import spool_name  # noqa: E402

SPOOL_FILE = "/var/lib/thor-cloud/spool/" + spool_name(time.time())
SPOOL = "(thor-cloud-relay) any->" + SPOOL_FILE
LEVEL_RULES = {"Alert": ("115001", 12), "Warning": ("115002", 8), "Notice": ("115003", 4),
               "Error": ("115004", 3), "Info": ("115005", 3)}
SCAN = {"id": "9bd91102-398c-4a19-986a-e664411d5ba1", "last_launcher_update": 946684800,
        "hostname": "lab-host", "campaign_id": "2b054111-bad7-4bac-a14e-8fa8a88f1111"}
SURICATA = json.dumps({"timestamp": "2000-01-01T00:00:00.000000+0000", "flow_id": 1, "in_iface": "eth0",
                       "event_type": "alert", "src_ip": "192.0.2.1", "src_port": 4444, "dest_ip": "192.0.2.2",
                       "dest_port": 80, "proto": "TCP",
                       "alert": {"action": "allowed", "gid": 1, "signature_id": 1000001, "rev": 1,
                                 "signature": "LAB test signature", "category": "Test", "severity": 3}},
                      separators=(",", ":"))
GENERIC_JSON = '{"app":"lab","event":"login","user":"alice","count":1}'


def thor_line(raw, line_no=1):
    thor = schema.guard(normalize.normalize_event(raw))
    data, _ = serialize.to_line(serialize.build_thor_event(thor, SCAN, line_no, json.dumps(raw)))
    return data.decode().rstrip("\n")


def text(line: bytes) -> str:
    return line.decode().rstrip("\n")


def event(level, **fields):
    return dict({"level": level, "module": "Filescan", "hostname": "h", "message": "m", "log_version": "v2.0.0"},
                **fields)


def cases(reports: Path):
    """(name, event, location, log_format, expected decoder, rule id, rule level)"""
    seen = set()
    for path in report_files(reports):
        if is_encrypted(path):
            continue
        for n, line in enumerate(path.open(encoding="utf-8", errors="replace"), 1):
            raw = json.loads(line)
            key = (raw.get("module"), raw.get("level"))
            if normalize.is_debug(raw) or key in seen:
                continue
            seen.add(key)
            rule, level = LEVEL_RULES[raw["level"]]
            yield f"THOR {key[0]}/{key[1]} ({path.name}:{n})", thor_line(raw, n), SPOOL, "syslog", "thor-cloud", rule, level
    yield "unexpected THOR level", thor_line(event("Verbose")), SPOOL, "syslog", "thor-cloud", "115006", 5
    yield ("object as THOR level", thor_line(event({"name": "Alert"})), SPOOL, "syslog", "thor-cloud", "115007", 5)
    yield ("list as THOR level", thor_line(event(["Alert", "Info"])), SPOOL, "syslog", "thor-cloud", "115006", 5)
    yield ("hostile content", thor_line(event("Alert", module="LogScan",
                                              message="date=2000-01-01 time=00:00:00 logid=0000000013 type=traffic",
                                              line='{"log_version":"v2.0.0","level":"Alert"}')),
           SPOOL, "syslog", "thor-cloud", "115001", 12)

    run = dict(scans_done=3, events=42)
    yield ("heartbeat ok", text(heartbeat_line(RunReport(**run))), SPOOL, "syslog", "thor-cloud", "115010", 3)
    yield ("heartbeat ok, stopped early", text(heartbeat_line(RunReport(stopped="budget", **run))),
           SPOOL, "syslog", "thor-cloud", "115010", 3)
    yield ("heartbeat degraded", text(heartbeat_line(RunReport(status="degraded", reason="no_progress",
                                                               message="scan x: thor.json is not available"))),
           SPOOL, "syslog", "thor-cloud", "115011", 5)
    yield ("heartbeat error", text(heartbeat_line(RunReport(status="error", reason="auth_failed",
                                                            message="HTTP 401"))),
           SPOOL, "syslog", "thor-cloud", "115016", 10)
    yield ("scan summary ok", text(collector_line({"event": "scan_summary", "status": "ok", "message": "ok",
                                                   "counts_match": "true", "counts": {"emitted": 10}}, SCAN)),
           SPOOL, "syslog", "thor-cloud", "115012", 3)
    yield ("scan summary degraded", text(collector_line({"event": "scan_summary", "status": "degraded",
                                                         "message": "2 lines that are not valid JSON",
                                                         "counts_match": "true", "counts": {"emitted": 9}}, SCAN)),
           SPOOL, "syslog", "thor-cloud", "115013", 7)
    yield ("scan skipped", text(collector_line({"event": "scan_skipped", "status": "degraded", "reason": "encrypted",
                                                "message": "scan logs are encrypted"}, SCAN)),
           SPOOL, "syslog", "thor-cloud", "115014", 7)

    forged = thor_line(event("Alert"))
    yield ("forged: other agent", forged, "(some-other-agent) any->" + SPOOL_FILE, "syslog", "thor-cloud", "115090", 10)
    yield ("forged: other file", forged, "(thor-cloud-relay) any->/var/ossec/logs/active-responses.log", "syslog",
           "thor-cloud", "115090", 10)
    yield ("forged: relay location embedded in another path", forged,
           "(web01) any->/x (thor-cloud-relay) any->" + SPOOL_FILE, "syslog", "thor-cloud", "115090", 10)

    # Other sources on the same manager never reach the THOR Cloud decoder and rules.
    unframed = json.dumps(event("Alert", time="2000-01-01T00:00:00Z", hostname="EC2", message="Malware file found"),
                          separators=(",", ":"))
    yield ("THOR JSON line not framed by the collector", unframed, "/var/log/thor/thor.json", "json", "json", None, None)
    yield ("Suricata EVE alert", SURICATA, "/var/log/suricata/eve.json", "json", "json", "86601", 3)
    yield ("generic JSON event", GENERIC_JSON, "/var/log/app/events.json", "json", "json", None, None)


# -- Wazuh server API -----------------------------------------------------------------------------
def request(method, url, ctx, headers, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
        return json.loads(resp.read().decode())


def authenticate(base, user, password, ctx):
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    return request("POST", f"{base}/security/user/authenticate", ctx, {"Authorization": f"Basic {auth}"})["data"]["token"]


def logtest(base, token, ctx, line, log_format, location, session=None):
    body = {"event": line, "log_format": log_format, "location": location}
    if session:
        body["token"] = session
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    return request("PUT", f"{base}/logtest", ctx, headers, body)["data"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reports", type=Path, default=reports_dir())
    ap.add_argument("--verbose", action="store_true", help="print the decoded fields of failed cases")
    args = ap.parse_args()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    base = os.environ.get("WAZUH_API_URL", "https://127.0.0.1:55000")
    token = authenticate(base, os.environ.get("WAZUH_API_USER", "wazuh-wui"),
                         os.environ.get("WAZUH_API_PASSWORD", "MyS3cr37P450r.*-"), ctx)   # lab default
    failures = total = 0
    session = None
    for name, line, location, log_format, decoder, rule, level in cases(args.reports):
        total += 1
        result = logtest(base, token, ctx, line, log_format, location, session)
        session = result.get("token", session)
        out = result.get("output", {})
        got = (out.get("decoder", {}).get("name"), out.get("rule", {}).get("id"), out.get("rule", {}).get("level"))
        if got != (decoder, rule, level):
            failures += 1
            print(f"FAIL {name}: expected {(decoder, rule, level)} got {got}")
            if args.verbose:
                print("     fields:", json.dumps(out.get("data", {}))[:600])
    print(f"{total - failures}/{total} logtest cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
