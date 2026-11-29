"""Command line of the THOR Cloud collector. Every command runs as the collector user (thor-cloud).

  thor-cloud-collector init --since 24h|7d|@EPOCH
        create the state once: the first run collects the scans updated since then
        (needs no API key, no spool and no network)
  thor-cloud-collector run              one collection run (started by the systemd timer)
  thor-cloud-collector check            check configuration, API key, state, spool and API access
  thor-cloud-collector status           summary of the scan ledger
  thor-cloud-collector reingest-scan UUID
        ingest a scan again from line 1 in the next run (its events then exist twice)

Options: --config FILE (default /etc/thor-cloud/collector.ini), --log-level DEBUG|INFO|WARNING|ERROR.
Exit codes: 0 ok, 1 degraded, failed or spool not ready, 2 configuration or state error,
3 authentication failed, 4 another run is active.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone

from . import __version__, config
from .api import UUID, ApiError, AuthError, StopRun, ThorCloudClient
from .collector import RUN_DEADLINE, Collector, RunReport, failure, heartbeat_line
from .spool import SpoolError, SpoolNotReady, SpoolWriter
from .state import AlreadyRunning, RunLock, State, StateError

log = logging.getLogger("thor_cloud")
CHECK_DEADLINE = 120
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


def since_epoch(value: str, now: int) -> int:
    """'24h', '7d' (relative to now) or '@<epoch seconds>' (absolute) -> epoch seconds."""
    value = value.strip()
    if value.startswith("@") and value[1:].isdigit():
        return int(value[1:])
    if value.isdigit():
        raise config.ConfigError("--since: use a duration with a unit (24h, 7d) or an absolute start as @<epoch>")
    return max(0, now - config.parse_duration(value))


def _spool() -> SpoolWriter:
    return SpoolWriter(config.SPOOL_DIR)


def cmd_init(since: str) -> int:
    floor = since_epoch(since, int(time.time()))
    with RunLock(config.STATE_DIR):
        State(config.STATE_DIR).init(floor)
    start = datetime.fromtimestamp(floor, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"collector initialized: the first run collects the scans updated since {start} (@{floor})")
    return 0


def cmd_run(config_path: str) -> int:
    lock = RunLock(config.STATE_DIR)
    try:
        lock.acquire()
    except AlreadyRunning:
        raise
    except StateError as exc:
        return _failed_before_start(exc)
    try:
        try:
            cfg = config.load(config_path)
            state = State(config.STATE_DIR)
            state.floor                                     # NotInitialized before 'init'
            client = ThorCloudClient(cfg, deadline=time.monotonic() + RUN_DEADLINE)
        except (config.ConfigError, StateError) as exc:
            return _failed_before_start(exc)
        with stop_on_signals(client):
            report = Collector(client, state, _spool()).run()
    finally:
        lock.release()
    log.info("run finished: status=%s%s scans_seen=%d done=%d skipped=%d pending=%d failed=%d events=%d%s",
             report.status, f" reason={report.reason}" if report.reason else "", report.scans_seen,
             report.scans_done, report.scans_skipped, report.scans_pending, report.scans_failed, report.events,
             f" stopped={report.stopped}" if report.stopped else "")
    return 0 if report.status == "ok" else 1


@contextmanager
def stop_on_signals(client: ThorCloudClient):
    """SIGTERM (systemctl stop) and SIGINT only ask the run to stop: it then commits its progress and
    writes its heartbeat, so that the next run neither repeats nor loses events."""
    def handler(signum, frame):
        client.stop()
    previous = {sig: signal.signal(sig, handler) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)


def _failed_before_start(exc: Exception) -> int:
    """A run that cannot start still writes one error heartbeat (if the spool is usable), then exits 2."""
    reason, message = failure(exc)
    log.error("%s: %s", reason, message)
    try:
        spool = _spool()
        spool.write(heartbeat_line(RunReport(status="error", reason=reason, message=message[:500])))
        spool.close()
    except (SpoolError, OSError) as err:
        log.warning("no error heartbeat written: %s", err)
    return 2


def cmd_check(config_path: str) -> int:
    cfg = config.load(config_path)
    state = State(config.STATE_DIR)
    spool = _spool()
    spool.open()
    spool.close()
    try:
        total = ThorCloudClient(cfg, deadline=time.monotonic() + CHECK_DEADLINE).check()
    except StopRun:
        log.error("THOR Cloud did not answer within %d seconds: check the network path, the proxy and the "
                  "firewall", CHECK_DEADLINE)
        return 1
    print(json.dumps({"config": "ok", "state": "initialized" if state.initialized else "not initialized",
                      "spool": spool.name, "api": "ok", "scans_visible": total}))
    return 0


def cmd_status() -> int:
    state = State(config.STATE_DIR)
    by_status = Counter(e.get("status") for e in state.scans.values())
    attention = {sid: {k: e[k] for k in ("status", "reason", "llu", "hostname", "open_since") if k in e}
                 for sid, e in state.scans.items() if e.get("status") != "done"}
    print(json.dumps({"initialized": state.initialized, "floor": state.data.get("floor"),
                      "watermark": state.watermark, "scans": dict(by_status), "attention": attention}, indent=1))
    return 0


def cmd_reingest(scan_id: str) -> int:
    """Mark a scan so that the next run ingests it again from line 1 (its events appear twice)."""
    with RunLock(config.STATE_DIR):
        state = State(config.STATE_DIR)
        if not state.reopen(scan_id, int(time.time())):
            print(f"scan {scan_id} is not in the ledger")
            return 1
        state.save()
    print(f"scan {scan_id} will be ingested again from line 1 by the next run (its events then exist twice)")
    return 0


def _scan_uuid(value: str) -> str:
    if not UUID.match(value):
        raise argparse.ArgumentTypeError(f"not a scan UUID: {value!r}")
    return value


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="thor-cloud-collector", description="THOR Cloud -> Wazuh collector",
                                 epilog="Exit codes: 0 ok, 1 degraded, failed or spool not ready, 2 configuration "
                                        "or state error, 3 authentication failed, 4 another run is active.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--config", default=config.DEFAULT_CONFIG, help="configuration file (default: %(default)s)")
    ap.add_argument("--log-level", default="INFO", type=str.upper, choices=LOG_LEVELS)
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMMAND")
    init = sub.add_parser("init", help="create the state once (how far back the first run collects)")
    init.add_argument("--since", required=True, help="24h, 7d (before now) or @EPOCH (absolute start)")
    sub.add_parser("run", help="one collection run (started by the systemd timer)")
    sub.add_parser("check", help="check configuration, API key, state, spool and API access (writes nothing)")
    sub.add_parser("status", help="summary of the scan ledger")
    reingest = sub.add_parser("reingest-scan", help="ingest a scan again from line 1 in the next run")
    reingest.add_argument("scan_id", type=_scan_uuid, metavar="UUID")
    return ap


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, args.log_level),
                        format="%(levelname)s %(name)s: %(message)s")
    if os.geteuid() == 0:
        log.error("refusing to run as root: run as the collector user, e.g. 'sudo -u thor-cloud "
                  "thor-cloud-collector status' or 'systemctl start thor-cloud-collector.service'")
        return 2
    try:
        if args.command == "init":
            return cmd_init(args.since)
        if args.command == "run":
            return cmd_run(args.config)
        if args.command == "check":
            return cmd_check(args.config)
        if args.command == "status":
            return cmd_status()
        return cmd_reingest(args.scan_id)
    except AlreadyRunning as exc:
        log.warning("%s", exc)
        return 4
    except (config.ConfigError, StateError) as exc:
        log.error("configuration or state error: %s", exc)
        return 2
    except AuthError as exc:
        log.error("THOR Cloud authentication failed: %s", exc)
        return 3
    except SpoolNotReady as exc:
        log.warning("spool not ready: %s", exc)
        return 1
    except (SpoolError, ApiError) as exc:
        log.error("%s", exc)
        return 1
    except OSError as exc:
        log.error("local I/O error: %s", exc)
        return 1
