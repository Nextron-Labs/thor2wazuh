"""One collector run: THOR Cloud API -> normalized, framed events in the Wazuh agent's spool file.

Guarantees
* each event is written to the spool once: the ledger (state.py) records, per scan, the last source line
  whose event is durably in the spool. The spool is fsynced before the ledger is saved, every
  COMMIT_EVERY lines and at the end of each scan. A stop (SIGTERM, deadline, line budget) and a spool
  write error commit first; only a hard crash, a failed spool fsync or a failed state save repeat what was
  written since the last commit (at most COMMIT_EVERY events, with the same thor_cloud.event.id, and a scan
  summary or skip event);
* nothing is skipped silently: an encrypted scan, a scan whose thor.json cannot be read within
  OPEN_WINDOW, a log that is too large, changes after ingestion or cannot be processed, and a log
  without THOR JSON v2 events each give one scan_skipped event. Every ingested scan gets a scan_summary
  that compares its counts with the API's log_levels, and every run ends with one heartbeat;
* the watermark never passes an open scan, and an open scan is given up only after an attempt of the
  current run failed (or a complete listing no longer returns it) and OPEN_WINDOW has passed: a paused
  timer, an agent outage or a host that is down never expires anything. A finished scan that opened again
  because THOR Cloud updated it then returns to its status instead.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__, normalize, schema, serialize
from .api import UUID, ApiError, AuthError, IncompleteDownload, LogTooLarge, StopRun, ThorCloudClient, scan_llu
from .config import ConfigError
from .spool import SpoolError, SpoolWriter
from .state import OPEN, PARTIAL, SKIPPED, TERMINAL, NotInitialized, State, StateError

log = logging.getLogger("thor_cloud.collector")
OVERLAP = 6 * 3600              # re-read window below the watermark (late or equal last_launcher_update)
SETTLE = 300                    # wait after a scan's last update before reading its log (to confirm on the real API)
OPEN_WINDOW = 24 * 3600         # an open scan that keeps failing is skipped after this long
LEDGER_RETENTION = 30 * 86400   # finished scans this far below the watermark are forgotten
MAX_LINES_PER_RUN = 10_000      # what an agent restart during a manager outage can lose at most (#30)
RUN_DEADLINE = 20 * 60          # below the unit's TimeoutStartSec
COMMIT_EVERY = 500              # spool fsync + ledger save: the most events a hard crash can repeat
MAX_SOURCE_LINE_BYTES = 1024 * 1024
STAGING = "download.tmp"
HEALABLE = ("download_failed", "download_incomplete", "no_thor_json")   # may work in a later run

LEVEL_KEYS = {"Alert": "alert", "Warning": "warning", "Notice": "notice", "Info": "info", "Error": "error"}
API_LEVEL_KEYS = {"alert": "alerts", "warning": "warnings", "notice": "notices", "info": "infos", "error": "errors"}
SUMMARY_KEYS = tuple(LEVEL_KEYS.values()) + ("emitted",)
SCAN_META_KEYS = ("campaign_id", "hostname", "thor_version", "signature_version")
PROBLEMS = {                    # a scan summary with one of these counters above 0 is degraded
    "invalid_lines": "lines that are not valid JSON or could not be processed",
    "oversized_source_lines": f"lines longer than {MAX_SOURCE_LINE_BYTES} bytes",
    "unsupported_version": "lines that are not THOR JSON v2",
    "other_level": "events with an unexpected THOR level",
}
# The heartbeat reason of an error that ends a run or keeps it from starting; anything else: crashed.
FAILURES = ((AuthError, "auth_failed"), (SpoolError, "spool_error"), (NotInitialized, "not_initialized"),
            (StateError, "state_error"), (ConfigError, "config_error"))
SKIP_MESSAGES = {
    "encrypted": "scan logs are encrypted (logs_encrypted=true); the integration cannot read them",
    "no_thor_json": "thor.json did not become available",
    "download_failed": "thor.json could not be downloaded",
    "download_incomplete": "the download of thor.json kept breaking off",
    "not_returned_by_api": "the THOR Cloud API stopped returning this unfinished scan",
    "too_large": "thor.json is too large to be ingested",
    "processing_failed": "processing thor.json failed",
    "changed_after_ingestion": "thor.json changed after it was ingested; it is not ingested again",
    "unsupported_log_version": "thor.json has no THOR JSON v2 events (other versions are not supported)",
}


class LogChanged(Exception):
    """The new download of a partly ingested scan does not start with the lines already ingested."""


@dataclass
class RunReport:
    status: str = "ok"          # ok | degraded | error
    reason: str = ""
    message: str = ""
    stopped: str = ""           # signal | deadline | budget: ended early, the rest follows in the next run
    scans_seen: int = 0
    scans_done: int = 0
    scans_skipped: int = 0
    scans_failed: int = 0
    scans_pending: int = 0
    events: int = 0
    lines: int = 0              # every spool line of this run (THOR and collector events)
    started: float = field(default_factory=time.monotonic)

    def degrade(self, reason: str, message: str) -> None:
        if self.status == "ok":
            self.status, self.reason, self.message = "degraded", reason, message[:500]

    def fail(self, reason: str, message: str) -> None:
        if self.status != "error":
            self.status, self.reason, self.message = "error", reason, message[:500]


class Collector:
    def __init__(self, client: ThorCloudClient, state: State, spool: SpoolWriter,
                 clock: Callable[[], float] = time.time):
        self.client = client
        self.state = state
        self.spool = spool
        self.clock = clock
        self.report = RunReport()
        self.now = 0
        self.staging = state.dir / STAGING

    # ==========================================================================================
    def run(self) -> RunReport:
        self.now = int(self.clock())
        self.spool.open()                                   # SpoolNotReady: nothing to do before it is
        try:
            self._run()
        except StopRun as exc:
            self.report.stopped = exc.reason
            log.info("stopped early (%s); the remaining work follows in the next run", exc.reason)
        except BaseException as exc:
            self.report.fail(*failure(exc))
            raise
        finally:
            self._end_run()
        return self.report

    def _run(self) -> None:
        self.state.save()                                   # a state that cannot be saved: write nothing
        _remove(self.staging)                               # left by a killed run (the run lock is held)
        scans, complete = self._list_scans(self._search_start())
        for scan in scans:
            self._check_limits()
            self._handle(scan)
        if complete:
            self._expire_unlisted({scan["id"] for scan in scans})

    def _end_run(self) -> None:
        """Best-effort final commit, then the heartbeat; neither hides an error of the run."""
        try:
            self.state.advance_watermark()
            self.state.prune(LEDGER_RETENTION)
            self._commit()
        except (SpoolError, StateError) as exc:
            log.error("final commit failed: %s", exc)
            self.report.fail(*failure(exc))
        self.report.scans_pending = sum(1 for e in self.state.scans.values() if e["status"] in OPEN)
        try:
            self._write(heartbeat_line(self.report, self.state.watermark))
            self.spool.sync()
        except SpoolError as exc:
            if self.report.status != "error":
                raise
            log.error("no heartbeat written: %s", exc)

    def _search_start(self) -> int:
        """Search from the watermark minus the overlap, never below the floor set by 'init'."""
        return max(self.state.floor, (self.state.watermark or 0) - OVERLAP)

    def _list_scans(self, since: int) -> Tuple[List[Dict[str, Any]], bool]:
        listed, problem = self.client.list_scans(since)
        if problem:
            log.error("scan listing incomplete: %s", problem)
            self.report.degrade("listing_incomplete", problem)
        scans = [s for s in listed if isinstance(s.get("id"), str) and UUID.match(s["id"])]
        if len(scans) < len(listed):                        # never downloaded: the id goes into a request
            unexpected = f"{len(listed) - len(scans)} listed scans have an unexpected id and are ignored"
            log.error("%s", unexpected)
            self.report.degrade("listing_incomplete", unexpected)
        self.report.scans_seen = len(scans)

        def order(scan: Dict[str, Any]):                    # scans that failed before go last
            entry = self.state.entry(scan["id"])
            failed = entry is not None and entry["status"] in OPEN and entry.get("reason") in HEALABLE
            return failed, scan_llu(scan), scan["id"]
        return sorted(scans, key=order), problem is None

    def _check_limits(self) -> None:
        reason = "budget" if self.report.lines >= MAX_LINES_PER_RUN else self.client.should_stop()
        if reason:
            raise StopRun(reason)

    # ==========================================================================================
    def _handle(self, scan: Dict[str, Any]) -> None:
        sid, llu = scan["id"], scan_llu(scan)
        entry = self.state.entry(sid)
        if entry and entry["llu"] == llu and entry["status"] in TERMINAL:
            return                                          # nothing new
        if self.now - llu < SETTLE:
            return                                          # still settling: next run
        meta = scan_meta(scan)
        try:
            self._process(scan, sid, llu, meta, entry)
        except (StopRun, AuthError, SpoolError, StateError, OSError):
            raise
        except Exception as exc:                            # a scan that breaks the code never blocks the others
            log.exception("scan %s: processing failed", sid)
            self._skip(sid, llu, meta, "processing_failed", f"{type(exc).__name__}: {exc}")
        finally:
            _remove(self.staging)

    def _process(self, scan, sid: str, llu: int, meta: Dict[str, Any], entry: Optional[Dict[str, Any]]) -> None:
        recheck = entry is not None and entry["status"] in TERMINAL   # THOR Cloud updated a finished scan
        if scan.get("logs_encrypted") is True:
            self._skip(sid, llu, meta, "encrypted")
            return
        logs = scan.get("available_logs")
        if not (isinstance(logs, list) and "thor.json" in logs):
            if recheck:                                     # nothing to compare: keep status and reason
                self.state.touch(sid, llu)
                self._commit()
            else:
                self._failed(sid, llu, meta, "no_thor_json", "thor.json is not available")
            return
        if not recheck:
            entry = self.state.open(sid, llu, self.now, meta["hostname"])   # before the download: holds the watermark
        try:
            sha256 = self.client.download_log(sid, str(self.staging))
        except StopRun as exc:
            if exc.reason == "deadline":                    # a log that does not fit in a run must not block
                self._failed(sid, llu, meta, "download_incomplete", "the download did not end before the run deadline")
            raise
        except LogTooLarge as exc:
            self._skip(sid, llu, meta, "too_large", str(exc))
            return
        except IncompleteDownload as exc:
            self._failed(sid, llu, meta, "download_incomplete", str(exc))
            return
        except AuthError:
            raise
        except ApiError as exc:
            self._failed(sid, llu, meta, "download_failed", str(exc))
            return

        known = entry.get("sha256")
        expect = entry.get("prefix_sha256") if entry["status"] == PARTIAL else None
        if known and sha256 != known and expect is None:   # a finished log changed: never ingested again
            self._skip(sid, llu, meta, "changed_after_ingestion")
            return
        if known and (recheck or "previous" in entry):      # the finished log is unchanged: keep its status
            if recheck:
                self.state.touch(sid, llu)
            else:
                self.state.restore(sid, llu)
            self._commit()
            return
        if recheck:                                         # finished without its log, which exists now
            entry = self.state.open(sid, llu, self.now, meta["hostname"])
        start = entry["lines"] if known else 0              # a partial scan resumes after its lines
        counts = Counter(entry.get("counts") or {}) if known else Counter()
        try:
            last, whole = self._emit_lines(sid, sha256, meta, start, counts, expect)
        except LogChanged as exc:                           # the lines already ingested changed
            self._skip(sid, llu, meta, "changed_after_ingestion", str(exc))
            return
        self._finish(scan, sid, llu, meta, last, sha256, counts, whole)

    def _emit_lines(self, sid: str, sha256: str, meta: Dict[str, Any], start: int, counts: Counter,
                    expect: Optional[str] = None) -> Tuple[int, str]:
        """Write the events of the lines after `start`; return the number of lines of the log and the SHA-256
        of all of them. `expect` is the SHA-256 of lines 1..start as ingested before: the log must start with
        exactly those bytes, else LogChanged is raised before anything is written."""
        line_no = uncommitted = 0
        prefix = hashlib.sha256()                           # every byte of lines 1..line_no
        with open(self.staging, "rb") as fh:
            while True:
                if line_no == start and expect is not None and prefix.hexdigest() != expect:
                    raise LogChanged(f"lines 1-{start} of the new download differ from the lines already ingested")
                raw_bytes = fh.readline(MAX_SOURCE_LINE_BYTES + 1)  # never more than the limit in memory
                if not raw_bytes:
                    break
                line_no += 1
                if len(raw_bytes) > MAX_SOURCE_LINE_BYTES:
                    prefix.update(raw_bytes)
                    rest = raw_bytes
                    while rest and not rest.endswith(b"\n"):     # skip the rest in bounded pieces
                        rest = fh.readline(MAX_SOURCE_LINE_BYTES)
                        prefix.update(rest)
                    if line_no > start:
                        counts["oversized_source_lines"] += 1
                    continue
                if line_no <= start:
                    prefix.update(raw_bytes)
                    continue
                result, problem = self._transform(raw_bytes, meta, line_no)
                if problem:
                    prefix.update(raw_bytes)
                    if problem != "blank":
                        counts[problem] += 1
                    continue
                data, level, moved, truncated = result
                try:
                    self._write(data)
                except SpoolError:
                    self._progress_best_effort(sid, line_no - 1, sha256, counts, prefix.hexdigest())
                    raise
                prefix.update(raw_bytes)
                self.report.events += 1
                counts[level] += 1
                counts["emitted"] += 1
                counts["shape_moved"] += moved
                counts["truncated"] += truncated
                uncommitted += 1
                stop = "budget" if self.report.lines >= MAX_LINES_PER_RUN else self.client.should_stop()
                if stop or uncommitted >= COMMIT_EVERY:
                    self.state.progress(sid, line_no, sha256, counts, self.now, prefix.hexdigest())
                    self._commit()
                    uncommitted = 0
                if stop:
                    raise StopRun(stop)
        if expect is not None and line_no < start:
            raise LogChanged(f"the new download has {line_no} lines, fewer than the {start} already ingested")
        return line_no, prefix.hexdigest()

    def _transform(self, raw_bytes: bytes, meta: Dict[str, Any], line_no: int):
        """One THOR line -> ((framed line, level key, shape moves, truncated), None) or (None, problem)."""
        raw_line = raw_bytes.rstrip(b"\r\n").decode("utf-8", "replace")
        if not raw_line.strip():
            return None, "blank"
        try:
            raw = json.loads(raw_line)
            if not isinstance(raw, dict):
                return None, "invalid_lines"
            if normalize.is_debug(raw):
                return None, "debug_dropped"
            if not normalize.is_supported_version(raw):
                return None, "unsupported_version"
            moved = Counter()
            thor = schema.guard(normalize.normalize_event(raw), moved)
            data, truncated = serialize.to_line(serialize.build_thor_event(thor, meta, line_no, raw_line))
            level = raw.get("level")
            level_key = LEVEL_KEYS.get(level, "other_level") if isinstance(level, str) else "other_level"
            return (data, level_key, sum(moved.values()), 1 if truncated else 0), None
        except Exception as exc:          # e.g. RecursionError on hostile nesting: count, never stop the scan
            log.warning("scan %s line %d not ingested: %s", meta["id"], line_no, type(exc).__name__)
            return None, "invalid_lines"

    def _finish(self, scan, sid: str, llu: int, meta: Dict[str, Any], lines: int, sha256: str,
                counts: Counter, whole: str) -> None:
        """The whole log is processed (`whole`: the SHA-256 of all its lines): one summary, then the ledger
        says done."""
        ingested = dict(lines=lines, sha256=sha256, counts=dict(counts))
        if counts["unsupported_version"] and not counts["emitted"]:
            self._skip(sid, llu, meta, "unsupported_log_version", **ingested)
            return
        try:
            self._emit_summary(scan, meta, counts)
        except SpoolError:                                  # the lines before it stay recorded
            self._progress_best_effort(sid, lines, sha256, counts, whole)
            raise
        self.state.finish(sid, llu, **ingested)
        self._commit()
        self.report.scans_done += 1

    # ==========================================================================================
    def _failed(self, sid: str, llu: int, meta: Dict[str, Any], reason: str, message: str) -> None:
        """An attempt failed for a reason that may heal: the scan stays open, unless it has been open longer
        than OPEN_WINDOW. Every failed attempt makes the run degraded."""
        log.warning("scan %s: %s", sid, message)
        self.report.scans_failed += 1
        self.report.degrade("no_progress", f"scan {sid}: {message}")
        entry = self.state.open(sid, llu, self.now, meta["hostname"], reason)
        if self.now - entry["open_since"] > OPEN_WINDOW:
            self._give_up(sid, entry, meta, reason, message)

    def _give_up(self, sid: str, entry: Dict[str, Any], meta: Dict[str, Any], reason: str, detail: str = "") -> None:
        if "previous" in entry:                             # a finished scan whose recheck never worked
            self.state.restore(sid, entry["llu"])
            self._commit()
        else:
            self._skip(sid, entry["llu"], meta, reason, detail)

    def _skip(self, sid: str, llu: int, meta: Dict[str, Any], reason: str, detail: str = "", **ingested) -> None:
        entry = self.state.entry(sid) or {}
        skipped = {"status": SKIPPED, "reason": reason}
        if not (entry.get("status") == SKIPPED and entry.get("reason") == reason) and entry.get("previous") != skipped:
            message = SKIP_MESSAGES[reason] + (f": {detail[:300]}" if detail else "")
            self._emit_collector({"event": "scan_skipped", "status": "degraded", "reason": reason,
                                  "message": message}, meta)     # the event before the ledger says skipped
            self.report.scans_skipped += 1
        self.state.skip(sid, llu, reason, **ingested)
        self._commit()

    def _expire_unlisted(self, listed: set) -> None:
        """Open scans that a complete listing no longer returns would hold the watermark forever."""
        for sid, entry in list(self.state.scans.items()):
            if entry["status"] in OPEN and sid not in listed and self.now - entry["open_since"] > OPEN_WINDOW:
                meta = {"id": sid, "last_launcher_update": entry["llu"], "hostname": entry.get("hostname", "unknown")}
                self._give_up(sid, entry, meta, "not_returned_by_api")

    # ==========================================================================================
    def _commit(self) -> None:
        self.spool.sync()                       # the ledger never claims a line a power loss could erase
        self.state.save()

    def _progress_best_effort(self, sid: str, lines: int, sha256: str, counts: Counter, prefix_sha256: str) -> None:
        try:
            self.state.progress(sid, lines, sha256, counts, self.now, prefix_sha256)
            self._commit()
        except (SpoolError, StateError) as exc:
            log.error("scan %s: could not record the progress before the spool error: %s", sid, exc)

    def _write(self, data: bytes) -> None:
        self.spool.write(data)
        self.report.lines += 1

    def _emit_collector(self, collector: Dict[str, Any], scan: Optional[Dict[str, Any]] = None) -> None:
        self._write(collector_line(collector, scan))
        log.info("collector event: %s", {k: v for k, v in collector.items() if k in ("event", "status", "reason",
                                                                                     "message")})

    def _emit_summary(self, scan: Dict[str, Any], meta: Dict[str, Any], counts: Counter) -> None:
        api_levels = scan.get("log_levels") if isinstance(scan.get("log_levels"), dict) else None
        match = "unknown"
        if api_levels is not None:
            match = "true" if all(_int(api_levels.get(api_key)) == counts.get(key, 0)
                                  for key, api_key in API_LEVEL_KEYS.items()) else "false"
        problems = [f"{counts[key]} {text}" for key, text in PROBLEMS.items() if counts.get(key)]
        if match == "false":
            problems.insert(0, "the event counts differ from the log_levels of THOR Cloud")
        summary_counts = {key: counts.get(key, 0) for key in SUMMARY_KEYS}
        summary_counts.update((k, v) for k, v in counts.items() if v)
        collector = {"event": "scan_summary", "status": "degraded" if problems else "ok",
                     "message": "; ".join(problems) or "ok", "counts": dict(sorted(summary_counts.items())),
                     "counts_match": match}
        if api_levels is not None:
            collector["api_counts"] = {k: api_levels[k] for k in sorted(api_levels) if k in API_LEVEL_KEYS.values()}
        self._emit_collector(collector, meta)


# ==============================================================================================
def collector_line(collector: Dict[str, Any], scan: Optional[Dict[str, Any]] = None) -> bytes:
    data, _ = serialize.to_line(serialize.build_collector_event(dict(collector, version=__version__), scan))
    return data


def heartbeat_line(report: RunReport, watermark: Optional[int] = None) -> bytes:
    r = report
    stopped = f"stopped early ({r.stopped}); the remaining work follows in the next run" if r.stopped else "ok"
    event = {"event": "heartbeat", "status": r.status, "reason": r.reason, "stopped": r.stopped,
             "message": r.message or stopped,
             "run": {"scans_seen": r.scans_seen, "scans_done": r.scans_done, "scans_skipped": r.scans_skipped,
                     "scans_failed": r.scans_failed, "scans_pending": r.scans_pending, "events": r.events,
                     "duration_seconds": int(time.monotonic() - r.started), "watermark": watermark}}
    return collector_line({k: v for k, v in event.items() if v != ""})     # no empty reason or stopped


def failure(exc: BaseException) -> Tuple[str, str]:
    """The heartbeat reason and message of an error."""
    reason = next((name for kind, name in FAILURES if isinstance(exc, kind)), "crashed")
    return reason, f"{type(exc).__name__}: {exc}" if reason == "crashed" else str(exc)


def scan_meta(scan: Dict[str, Any]) -> Dict[str, Any]:
    meta = {"id": scan["id"], "last_launcher_update": scan_llu(scan), "hostname": "unknown"}
    meta.update((k, scan[k]) for k in SCAN_META_KEYS
                if isinstance(scan.get(k), (str, int)) and not isinstance(scan.get(k), bool) and scan.get(k) != "")
    return meta


def _int(value: Any) -> int:
    if isinstance(value, bool):
        return -1
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return -1


def _remove(path: Path) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
