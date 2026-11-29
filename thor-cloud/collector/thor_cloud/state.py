"""Collector state: the floor, the watermark and the scan ledger (one atomic JSON file), and the run lock.

Ledger entry per THOR Cloud scan UUID:
  llu         last_launcher_update the entry refers to (epoch seconds)
  status      pending or partial (open), done or skipped (finished)
  reason      why a scan was skipped, or why the last attempt of an open scan failed
  lines       last source line of thor.json whose event is durably in the spool
  sha256      digest of the thor.json those lines come from
  prefix_sha256  digest of lines 1..lines exactly as ingested (partial scans only): a new download that
              starts with the same bytes is continued, even if the log grew
  counts      events per THOR level and other counters (cumulative over resumes)
  open_since  when the scan became open or last made progress (open scans only)
  hostname    the scan's host (open scans only: a skip event may need it after the API stops returning it)
  previous    status and reason of a finished scan that opened again because its recheck failed: if the
              recheck never works, the scan returns to them (open scans only, until they make progress)

The watermark is the highest llu of finished scans, held below every open scan. The floor only rises: it
is set by 'init' and follows the pruning, so a forgotten scan is never searched again.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

PENDING, PARTIAL, DONE, SKIPPED = "pending", "partial", "done", "skipped"
OPEN = frozenset({PENDING, PARTIAL})
TERMINAL = frozenset({DONE, SKIPPED})
STATE_FILE = "state.json"
LOCK_FILE = "collector.lock"


class StateError(Exception):
    pass


class AlreadyRunning(StateError):
    pass


class NotInitialized(StateError):
    pass


class State:
    def __init__(self, directory: str):
        self.dir = Path(directory)
        self.path = self.dir / STATE_FILE
        self.data: Dict[str, Any] = {"version": 1, "watermark": None, "scans": {}}
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise StateError(f"state file {self.path} is not readable: {exc}") from exc
            if not isinstance(loaded, dict) or loaded.get("version") != 1 or not isinstance(loaded.get("scans"), dict):
                raise StateError(f"state file {self.path} has an unknown format")
            self.data = loaded

    # -- initialization -------------------------------------------------------------------------
    @property
    def initialized(self) -> bool:
        return isinstance(self.data.get("floor"), int)

    @property
    def floor(self) -> int:
        """Epoch seconds before which no scan is collected (set once by 'init')."""
        if not self.initialized:
            raise NotInitialized("the collector state is not initialized: run "
                                 "'thor-cloud-collector init --since 24h' once (see README)")
        return self.data["floor"]

    def init(self, floor: int) -> None:
        if self.path.exists():
            raise StateError(f"{self.path} already exists: the collector is already initialized")
        self.data = {"version": 1, "floor": max(0, int(floor)), "watermark": None, "scans": {}}
        try:
            self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise StateError(f"cannot create {self.dir}: {exc}") from exc
        self.save()

    # -- ledger ---------------------------------------------------------------------------------
    @property
    def scans(self) -> Dict[str, Dict[str, Any]]:
        return self.data["scans"]

    @property
    def watermark(self) -> Optional[int]:
        return self.data.get("watermark")

    def entry(self, scan_id: str) -> Optional[Dict[str, Any]]:
        return self.scans.get(scan_id)

    def open(self, scan_id: str, llu: int, now: int, hostname: str, reason: Optional[str] = None) -> Dict[str, Any]:
        """A scan is being worked on (reason: why its last attempt failed). A finished entry that opens again
        keeps what is already ingested (lines, sha256, counts) and remembers its status and reason."""
        entry = self.scans.get(scan_id)
        if entry is None:
            entry = self.scans[scan_id] = {"lines": 0, "status": PENDING, "open_since": now}
        elif entry["status"] in TERMINAL:
            previous = {k: entry.pop(k) for k in ("status", "reason") if k in entry}
            entry.update(status=PENDING, open_since=now, previous=previous)
        entry.update(llu=llu, hostname=hostname)
        if reason:
            entry["reason"] = reason
        return entry

    def touch(self, scan_id: str, llu: int) -> None:
        """THOR Cloud updated a finished scan but its log is unchanged: keep status and reason."""
        self.scans[scan_id]["llu"] = llu

    def progress(self, scan_id: str, lines: int, sha256: str, counts: Dict[str, int], now: int,
                 prefix_sha256: str) -> None:
        entry = self.scans[scan_id]
        if lines > entry.get("lines", 0) or "open_since" not in entry:
            entry["open_since"] = now                    # progress: the scan is not stuck
        entry.update(status=PARTIAL, lines=lines, sha256=sha256, counts=dict(counts), prefix_sha256=prefix_sha256)
        entry.pop("reason", None)
        entry.pop("previous", None)                      # being ingested now: no longer the finished scan

    def finish(self, scan_id: str, llu: int, lines: int, sha256: str, counts: Dict[str, int]) -> None:
        self._close(scan_id, status=DONE, llu=llu, lines=lines, sha256=sha256, counts=dict(counts))
        self.scans[scan_id].pop("reason", None)

    def skip(self, scan_id: str, llu: int, reason: str, **ingested) -> None:
        """Finished without (complete) ingestion; `ingested` may record lines, sha256 and counts."""
        self.scans.setdefault(scan_id, {"lines": 0})
        self._close(scan_id, status=SKIPPED, llu=llu, reason=reason, **ingested)

    def restore(self, scan_id: str, llu: int) -> None:
        """A reopened finished scan whose recheck never worked returns to its status and reason."""
        entry = self.scans[scan_id]
        entry.pop("reason", None)
        self._close(scan_id, llu=llu, **entry.pop("previous"))

    def _close(self, scan_id: str, **fields) -> None:
        entry = self.scans[scan_id]
        entry.update(fields)
        for key in ("open_since", "hostname", "previous", "prefix_sha256"):
            entry.pop(key, None)

    def reopen(self, scan_id: str, now: int) -> bool:
        """reingest-scan: the next run ingests the scan again from line 1 (its events then exist twice)."""
        entry = self.scans.get(scan_id)
        if entry is None:
            return False
        self.scans[scan_id] = {"llu": entry["llu"], "status": PENDING, "reason": "reingest", "lines": 0,
                               "open_since": now, "hostname": entry.get("hostname", "unknown")}
        if self.watermark is not None:                   # the next search must list it again
            self.data["watermark"] = min(self.watermark, entry["llu"] - 1)
        return True

    def advance_watermark(self) -> None:
        """Highest llu of finished scans, but never past a scan that is still open."""
        finished = [e["llu"] for e in self.scans.values() if e["status"] in TERMINAL]
        still_open = [e["llu"] for e in self.scans.values() if e["status"] in OPEN]
        mark = self.watermark
        if finished:
            mark = max(finished) if mark is None else max(mark, max(finished))
        if still_open and mark is not None:
            mark = min(mark, min(still_open) - 1)
        self.data["watermark"] = mark

    def prune(self, retention: int) -> None:
        """Forget finished scans far behind the watermark (bounded state size); the floor follows, so the
        search never lists a forgotten scan again (it would be taken for a new one)."""
        if self.watermark is not None:
            limit = self.watermark - retention
            self.data["floor"] = max(self.data["floor"], limit)
            self.data["scans"] = {sid: e for sid, e in self.scans.items() if e["status"] in OPEN or e["llu"] >= limit}

    # -- persistence ----------------------------------------------------------------------------
    def save(self) -> None:
        """Atomic replace: write a temporary file, fsync it, rename it, fsync the directory."""
        tmp = self.path.with_suffix(".tmp")
        data = memoryview(json.dumps(self.data, separators=(",", ":"), sort_keys=True).encode())
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                while data:
                    data = data[os.write(fd, data):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
            dir_fd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise StateError(f"cannot save {self.path}: {exc}") from exc


class RunLock:
    """Exclusive lock so that two collector runs never overlap."""

    def __init__(self, directory: str):
        self.path = Path(directory) / LOCK_FILE
        self.fd: Optional[int] = None

    def acquire(self) -> None:
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as exc:
            raise StateError(f"cannot open the run lock {self.path}: {exc}") from exc
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(self.fd)
            raise AlreadyRunning("another collector run holds the lock") from exc

    def release(self) -> None:
        os.close(self.fd)                                # closing the only descriptor releases the lock

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
