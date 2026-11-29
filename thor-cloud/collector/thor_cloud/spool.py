"""Spool writer: append framed lines to the daily spool file read by the Wazuh agent.

Lab-verified Wazuh 4.14 behaviour this module is built around (docs/design.md): a file that logcollector
has not registered yet is opened at its END when it is found, so lines written before that are lost.
Therefore the collector never creates spool files: a root helper pre-creates one file per UTC day in
advance in a root-owned directory (the collector cannot create, rename or replace entries there), and
the collector only appends to a file that already exists, is a regular file, and is either non-empty
or older than ``MIN_AGE``.

Lines are written at most LINES_PER_SECOND per second, below the 500 events per second the agent sends:
logcollector reads new lines within seconds into the agent's event buffer, which is in memory, so an
unpaced run would sit there for many seconds (20 s for 10,000 lines at 500 per second) and an agent restart
in that time would lose it (verified with 40,000 lines, design notes #26).

Files are opened with O_APPEND|O_NOFOLLOW and never truncated or renamed (truncation would make
logcollector read the file again from the start). A write that fails in the middle of a line closes
the file; reopening it terminates the half-written line, so it is never glued to the next event. Once
written lines could not be fsynced, every later sync fails: the ledger is never saved past them.
"""
from __future__ import annotations

import logging
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("thor_cloud.spool")
PREFIX = "thor-cloud-"
SUFFIX = ".log"
MIN_AGE = 300           # an empty spool file younger than this may not be registered by the agent yet
LINES_PER_SECOND = 400  # below the agent's client_buffer events_per_second (500)


class SpoolError(Exception):
    pass


class SpoolNotReady(SpoolError):
    """Today's spool file does not exist yet or is too new to be registered by logcollector."""


def spool_name(epoch: float) -> str:
    return PREFIX + datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y%m%d") + SUFFIX


class SpoolWriter:
    def __init__(self, directory: str, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep):
        self.dir = Path(directory)
        self.clock = clock
        self.sleep = sleep
        self.fd: Optional[int] = None
        self.name: Optional[str] = None
        self.unsynced = False               # written lines that are not known to be on disk yet
        self._due = 0.0                     # time.monotonic() at which the next line may be written

    # -- lifecycle ------------------------------------------------------------------------------
    def open(self) -> None:
        name = spool_name(self.clock())
        if self.fd is not None and name == self.name:
            return
        self.close()
        path = self.dir / name
        try:
            fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError as exc:
            raise SpoolNotReady(f"spool file {path} does not exist (created by the spool helper)") from exc
        except OSError as exc:
            raise SpoolError(f"cannot open spool file {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SpoolError(f"refusing spool file {path}: it is not a regular file")
            if st.st_size == 0 and self.clock() - st.st_mtime < MIN_AGE:
                raise SpoolNotReady(f"spool file {path} is younger than {MIN_AGE}s; "
                                    "waiting until the Wazuh agent has registered it")
            if st.st_size and os.pread(fd, 1, st.st_size - 1) != b"\n":
                os.write(fd, b"\n")             # a crash in the middle of a write: terminate the line
                os.fsync(fd)
                log.warning("terminated an incomplete last line in %s", name)
        except OSError as exc:
            os.close(fd)
            raise SpoolError(f"cannot prepare spool file {path}: {exc}") from exc
        except SpoolError:
            os.close(fd)
            raise
        self.fd, self.name = fd, name

    def close(self) -> None:
        if self.fd is not None:
            try:
                self.sync()
            finally:
                self._drop()

    def _drop(self, sync: bool = False) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            try:
                if sync:
                    os.fsync(fd)                             # best effort: keep the complete lines before it
                    self.unsynced = False
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    # -- writing --------------------------------------------------------------------------------
    def write(self, line: bytes) -> None:
        wait = self._due - time.monotonic()                  # pacing: never a burst, not even after a pause
        if wait > 0:
            self.sleep(wait)
        self._due = max(self._due, time.monotonic()) + 1 / LINES_PER_SECOND
        self.open()                                          # also switches file at UTC midnight
        self.unsynced = True
        try:
            view = memoryview(line)
            while view:
                view = view[os.write(self.fd, view):]
        except OSError as exc:
            self._drop(sync=True)                            # reopening terminates the half line
            raise SpoolError(f"cannot write to spool file {self.name}: {exc}") from exc

    def sync(self) -> None:
        if self.fd is None:
            if self.unsynced:
                raise SpoolError(f"lines written to spool file {self.name} could not be synced to disk")
            return
        try:
            os.fsync(self.fd)
            self.unsynced = False
        except OSError as exc:
            self._drop()
            raise SpoolError(f"cannot sync spool file {self.name}: {exc}") from exc
