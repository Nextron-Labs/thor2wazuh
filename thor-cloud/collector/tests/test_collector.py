"""Runtime tests: collector + API client + state + spool against the mock THOR Cloud API.

Uses a subset of the THOR reports (THOR_REPORTS_DIR); skipped when they are not available.
"""
import base64
import http.client
import http.server
import json
import os
import select
import shutil
import signal
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from thor_cloud import api, cli, collector, config, normalize, spool as spool_mod
from thor_cloud.collector import Collector
from thor_cloud.config import Config
from thor_cloud.spool import SpoolError, SpoolNotReady, SpoolWriter, spool_name
from thor_cloud.state import State, StateError

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "dev/mock_api"))
from mock_thor_cloud import MockThorCloud, is_encrypted, report_files, reports_dir  # noqa: E402

REPORTS = reports_dir()
KEY = "lab-key-123"
DAY = 86400


def expected_events(path: Path) -> Counter:
    counts = Counter()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            raw = json.loads(line)
            if not normalize.is_debug(raw) and normalize.is_supported_version(raw):
                counts[raw.get("level")] += 1
    return counts


class LabRuns(unittest.TestCase):
    """Collector runs against the mock API with a subset of the reports: setup and helpers, no tests."""

    @classmethod
    def setUpClass(cls):
        files = report_files(REPORTS)
        plain = [p for p in files if not is_encrypted(p)]
        encrypted = [p for p in files if is_encrypted(p)]
        cls.subset = sorted(plain, key=lambda p: p.stat().st_size)[:7] + encrypted[:1]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.now = time.time()
        self.mock = MockThorCloud(REPORTS, KEY, base_time=int(self.now) - 7200, tie_size=3, limit=self.subset)
        self.url = self.mock.start()
        (self.tmp / "spool").mkdir()
        for day in (-1, 0, 1, 2, 3):
            path = self.tmp / "spool" / spool_name(self.now + day * DAY)
            path.touch()
            os.utime(path, (self.now - 3600, self.now - 3600))
        self.state_dir = str(self.tmp / "state")
        State(self.state_dir).init(int(self.now) - 30 * DAY)          # init --since 30d
        self.constants(SETTLE=0, COMMIT_EVERY=50, PAGE_SIZE=2)

    def tearDown(self):
        self.mock.stop()
        shutil.rmtree(self.tmp)

    def constants(self, **values):
        """Patch module constants that production never changes (shorter values for the tests)."""
        for name, value in values.items():
            module = api if name in ("PAGE_SIZE", "MAX_LOG_BYTES", "READ_CHUNK") else collector
            patcher = mock.patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def config(self, **overrides):
        return Config(**dict(dict(url=self.url, allow_insecure_http=True, api_key=KEY), **overrides))

    def client(self, cfg=None, sleep=None):
        return api.ThorCloudClient(cfg or self.config(), deadline=time.monotonic() + 600,
                                   sleep=sleep or (lambda s: None))

    def run_once(self, clock=None, writer=None, client=None, signals=False):
        clock = clock or time.time
        client = client or self.client()
        writer = writer or SpoolWriter(str(self.tmp / "spool"), clock=clock)
        run = Collector(client, State(self.state_dir), writer, clock=clock).run
        if signals:
            with cli.stop_on_signals(client):
                return run()
        return run()

    # -- reading the spool ----------------------------------------------------------------------
    def spool_objects(self):
        """(every parsed event, number of unparseable lines) in write order."""
        objects, broken = [], 0
        for path in sorted((self.tmp / "spool").glob("thor-cloud-*.log")):
            for raw in path.read_bytes().splitlines():
                if not raw:
                    continue
                try:
                    objects.append(json.loads(raw.decode("utf-8").partition("thor-cloud: ")[2]))
                except ValueError:
                    broken += 1
        return objects, broken

    def thor_events(self):
        return [o for o in self.spool_objects()[0] if "thor" in o]

    def collector_events(self, event=None, scan_id=None):
        out = [o["thor_cloud"] for o in self.spool_objects()[0] if "collector" in o.get("thor_cloud", {})]
        return [c for c in out if (event is None or c["collector"]["event"] == event)
                and (scan_id is None or c.get("scan", {}).get("id") == scan_id)]

    def heartbeats(self):
        return [c["collector"] for c in self.collector_events("heartbeat")]

    def plain_scans(self):
        return [s for s in self.mock.scans.values() if not s["logs_encrypted"]]

    def plain_scan(self):
        return self.plain_scans()[0]

    def entry(self, scan_id):
        return State(self.state_dir).entry(scan_id)

    def expected_total(self):
        return sum(sum(expected_events(p).values()) for p in self.subset if not is_encrypted(p))

    def assert_exactly_once(self):
        ids = [e["thor_cloud"]["event"]["id"] for e in self.thor_events()]
        self.assertEqual(len(ids), len(set(ids)), "duplicates")
        self.assertEqual(len(ids), self.expected_total(), "events lost")

    def run_until_done(self, **kwargs):
        for _ in range(100):
            if not self.run_once(**kwargs).stopped:
                return
        self.fail("the runs never finished")



@unittest.skipUnless(REPORTS.is_dir(), "THOR reports not available")
class CollectorRuns(LabRuns):
    # ---- normal operation ---------------------------------------------------------------------
    def test_first_run_ingests_everything_once_and_second_run_nothing(self):
        report = self.run_once()
        self.assert_exactly_once()
        self.assertEqual((report.status, report.events), ("ok", self.expected_total()))
        kinds = Counter(c["collector"]["event"] for c in self.collector_events())
        self.assertEqual(kinds, Counter(scan_summary=len(self.subset) - 1, scan_skipped=1, heartbeat=1))
        for summary in self.collector_events("scan_summary"):
            self.assertEqual((summary["collector"]["status"], summary["collector"]["counts_match"]), ("ok", "true"))
        self.assertEqual(self.collector_events("scan_skipped")[0]["collector"]["reason"], "encrypted")
        self.assertEqual(self.heartbeats()[-1]["status"], "ok")
        self.run_once()
        self.assert_exactly_once()                                      # nothing new, no duplicates
        self.assertEqual(len(self.heartbeats()), 2)
        self.assertEqual(len(self.collector_events("scan_skipped")), 1)

    def test_line_budget_stops_cleanly_and_the_next_runs_continue(self):
        self.constants(MAX_LINES_PER_RUN=7)
        report = self.run_once()
        self.assertEqual((report.status, report.stopped), ("ok", "budget"))
        self.assertEqual(self.heartbeats()[-1]["stopped"], "budget")
        self.assertLessEqual(len(self.spool_objects()[0]), 7 + 1)       # the budget plus the heartbeat
        self.run_until_done()
        self.assert_exactly_once()

    def test_init_floor_is_kept_when_the_first_run_finishes_nothing(self):
        old = self.plain_scan()
        old["last_launcher_update"] = int(self.now) - 40 * DAY          # before the floor of init --since 30d
        self.constants(MAX_LINES_PER_RUN=3)
        self.run_until_done()
        self.assertFalse([e for e in self.thor_events() if e["thor_cloud"]["scan"]["id"] == old["id"]],
                         "a scan older than the floor was ingested")

    def test_pagination_when_the_server_caps_the_page_size(self):
        self.mock.max_page = 2
        self.constants(PAGE_SIZE=5)
        self.run_once()
        self.assert_exactly_once()

    def test_retries_keep_every_event(self):
        self.mock.fail_every = 3                                         # every 3rd request: 503
        self.run_once()
        self.assert_exactly_once()

    def test_scans_that_failed_before_are_processed_last(self):
        first, second = self.plain_scans()[:2]
        state = State(self.state_dir)
        state.open(first["id"], first["last_launcher_update"], int(self.now), "h", "download_failed")
        listed = [dict(first), dict(second)]

        class Lister:
            def list_scans(self, since):
                return listed, None
        order, complete = Collector(Lister(), state, None)._list_scans(0)
        self.assertEqual([s["id"] for s in order], [second["id"], first["id"]])
        self.assertTrue(complete)

    # ---- open scans: one rule (R2) ------------------------------------------------------------
    def test_partial_scan_resumes_after_the_window_without_a_skip(self):
        self.constants(MAX_LINES_PER_RUN=30)
        self.assertEqual(self.run_once().stopped, "budget")
        partial = [sid for sid, e in State(self.state_dir).scans.items() if e["status"] == "partial"]
        self.assertTrue(partial)
        later = time.time() + 25 * 3600
        self.run_until_done(clock=lambda: later)
        self.assertEqual([c["collector"]["reason"] for c in self.collector_events("scan_skipped")], ["encrypted"])
        self.assert_exactly_once()

    def test_missing_thor_json_is_ingested_when_it_appears_after_the_window(self):
        scan = self.plain_scan()
        logs, scan["available_logs"] = scan["available_logs"], ["launcher.log"]
        self.run_once()
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("pending", "no_thor_json"))
        self.assertEqual((self.heartbeats()[-1]["status"], self.heartbeats()[-1]["reason"]), ("degraded", "no_progress"))
        scan["available_logs"] = logs
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)
        self.assertEqual(self.entry(scan["id"])["status"], "done")
        self.assertFalse(self.collector_events("scan_skipped", scan["id"]))
        self.assert_exactly_once()

    def test_missing_thor_json_is_skipped_when_an_attempt_fails_after_the_window(self):
        scan = self.plain_scan()
        scan["available_logs"] = ["launcher.log"]
        self.run_once()
        self.run_once(clock=lambda: time.time() + 3600)                 # inside the window: still open
        self.assertEqual(self.entry(scan["id"])["status"], "pending")
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)
        self.run_once(clock=lambda: later + 600)
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "no_thor_json"))
        skips = self.collector_events("scan_skipped", scan["id"])
        self.assertEqual([s["collector"]["reason"] for s in skips], ["no_thor_json"])    # once
        self.assertEqual(skips[0]["scan"]["hostname"], scan["hostname"])

    def test_failing_download_stays_open_then_is_skipped_after_the_window(self):
        victim = self.plain_scan()
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == victim["id"] else original_log(sid)   # 404
        self.run_once()
        entry = self.entry(victim["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("pending", "download_failed"))
        self.assertEqual(self.heartbeats()[-1]["run"]["scans_failed"], "1")
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)
        entry = self.entry(victim["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "download_failed"))
        self.assertEqual(len(self.collector_events("scan_skipped", victim["id"])), 1)

    def test_too_large_is_skipped_at_once_and_reported_once(self):
        self.constants(MAX_LOG_BYTES=100)
        self.run_once()
        scan = self.plain_scan()
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "too_large"))
        scan["last_launcher_update"] += 60                               # THOR Cloud touches the scan
        self.run_once()
        self.assertEqual(len(self.collector_events("scan_skipped", scan["id"])), 1)
        self.assertEqual(self.entry(scan["id"])["llu"], scan["last_launcher_update"])
        self.assertFalse(self.thor_events())

    # ---- finished scans that THOR Cloud updates (R3) ------------------------------------------
    def test_progress_survives_a_failed_download(self):
        self.run_once()
        before = self.thor_events()
        scan = self.plain_scan()
        scan["last_launcher_update"] += 60                      # THOR Cloud touches a finished scan
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == scan["id"] else original_log(sid)     # one 404
        self.run_once()
        self.assertEqual(State(self.state_dir).entry(scan["id"])["status"], "pending")
        self.mock.log = original_log
        self.run_once()
        after = self.thor_events()
        self.assertEqual(len(after), len(before), "a finished scan must not be emitted again")
        self.assertEqual(State(self.state_dir).entry(scan["id"])["status"], "done")
        self.assertEqual(len(self.collector_events("scan_summary", scan["id"])), 1)

    def test_unchanged_log_of_a_touched_scan_keeps_status_and_reason(self):
        done, v3 = self.plain_scans()[:2]
        self.mock.set_content(v3["id"], b'{"meta":{"level":"Alert"},"log_version":"v3.0.0"}\n')
        self.run_once()
        lines = len(self.spool_objects()[0])
        for scan in (done, v3):
            scan["last_launcher_update"] += 60
        self.run_once()
        self.assertEqual(len(self.spool_objects()[0]), lines + 1)        # only the heartbeat
        self.assertEqual(self.entry(done["id"])["status"], "done")
        entry = self.entry(v3["id"])
        self.assertEqual((entry["status"], entry["reason"], entry["llu"]),
                         ("skipped", "unsupported_log_version", v3["last_launcher_update"]))

    def test_touched_finished_scan_without_thor_json_stays_finished(self):
        self.run_once()
        scan = self.plain_scan()
        scan["last_launcher_update"] += 60
        scan["available_logs"] = ["launcher.log"]                        # e.g. logs disposed of later
        report = self.run_once()
        self.assertEqual(report.status, "ok")
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["llu"]), ("done", scan["last_launcher_update"]))

    def test_skipped_scan_is_ingested_when_thor_cloud_updates_it_with_thor_json(self):
        scan = self.plain_scan()
        logs, scan["available_logs"] = scan["available_logs"], ["launcher.log"]
        self.run_once()
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)
        self.assertEqual(self.entry(scan["id"])["status"], "skipped")
        scan["available_logs"] = logs
        scan["last_launcher_update"] += 60
        self.run_once(clock=lambda: later)
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["llu"]), ("done", scan["last_launcher_update"]))
        self.assert_exactly_once()

    def test_log_changed_after_ingestion_is_skipped_once_and_not_reingested(self):
        self.run_once()
        before = len(self.thor_events())
        scan = self.plain_scan()
        extra = json.dumps({"time": "2000-01-01T00:00:00Z", "hostname": "h", "level": "Alert", "module": "Filescan",
                            "message": "APPENDED", "log_version": "v2.0.0"}).encode() + b"\n"
        old = Path(scan["_path"]).read_bytes()
        self.mock.set_content(scan["id"], old + (b"" if old.endswith(b"\n") else b"\n") + extra)
        self.run_once()
        self.mock.set_content(scan["id"], b'{"level":"Alert","module":"X","message":"NEW","log_version":"v2.0.0"}\n')
        self.run_once()
        self.assertEqual(len(self.thor_events()), before)
        skips = self.collector_events("scan_skipped", scan["id"])
        self.assertEqual([s["collector"]["reason"] for s in skips], ["changed_after_ingestion"])
        self.assertEqual(self.entry(scan["id"])["status"], "skipped")

    # ---- resume of a partly ingested scan -----------------------------------------------------
    @staticmethod
    def alert_lines(first, last, newline_at_end=True):
        lines = [json.dumps({"time": "2000-01-01T00:00:00Z", "hostname": "h", "level": "Alert", "module": "Filescan",
                             "message": f"line {i}", "log_version": "v2.0.0"}) for i in range(first, last + 1)]
        return ("\n".join(lines) + ("\n" if newline_at_end else "")).encode()

    def stop_after(self, scan_id, k):
        """A client and a spool writer that stop the run after the k-th THOR event of one scan."""
        client, seen = self.client(), Counter()

        class StopAfter(SpoolWriter):
            def write(self, line):
                super().write(line)
                if b'"thor":{' in line and scan_id.encode() in line:
                    seen["n"] += 1
                    if seen["n"] == k:
                        client.stop()
        return client, StopAfter(str(self.tmp / "spool"))

    def ingest_four_lines_then(self, first, second, alerts=None, lines=4):
        """Ingest the first 4 events of `first` (its lines 1 to `lines`), stop, let THOR Cloud serve `second`, run
        until done; return the scan."""
        scan = self.plain_scan()
        self.mock.set_content(scan["id"], first, bump=0)
        client, writer = self.stop_after(scan["id"], 4)
        self.run_once(client=client, writer=writer)
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["lines"]), ("partial", lines))
        self.assertIn("prefix_sha256", entry)
        self.mock.set_content(scan["id"], second, bump=0)
        if alerts is not None:
            scan["log_levels"] = {"alerts": alerts, "warnings": 0, "notices": 0, "infos": 0, "errors": 0}
        self.run_until_done()
        return scan

    def event_lines(self, scan_id):
        return sorted(int(e["thor_cloud"]["event"]["line"]) for e in self.thor_events()
                      if e["thor_cloud"]["scan"]["id"] == scan_id)

    def test_partial_scan_resumes_when_its_log_grew(self):
        scan = self.ingest_four_lines_then(self.alert_lines(1, 10), self.alert_lines(1, 20), alerts=20)
        self.assertEqual(self.event_lines(scan["id"]), list(range(1, 21)))      # every line once, none lost
        self.assertFalse(self.collector_events("scan_skipped", scan["id"]))
        summary = self.collector_events("scan_summary", scan["id"])[-1]["collector"]
        self.assertEqual((str(summary["counts"]["emitted"]), summary["counts_match"]), ("20", "true"))
        self.assertEqual(self.entry(scan["id"])["status"], "done")
        self.assertNotIn("prefix_sha256", self.entry(scan["id"]))

    def test_partial_scan_resumes_after_debug_and_blank_lines(self):
        """The digest also covers the lines that give no event (THOR in Debug mode mixes them with the events)."""
        debug = json.dumps({"level": "Debug", "module": "Init", "message": "d", "log_version": "v2.0.0"}).encode()

        def log(n):                                                  # per alert: a Debug line, a blank line, the alert
            return b"".join(debug + b"\n\n" + line + b"\n" for line in self.alert_lines(1, n).splitlines())
        scan = self.ingest_four_lines_then(log(10), log(20), alerts=20, lines=12)
        self.assertFalse(self.collector_events("scan_skipped", scan["id"]))
        self.assertEqual(self.event_lines(scan["id"]), list(range(3, 61, 3)))   # every alert once, none lost

    def assert_skipped_once_after_four_lines(self, scan):
        skips = self.collector_events("scan_skipped", scan["id"])
        self.assertEqual([s["collector"]["reason"] for s in skips], ["changed_after_ingestion"])
        self.assertIn("already ingested", skips[0]["collector"]["message"])
        self.assertEqual(self.entry(scan["id"])["status"], "skipped")
        self.assertNotIn("prefix_sha256", self.entry(scan["id"]))
        self.assertEqual(self.event_lines(scan["id"]), [1, 2, 3, 4])

    def test_partial_scan_whose_ingested_lines_changed_is_skipped_once(self):
        changed = self.alert_lines(1, 10).replace(b'"line 2"', b'"line 2, rewritten"')
        self.assert_skipped_once_after_four_lines(self.ingest_four_lines_then(self.alert_lines(1, 10), changed))

    def test_partial_scan_whose_log_got_shorter_is_skipped_once(self):
        self.assert_skipped_once_after_four_lines(
            self.ingest_four_lines_then(self.alert_lines(1, 10), self.alert_lines(1, 3)))

    def test_partial_scan_whose_last_ingested_line_had_no_newline_is_skipped_once(self):
        """Conservative: line 4 may have been cut while it was written, so its new form counts as a change."""
        self.assert_skipped_once_after_four_lines(
            self.ingest_four_lines_then(self.alert_lines(1, 4, newline_at_end=False), self.alert_lines(1, 10)))

    def test_reingest_scan_ingests_it_once_more(self):
        self.run_once()
        before = self.thor_events()
        scan = self.plain_scan()
        n_scan = sum(1 for e in before if e["thor_cloud"]["scan"]["id"] == scan["id"])
        with mock.patch.object(config, "STATE_DIR", self.state_dir):
            self.assertEqual(cli.cmd_reingest(scan["id"]), 0)
        self.run_once()
        self.assertEqual(len(self.thor_events()), len(before) + n_scan)
        self.assertEqual(self.collector_events("scan_summary", scan["id"])[-1]["collector"]["counts_match"], "true")

    # ---- stopping and failures (R4, R5) -------------------------------------------------------
    def test_sigterm_during_emission_stops_cleanly(self):
        class SignalAfter(SpoolWriter):
            written = 0

            def write(self, line):
                super().write(line)
                if b'"thor":{' in line:
                    SignalAfter.written += 1
                    if SignalAfter.written == 12:
                        os.kill(os.getpid(), signal.SIGTERM)

        report = self.run_once(writer=SignalAfter(str(self.tmp / "spool")), signals=True)
        self.assertEqual((report.status, report.stopped), ("ok", "signal"))
        self.assertEqual(self.heartbeats()[-1]["stopped"], "signal")
        self.assertEqual(len(self.thor_events()), 12)
        self.run_once()
        self.assert_exactly_once()

    def test_sigterm_during_a_download_stops_cleanly(self):
        self.constants(READ_CHUNK=1024)
        real_read1, calls = http.client.HTTPResponse.read1, Counter()

        def read1(resp, n=-1):
            calls["n"] += 1
            if calls["n"] == 3:
                os.kill(os.getpid(), signal.SIGTERM)
            return real_read1(resp, n)

        with mock.patch.object(http.client.HTTPResponse, "read1", read1):
            report = self.run_once(signals=True)
        self.assertEqual(report.stopped, "signal")
        self.assertEqual(self.heartbeats()[-1]["stopped"], "signal")
        self.run_once()
        self.assert_exactly_once()

    def test_sigterm_during_a_retry_after_sleep_stops_quickly(self):
        scan = self.plain_scan()
        self.mock.override = lambda path, q: ((503, b'{"error":"busy"}', {"Retry-After": "30"})
                                              if path.endswith("/scan/log") and q.get("scan") == [scan["id"]] else None)
        timer = threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGTERM))
        start = time.monotonic()
        timer.start()
        try:
            report = self.run_once(client=self.client(sleep=time.sleep), signals=True)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(report.stopped, "signal")
        self.assertEqual(self.heartbeats()[-1]["stopped"], "signal")
        self.mock.override = None
        self.run_once()
        self.assert_exactly_once()

    def test_spool_write_error_commits_and_the_next_run_resumes_exactly(self):
        """A write fails after half a line (disk full); the next run must neither lose nor repeat events."""
        real_write, count = os.write, Counter()

        def failing_write(fd, data):
            if b'"thor":' in bytes(data):
                count["n"] += 1
                if count["n"] == 13:
                    real_write(fd, bytes(data)[: len(data) // 2])
                    raise OSError(28, "No space left on device")
            return real_write(fd, data)

        with mock.patch.object(spool_mod.os, "write", failing_write):
            with self.assertRaises(SpoolError):
                self.run_once()
        beat = self.heartbeats()[-1]
        self.assertEqual((beat["status"], beat["reason"]), ("error", "spool_error"))
        self.run_once()
        self.assert_exactly_once()
        self.assertEqual(self.spool_objects()[1], 1, "exactly the interrupted half line is unparseable")
        for summary in self.collector_events("scan_summary"):
            self.assertEqual(summary["collector"]["counts_match"], "true")

    def test_auth_failure_gives_one_error_heartbeat(self):
        with self.assertRaises(api.AuthError):
            self.run_once(client=self.client(self.config(api_key="wrong")))
        events = [c["collector"] for c in self.collector_events()]
        self.assertEqual([(e["event"], e["status"], e["reason"]) for e in events], [("heartbeat", "error", "auth_failed")])

    def test_unexpected_error_gives_a_crashed_heartbeat(self):
        with mock.patch.object(Collector, "_list_scans", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_once()
        beat = self.heartbeats()[-1]
        self.assertEqual((beat["status"], beat["reason"]), ("error", "crashed"))

    # ---- listing (R6) -------------------------------------------------------------------------
    def test_incomplete_listing_keeps_the_listed_pages_and_expires_nothing(self):
        victim = self.plain_scans()[-1]                         # the newest: on the last page
        victim["available_logs"] = ["launcher.log"]
        self.run_once()
        self.assertEqual(self.entry(victim["id"])["status"], "pending")
        self.mock.override = lambda path, q: ((500, b"{}", {}) if path.endswith("/scan/search")
                                              and q.get("offset") != ["0"] else None)
        later = time.time() + 2 * DAY
        report = self.run_once(clock=lambda: later)
        self.assertEqual((report.status, report.reason), ("degraded", "listing_incomplete"))
        self.assertEqual(report.scans_seen, 2)                  # the first page (PAGE_SIZE=2) is kept
        self.assertEqual(self.entry(victim["id"])["status"], "pending")
        self.assertFalse(self.collector_events("scan_skipped", victim["id"]))

    def test_scan_no_longer_returned_is_skipped_after_the_window(self):
        victim = self.plain_scan()
        victim["available_logs"] = ["launcher.log"]
        self.run_once()
        del self.mock.scans[victim["id"]]
        self.run_once()
        self.assertEqual(self.entry(victim["id"])["status"], "pending")         # window not passed
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)
        entry = self.entry(victim["id"])
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "not_returned_by_api"))
        skips = self.collector_events("scan_skipped", victim["id"])
        self.assertEqual(len(skips), 1)
        self.assertEqual(skips[0]["scan"]["hostname"], victim["hostname"])

    # ---- content problems (R7) ----------------------------------------------------------------
    def test_poison_lines_are_counted_and_degrade_the_summary(self):
        scan = self.plain_scan()
        good = b'{"level":"Alert","module":"Filescan","hostname":"h","message":"ok","log_version":"v2.0.0"}\n'
        nested = b'{"level":"Alert","module":"X","log_version":"v2.0.0","x":' + b"[" * 100000 + b"]" * 100000 + b"}\n"
        bad_shape = b'{"level":"Alert","module":"X","message":"m","log_version":"v2.0.0","reasons":3}\n'
        self.mock.set_content(scan["id"], good + nested + bad_shape + good)
        report = self.run_once()
        self.assertEqual(report.status, "ok")
        summary = self.collector_events("scan_summary", scan["id"])[0]["collector"]
        self.assertEqual(summary["counts"]["emitted"], "3")         # reasons=3 -> reasons_text
        self.assertEqual(summary["counts"]["shape_moved"], "1")
        self.assertEqual(summary["counts"]["invalid_lines"], "1")   # the hostile nesting
        self.assertEqual(summary["status"], "degraded")
        self.assertIn("1 lines that are not valid JSON", summary["message"])

    def test_v3_only_scan_is_skipped_once(self):
        scan = self.plain_scan()
        self.mock.set_content(scan["id"], b'{"meta":{"level":"Alert"},"log_version":"v3.0.0"}\n' * 3)
        self.run_once()
        mine = [c["collector"] for c in self.collector_events(scan_id=scan["id"])]
        self.assertEqual([(c["event"], c.get("reason")) for c in mine], [("scan_skipped", "unsupported_log_version")])
        self.assertEqual(self.entry(scan["id"])["status"], "skipped")

    # ---- regressions found by the review ------------------------------------------------------
    def test_summary_write_error_repeats_nothing(self):
        real_write, failed = os.write, Counter()

        def failing_write(fd, data):
            if b'"scan_summary"' in bytes(data) and not failed["n"]:
                failed["n"] += 1
                raise OSError(28, "No space left on device")
            return real_write(fd, data)

        with mock.patch.object(spool_mod.os, "write", failing_write):
            with self.assertRaises(SpoolError):
                self.run_once()
        self.run_until_done()
        self.assert_exactly_once()
        summaries = Counter(s["scan"]["id"] for s in self.collector_events("scan_summary"))
        self.assertEqual(set(summaries.values()), {1})
        self.assertEqual(set(summaries), {s["id"] for s in self.plain_scans()})     # every scan ends with its summary

    def test_skipped_scan_ingested_later_is_opened_under_its_new_llu(self):
        scan = self.plain_scan()
        logs, scan["available_logs"] = scan["available_logs"], ["launcher.log"]
        self.run_once()
        later = time.time() + 2 * DAY
        self.run_once(clock=lambda: later)                       # skipped: no_thor_json
        scan["available_logs"], scan["last_launcher_update"] = logs, scan["last_launcher_update"] + 60
        real_write = os.write

        def failing(fd, data):                                   # its first event cannot be written
            if scan["id"].encode() in bytes(data) and b'"thor":' in bytes(data):
                raise OSError(28, "No space left on device")
            return real_write(fd, data)

        with mock.patch.object(spool_mod.os, "write", failing):
            with self.assertRaises(SpoolError):
                self.run_once(clock=lambda: later)
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["llu"], entry["hostname"]),
                         ("partial", scan["last_launcher_update"], scan["hostname"]))
        self.assertIn("open_since", entry)
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == scan["id"] else original_log(sid)     # one 404
        self.run_once(clock=lambda: later + 600)
        self.assertEqual(self.entry(scan["id"])["reason"], "download_failed")              # still open
        self.mock.log = original_log
        self.run_once(clock=lambda: later + 1200)
        self.assertEqual(self.entry(scan["id"])["status"], "done")
        self.assert_exactly_once()

    def test_failed_spool_fsync_is_never_claimed_by_the_ledger(self):
        self.constants(COMMIT_EVERY=5)
        state_file, calls, at_failure = Path(self.state_dir) / "state.json", Counter(), []

        class FailingSync(SpoolWriter):
            def sync(self):
                calls["n"] += 1
                if calls["n"] == 2 and self.fd is not None:          # the second commit of the run
                    at_failure.append(state_file.read_bytes())
                    with mock.patch.object(spool_mod.os, "fsync", side_effect=OSError(5, "Input/output error")):
                        return super().sync()
                return super().sync()

        with self.assertRaises(SpoolError):
            self.run_once(writer=FailingSync(str(self.tmp / "spool")))
        self.assertEqual(state_file.read_bytes(), at_failure[0], "the ledger was saved after the spool fsync failed")
        self.run_until_done()
        ids = {e["thor_cloud"]["event"]["id"] for e in self.thor_events()}
        self.assertEqual(len(ids), self.expected_total(), "events lost")

    def test_download_longer_than_the_run_deadline_does_not_block_the_others(self):
        slow = min(self.plain_scans(), key=lambda s: (s["last_launcher_update"], s["id"]))
        real_send = self.mock.override

        def slow_log(path, query):
            if path.endswith("/scan/log") and query.get("scan") == [slow["id"]]:
                time.sleep(2)                                    # longer than the deadline below
            return real_send(path, query) if real_send else None
        self.mock.override = slow_log
        client = api.ThorCloudClient(self.config(), deadline=time.monotonic() + 1, sleep=lambda s: None)
        report = self.run_once(client=client)
        self.assertEqual((report.stopped, report.status, report.reason), ("deadline", "degraded", "no_progress"))
        self.assertEqual(self.entry(slow["id"])["reason"], "download_incomplete")
        self.mock.override = None
        self.run_until_done()
        self.assert_exactly_once()

    def test_pruning_raises_the_floor_so_forgotten_scans_stay_forgotten(self):
        state = State(self.state_dir)
        state.data.update(floor=int(self.now) - 60 * DAY, watermark=int(self.now))   # init --since 60d
        state.scans["a"] = {"llu": int(self.now) - 31 * DAY, "status": "done", "lines": 1}
        state.scans["r"] = {"llu": int(self.now) - 30 * DAY + 3600, "status": "done", "lines": 1}
        state.prune(collector.LEDGER_RETENTION)
        self.assertEqual(set(state.scans), {"r"})
        self.assertEqual(state.floor, int(self.now) - collector.LEDGER_RETENTION)
        self.assertTrue(state.reopen("r", int(self.now)))           # reingest-scan near the edge
        run = Collector(self.client(), state, None)
        self.assertEqual(run._search_start(), state.floor)          # never below the forgotten scans

    def test_unexpected_scan_ids_make_the_run_degraded(self):
        self.mock.scans["not-a-uuid"] = dict(self.plain_scan(), id="not-a-uuid")
        report = self.run_once()
        self.assertEqual((report.status, report.reason), ("degraded", "listing_incomplete"))
        self.assert_exactly_once()

    def test_unwritable_state_writes_no_event(self):
        with mock.patch.object(State, "save", side_effect=StateError("disk full")):
            with self.assertRaises(StateError):
                self.run_once()
        self.assertEqual(self.thor_events(), [])
        beat = self.heartbeats()[-1]
        self.assertEqual((beat["status"], beat["reason"]), ("error", "state_error"))

    def test_finished_scan_whose_recheck_keeps_failing_returns_to_done(self):
        self.run_once()
        scan = self.plain_scan()
        scan["last_launcher_update"] += 60
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == scan["id"] else original_log(sid)     # 404 from now on
        self.run_once()
        self.assertEqual(self.entry(scan["id"])["status"], "pending")
        later = time.time() + 2 * DAY
        report = self.run_once(clock=lambda: later)
        entry = self.entry(scan["id"])
        self.assertEqual((entry["status"], entry["llu"]), ("done", scan["last_launcher_update"]))
        self.assertFalse({"previous", "open_since", "reason"} & set(entry))
        self.assertFalse(self.collector_events("scan_skipped", scan["id"]))
        self.assertEqual(report.reason, "no_progress")                # the failed attempt is still reported
        self.assert_exactly_once()

    def test_skip_reason_is_reported_once_across_failed_rechecks(self):
        self.constants(MAX_LOG_BYTES=100)
        self.run_once()                                             # every plain scan: too_large
        scan = self.plain_scan()
        scan["last_launcher_update"] += 60                          # THOR Cloud updates it
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == scan["id"] else original_log(sid)     # one 404
        self.run_once()
        self.assertEqual(self.entry(scan["id"])["status"], "pending")
        self.mock.log = original_log
        self.run_once()                                             # too large again
        self.assertEqual([s["collector"]["reason"] for s in self.collector_events("scan_skipped", scan["id"])],
                         ["too_large"])
        self.assertEqual(self.entry(scan["id"])["status"], "skipped")

    def test_changed_log_is_reported_once_across_failed_rechecks(self):
        self.run_once()
        scan = self.plain_scan()
        self.mock.set_content(scan["id"], b'{"level":"Alert","module":"X","message":"NEW","log_version":"v2.0.0"}\n')
        self.run_once()
        scan["last_launcher_update"] += 60
        original_log = self.mock.log
        self.mock.log = lambda sid: None if sid == scan["id"] else original_log(sid)     # one 404
        self.run_once()
        self.mock.log = original_log
        self.run_once()
        self.assertEqual([s["collector"]["reason"] for s in self.collector_events("scan_skipped", scan["id"])],
                         ["changed_after_ingestion"])

    # ---- listing: keyset paging --------------------------------------------------------------
    def _spread(self, hours):
        """Groups of equal llu, `hours` apart (a backlog after an outage, or init --since 7d)."""
        groups = sorted({s["last_launcher_update"] for s in self.mock.scans.values()})
        for s in self.mock.scans.values():
            s["last_launcher_update"] = int(self.now) - (len(groups) - groups.index(s["last_launcher_update"])) * hours * 3600

    def test_equal_llu_values_in_another_order_on_each_request_lose_nothing(self):
        import mock_thor_cloud
        self._spread(8)
        real, calls = self.mock.search, Counter()

        def search(query):                       # each request orders the equal llu values differently
            calls["n"] += 1
            since = int(mock_thor_cloud.CONDITION.search(query["condition"][0]).group(1))
            offset, limit = int(query["offset"][0]), int(query["limit"][0])
            items = sorted((s for s in self.mock.scans.values() if s["last_launcher_update"] >= since),
                           key=lambda s: (s["last_launcher_update"], s["id"][::(-1) ** calls["n"]]))
            return {"data": [{k: v for k, v in s.items() if not k.startswith("_")}
                             for s in items[offset:offset + limit]], "total": len(items)}
        self.mock.search = search
        self.constants(PAGE_SIZE=4)
        self.run_until_done()
        self.assert_exactly_once()

    def test_scan_updated_between_two_pages_loses_nothing(self):
        self._spread(8)
        first = min(self.mock.scans.values(), key=lambda s: (s["last_launcher_update"], s["id"]))
        self.constants(PAGE_SIZE=2, MAX_LINES_PER_RUN=1)
        self.run_once()                                   # run 1: the first scan only
        self.constants(MAX_LINES_PER_RUN=10_000)
        real, calls = self.mock.search, Counter()

        def search(query):
            calls["n"] += 1
            if calls["n"] == 2:                           # THOR Cloud updates it between page 1 and 2
                first["last_launcher_update"] = int(time.time()) - 600
            return real(query)
        self.mock.search = search
        self.run_until_done()
        self.assert_exactly_once()

    def test_missing_total_and_capped_pages_lose_nothing(self):
        real = self.mock.search
        self.mock.search = lambda query: {"data": real(query)["data"]}
        self.mock.max_page = 2
        self.constants(PAGE_SIZE=5)
        report = self.run_once()
        self.assertEqual(report.status, "ok")
        self.assert_exactly_once()

    def test_unsorted_search_results_ingest_nothing_and_lose_nothing(self):
        """An API that ignores order_dir: without the order check the run ingests the newest scans, the
        watermark jumps past the older ones, and they are never listed again."""
        ordered = sorted(self.mock.scans.values(), key=lambda s: (s["last_launcher_update"], s["id"]))
        for i, scan in enumerate(ordered):                           # distinct llu values, 8 hours apart
            scan["last_launcher_update"] = int(self.now) - (len(ordered) - i) * 8 * 3600
        real = self.mock.search

        def newest_first(query):
            every = real(dict(query, offset=["0"], limit=[str(len(ordered))]))
            items = sorted(every["data"], key=lambda s: s["last_launcher_update"], reverse=True)
            offset, limit = int(query["offset"][0]), int(query["limit"][0])
            return {"data": items[offset:offset + limit], "total": every["total"]}
        self.mock.search = newest_first
        report = self.run_once()
        self.assertEqual((report.status, report.reason, report.scans_seen), ("degraded", "listing_incomplete", 0))
        self.assertIn("is not sorted by last_launcher_update", self.heartbeats()[-1]["message"])
        self.assertEqual(self.thor_events(), [])
        self.assertIsNone(State(self.state_dir).watermark)
        self.mock.search = real                                      # the API sorts again
        self.run_until_done()
        self.assert_exactly_once()

    # ---- proxy --------------------------------------------------------------------------------
    def test_run_through_an_authenticating_proxy(self):
        proxy = ConnectProxy("u s", "p@ss:w")
        try:
            cfg = self.config(proxy=f"http://u%20s:p%40ss%3Aw@127.0.0.1:{proxy.port}")
            self.run_once(client=self.client(cfg))
        finally:
            proxy.close()
        self.assert_exactly_once()
        port = self.url.split(":")[2].split("/")[0]
        self.assertTrue(proxy.requests)
        for line, headers in proxy.requests:                    # HTTP/1.1 since Python 3.12
            self.assertRegex(line, rf"^CONNECT 127\.0\.0\.1:{port} HTTP/1\.[01]$")
            self.assertEqual(headers["proxy-authorization"], proxy.expected)


@unittest.skipUnless(REPORTS.is_dir(), "THOR reports not available")
class DeliverySweep(LabRuns):
    """A stop at any point of a run (signal, deadline, line budget) loses nothing and repeats nothing."""

    def reset(self):
        self.tearDown()
        self.setUp()

    def assert_clean(self, label):
        ids = [e["thor_cloud"]["event"]["id"] for e in self.thor_events()]
        self.assertEqual((len(ids), len(set(ids))), (self.expected_total(),) * 2, label)
        reported = Counter(c["scan"]["id"] for c in self.collector_events("scan_summary"))
        reported.update(c["scan"]["id"] for c in self.collector_events("scan_skipped"))
        self.assertEqual(set(reported.values()), {1}, label)                # one summary or skip per scan

    def test_stop_after_any_spool_write(self):
        for k in range(1, 40, 3):
            self.reset()
            client, written = self.client(), Counter()

            class StopAfter(SpoolWriter):
                def write(self, line):
                    super().write(line)
                    written["n"] += 1
                    if written["n"] == k:
                        client.stop()

            self.run_once(client=client, writer=StopAfter(str(self.tmp / "spool")))
            self.run_until_done()
            self.assert_clean(f"stop after write {k}")

    def test_line_budget_at_any_line(self):
        for k in range(1, 40, 3):
            self.reset()
            self.constants(MAX_LINES_PER_RUN=k)
            self.run_until_done()
            self.assert_clean(f"budget {k}")


class ListingOrder(unittest.TestCase):
    """list_scans against search results in a given order (no THOR reports needed)."""

    @staticmethod
    def scans(*llus):
        return [{"id": f"scan-{i}", "last_launcher_update": llu} for i, llu in enumerate(llus)]

    @staticmethod
    def search(scans, order):
        """A search that filters by llu like the API but returns the matches in `order`."""
        def search_page(since, offset, limit):
            matching = [s for s in order(scans) if api.scan_llu(s) >= since]
            return matching[offset:offset + limit], len(matching)
        return search_page

    def list_scans(self, search_page, since=0, page_size=2):
        client = api.ThorCloudClient(Config(url="https://thor-cloud.example/api", api_key=KEY))
        client.search_page = search_page
        with mock.patch.object(api, "PAGE_SIZE", page_size):
            return client.list_scans(since)

    def test_ascending_results_with_equal_values_are_all_listed(self):
        scans = self.scans(10, 10, 10, 20, 20, 30)
        listed, problem = self.list_scans(self.search(scans, lambda s: sorted(s, key=lambda x: x["last_launcher_update"])))
        self.assertIsNone(problem)
        self.assertEqual(sorted(s["id"] for s in listed), sorted(s["id"] for s in scans))

    def test_newest_first_lists_nothing(self):
        newest_first = lambda s: sorted(s, key=lambda x: x["last_launcher_update"], reverse=True)
        listed, problem = self.list_scans(self.search(self.scans(10, 20, 30, 40), newest_first))
        self.assertEqual(listed, [])
        self.assertIn("scan search page 1 is not sorted by last_launcher_update", problem)

    def test_a_value_that_goes_down_lists_nothing(self):
        listed, problem = self.list_scans(self.search(self.scans(10, 30, 20, 40), list), page_size=4)
        self.assertEqual(listed, [])
        self.assertIn("scan-2 has last_launcher_update 20, below 30", problem)

    def test_a_scan_below_the_start_lists_nothing(self):
        pages = iter([(self.scans(50, 120), None), ([], None)])
        listed, problem = self.list_scans(lambda since, offset, limit: next(pages), since=100)
        self.assertEqual(listed, [])
        self.assertIn("below 100", problem)

    def test_a_later_unsorted_page_drops_the_pages_before_it(self):
        pages = iter([(self.scans(10, 20), None), (self.scans(30, 25), None), ([], None)])
        listed, problem = self.list_scans(lambda since, offset, limit: next(pages))
        self.assertEqual(listed, [])
        self.assertIn("scan search page 2 is not sorted", problem)


class ConnectProxy:
    """A minimal CONNECT proxy for the tests: checks Proxy-Authorization, then relays the bytes."""

    def __init__(self, user, password):
        self.expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.requests = []
        proxy = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline().decode("latin-1").strip()
                headers = {}
                for raw in iter(self.rfile.readline, b"\r\n"):
                    key, _, value = raw.decode("latin-1").partition(":")
                    headers[key.strip().lower()] = value.strip()
                proxy.requests.append((line, headers))
                if headers.get("proxy-authorization") != proxy.expected:
                    self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                                     b"Proxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n")
                    return
                host, port = line.split()[1].rsplit(":", 1)
                with socket.create_connection((host, int(port))) as upstream:
                    self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    self.wfile.flush()
                    sockets = [self.connection, upstream]
                    while True:
                        readable, _, _ = select.select(sockets, [], [], 10)
                        if not readable:
                            return
                        for sock in readable:
                            data = sock.recv(65536)
                            if not data:
                                return
                            (upstream if sock is self.connection else self.connection).sendall(data)

        socketserver.ThreadingTCPServer.daemon_threads = True
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ClientSafety(unittest.TestCase):
    def serve(self, handler_class):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}/api"

    def test_redirect_is_an_error(self):
        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://evil.example/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        cfg = Config(url=self.serve(Redirect), allow_insecure_http=True, api_key="k")
        with self.assertRaises(api.ApiError) as ctx:
            api.ThorCloudClient(cfg, sleep=lambda s: None).check()
        self.assertIn("redirects are refused", str(ctx.exception))

    def test_api_key_is_redacted_from_errors(self):
        class Echo(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = ("bad request from " + self.headers.get("Authorization", "")).encode()
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cfg = Config(url=self.serve(Echo), allow_insecure_http=True, api_key="secret-api-key-123")
        with self.assertRaises(api.ApiError) as ctx:
            api.ThorCloudClient(cfg, sleep=lambda s: None).check()
        self.assertNotIn("secret-api-key-123", str(ctx.exception))
        self.assertIn(api.REDACTED, str(ctx.exception))

    def test_api_key_crossing_the_cut_of_an_error_body_is_redacted(self):
        key = "secret-api-key-" + "k" * 40

        class Echo(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = ("x" * 490 + self.headers.get("Authorization", "")).encode()
                self.send_response(401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cfg = Config(url=self.serve(Echo), allow_insecure_http=True, api_key=key)
        with self.assertRaises(api.AuthError) as ctx:
            api.ThorCloudClient(cfg, sleep=lambda s: None).check()
        self.assertNotIn("secret-api-key", str(ctx.exception))
        self.assertNotIn("kkkkk", str(ctx.exception))

    def test_tls_verification_error_fails_at_once_with_a_hint(self):
        calls = Counter()

        def refuse(*args, **kwargs):
            calls["n"] += 1
            raise ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

        cfg = Config(url="https://thor-cloud.example/api", api_key="k")
        with mock.patch.object(http.client.HTTPSConnection, "request", refuse):
            with self.assertRaises(api.ApiError) as ctx:
                api.ThorCloudClient(cfg, sleep=lambda s: None).check()
        self.assertEqual(calls["n"], 1, "no retries")
        self.assertIn("ca_file", str(ctx.exception))

    def test_wrong_proxy_password_is_a_clear_error_without_retries(self):
        proxy = ConnectProxy("user", "right")
        self.addCleanup(proxy.close)
        cfg = Config(url="https://thor-cloud.example/api", api_key="k",
                     proxy=f"http://user:wrong-password@127.0.0.1:{proxy.port}")
        with self.assertRaises(api.AuthError) as ctx:
            api.ThorCloudClient(cfg, sleep=lambda s: None).check()
        self.assertEqual(len(proxy.requests), 1, "no retries")
        self.assertIn("407", str(ctx.exception))
        self.assertNotIn("wrong-password", str(ctx.exception))
        self.assertRegex(proxy.requests[0][0], r"^CONNECT thor-cloud\.example:443 HTTP/1\.[01]$")


class SpoolSafety(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_missing_file_is_not_created(self):
        with self.assertRaises(SpoolNotReady):
            SpoolWriter(str(self.dir)).open()
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_young_empty_file_is_not_used(self):
        (self.dir / spool_name(time.time())).touch()
        with self.assertRaises(SpoolNotReady):
            SpoolWriter(str(self.dir)).open()

    def test_symlink_and_directory_are_refused(self):
        target = self.dir / "elsewhere"
        target.write_text("x\n")
        (self.dir / spool_name(time.time())).symlink_to(target)
        with self.assertRaises(SpoolError):
            SpoolWriter(str(self.dir)).open()
        (self.dir / spool_name(time.time())).unlink()
        (self.dir / spool_name(time.time())).mkdir()
        with self.assertRaises(SpoolError):
            SpoolWriter(str(self.dir)).open()

    def test_writes_are_paced_without_bursts(self):
        path = self.dir / spool_name(time.time())
        path.write_bytes(b"x\n")
        slept = []
        writer = SpoolWriter(str(self.dir), sleep=lambda s: (slept.append(s), time.sleep(s)))
        start = time.monotonic()
        for _ in range(41):
            writer.write(b"line\n")
        self.assertGreaterEqual(time.monotonic() - start, 40 / spool_mod.LINES_PER_SECOND * 0.9)
        time.sleep(0.5)                                     # a pause gives no credit for a burst
        slept.clear()
        for _ in range(3):
            writer.write(b"line\n")
        self.assertEqual(len(slept), 2)
        writer.close()

    def test_partial_line_is_terminated(self):
        path = self.dir / spool_name(time.time())
        path.write_bytes(b"complete\npartial")
        writer = SpoolWriter(str(self.dir))
        writer.write(b"next\n")
        writer.close()
        self.assertEqual(path.read_bytes(), b"complete\npartial\nnext\n")


if __name__ == "__main__":
    unittest.main()
