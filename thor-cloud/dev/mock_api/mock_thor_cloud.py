#!/usr/bin/env python3
"""Mock of the THOR Cloud API for tests and the Docker lab (standard library only).

Implements only the contract evidenced by the Elastic THOR Cloud integration (CEL program + mock):
  GET /api/v1/scan/search?limit&offset&condition&order_field=last_launcher_update&order_dir=ASC
      -> {"data": [scan, ...], "total": N}
  GET /api/v1/scan/log?scan=<uuid>&log=thor.json -> the scan's THOR JSON log (NDJSON)
  Header "Authorization: <API key>" (raw key, no scheme); 401 otherwise.

Every THOR report file of the corpus becomes one scan (deterministic UUID from its path). Encrypted
reports become scans with logs_encrypted=true. Scans share last_launcher_update values in groups of
--tie-size to exercise ties across pages. Fault injection: --fail-every N answers every Nth request with
HTTP 503 (Retry-After: 0).

  mock_thor_cloud.py --reports DIR --key KEY [--port 8080] [--tie-size 3] [--fail-every 0]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import threading
import time
import uuid
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

NAMESPACE = uuid.UUID("6c1ac0ec-0d5b-4e0e-9b3e-6a1b6c2f9a01")
LEVEL_KEYS = {"Alert": "alerts", "Warning": "warnings", "Notice": "notices", "Info": "infos", "Error": "errors"}
CONDITION = re.compile(r"last_launcher_update\s*>=\s*(\d+)")


def reports_dir() -> Path:
    """The THOR reports used by the tests and the lab (THOR_REPORTS_DIR, or the default location)."""
    return Path(os.environ.get("THOR_REPORTS_DIR", Path.home() / "Documents/nextron_thor_working_docs/logs"))


def report_files(root: Path) -> List[Path]:
    """Every THOR JSON report below root, encrypted ones included; Thunderstorm reports are not used."""
    return [path for path in sorted(root.rglob("*"))
            if path.suffix.lower() in (".json", ".jsonl") and "thunderstorm" not in path.name.lower()]


def is_encrypted(path: Path) -> bool:
    """An encrypted THOR report does not start with a JSON object."""
    with open(path, "rb") as fh:
        return not fh.read(4096).lstrip().startswith(b"{")


def build_scan(path: Path, root: Path, llu: int, salt: str = "") -> Dict:
    rel = salt + str(path.relative_to(root))
    encrypted = is_encrypted(path)
    counts, hostname, version = Counter(), "unknown", "10.7.x"
    if not encrypted:
        for line in path.read_bytes().splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            level = event.get("level")
            if level in LEVEL_KEYS:
                counts[LEVEL_KEYS[level]] += 1
            hostname = event.get("hostname", hostname)
            message = event.get("message", "")
            if isinstance(message, str) and message.startswith("Thor Version: "):
                version = message.split(": ", 1)[1]
    return {
        "id": str(uuid.uuid5(NAMESPACE, rel)),
        "campaign_id": str(uuid.uuid5(NAMESPACE, "campaign/" + rel.split("/")[0])),
        "scanner_id": str(uuid.uuid5(NAMESPACE, "scanner/" + hostname)),
        "creation_date": llu - 600,
        "modification_date": llu,
        "last_launcher_update": llu,
        "stage": "successful",
        "status": "successful",
        "stage_status": "good",
        "hostname": hostname,
        "thor_version": version,
        "signature_version": "lab",
        "logs_encrypted": encrypted,
        "available_logs": ["launcher.log", "thor.json", "thor.html", "thor.log"],
        "log_levels": {k: counts.get(k, 0) for k in LEVEL_KEYS.values()} if not encrypted else None,
        "_path": str(path),
        "_rel": rel,
    }


class MockThorCloud:
    def __init__(self, reports: Path, key: str, base_time: Optional[int] = None, tie_size: int = 3,
                 fail_every: int = 0, limit: Optional[List[Path]] = None, max_page: Optional[int] = None,
                 salt: str = ""):
        self.key = key
        self.max_page = max_page            # simulate a server that caps the page size
        self.fail_every = fail_every
        self.override = None                # tests: callable(path, query) -> None or (status, body, headers)
        self.requests = Counter()
        self._lock = threading.Lock()
        base = base_time if base_time is not None else int(time.time()) - 7200
        files = limit if limit is not None else report_files(reports)
        self.scans: Dict[str, Dict] = {}
        for index, path in enumerate(files):
            scan = build_scan(path, reports, base + (index // max(1, tie_size)) * 60, salt)
            self.scans[scan["id"]] = scan
        self.server: Optional[ThreadingHTTPServer] = None

    # -- control (tests) ------------------------------------------------------------------------
    def start(self, host: str = "127.0.0.1", port: int = 0) -> str:
        handler = type("Handler", (_Handler,), {"mock": self})
        self.server = _QuietServer((host, port), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://{host}:{self.server.server_address[1]}/api"

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()

    def set_content(self, scan_id: str, data: bytes, bump: int = 60):
        """Replace a scan's log (tests of changed logs) and move last_launcher_update forward."""
        scan = self.scans[scan_id]
        scan["_data"] = data
        scan["last_launcher_update"] += bump

    # -- API --------------------------------------------------------------------------------------
    def search(self, query: Dict[str, List[str]]):
        limit = int(query.get("limit", ["100"])[0])
        if self.max_page:
            limit = min(limit, self.max_page)
        offset = int(query.get("offset", ["0"])[0])
        condition = query.get("condition", [""])[0]
        match = CONDITION.search(condition)
        since = int(match.group(1)) if match else 0
        wanted = {"successful", "failed"} if "status" in condition else None
        items = sorted((s for s in self.scans.values()
                        if s["last_launcher_update"] >= since and (wanted is None or s["status"] in wanted)),
                       key=lambda s: (s["last_launcher_update"], s["id"]))
        page = [{k: v for k, v in s.items() if not k.startswith("_")} for s in items[offset:offset + limit]]
        return {"data": page, "total": len(items)}

    def log(self, scan_id: str) -> Optional[bytes]:
        scan = self.scans.get(scan_id)
        if scan is None:
            return None
        if "_data" in scan:
            return scan["_data"]
        return Path(scan["_path"]).read_bytes()


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # clients closing early are expected in tests
        pass


class _Handler(BaseHTTPRequestHandler):
    mock: MockThorCloud = None
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, status: int, body: bytes, headers=None, ctype: str = "application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mock = self.mock
        with mock._lock:
            mock.requests["total"] += 1
            n = mock.requests["total"]
        if self.headers.get("Authorization") != mock.key:
            return self._send(401, b'{"error":"unauthorized"}')
        if mock.fail_every and n % mock.fail_every == 0:
            return self._send(503, b'{"error":"injected failure"}', headers={"Retry-After": "0"})
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if mock.override:
            injected = mock.override(url.path, query)
            if injected:
                return self._send(*injected)
        if url.path == "/api/v1/scan/search":
            mock.requests["search"] += 1
            return self._send(200, json.dumps(mock.search(query)).encode())
        if url.path == "/api/v1/scan/log":
            mock.requests["log"] += 1
            if query.get("log", [""])[0] != "thor.json":
                return self._send(404, b'{"error":"log not found"}')
            data = mock.log(query.get("scan", [""])[0])
            if data is None:
                return self._send(404, b'{"error":"scan not found"}')
            return self._send(200, data)
        return self._send(404, b'{"error":"not found"}')


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reports", type=Path, required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--tie-size", type=int, default=3)
    ap.add_argument("--fail-every", type=int, default=0)
    ap.add_argument("--base-time", type=int, default=None)
    ap.add_argument("--salt", default="", help="different scan UUIDs for the same reports (lab re-runs)")
    args = ap.parse_args()
    mock = MockThorCloud(args.reports, args.key, args.base_time, args.tie_size, args.fail_every, salt=args.salt)
    url = mock.start(args.host, args.port)
    print(f"mock THOR Cloud API with {len(mock.scans)} scans at {url}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
