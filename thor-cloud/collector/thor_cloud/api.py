"""THOR Cloud API client (standard library only).

Only the two endpoints evidenced by the Elastic THOR Cloud integration are used:

* ``GET {url}/v1/scan/search`` (limit, offset, condition, order_field, order_dir) -> {"data": [...], "total": N}
* ``GET {url}/v1/scan/log?scan=<uuid>&log=thor.json`` -> the scan's THOR JSON log (NDJSON)

with the header ``Authorization: <API key>``.

Security properties: http.client never follows redirects (a redirect is an error, so the key can never
be sent to another host) and ignores proxy environment variables; TLS 1.2+ with certificate and host
name verification; responses are read with size limits and without content encoding; the API key and
the proxy password never appear in an error message.

Stopping: a stop request (``stop()``, called by the SIGTERM handler) and the run deadline are checked
between reads, before every request and every second while waiting to retry, so a run ends within
seconds, or within one socket timeout when the network stalls.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import random
import re
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urlencode, urlsplit

from . import __version__
from .config import Config

log = logging.getLogger("thor_cloud.api")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TIMEOUT = 60                        # seconds per connect or read
PAGE_SIZE = 100                     # scans per search page (Elastic's default; to confirm on the real API)
MAX_PAGES_PER_RUN = 200
MAX_LOG_BYTES = 256 * 1024 * 1024   # one scan's thor.json
SEARCH_MAX_BYTES = 32 * 1024 * 1024
READ_CHUNK = 64 * 1024
ATTEMPTS = 4
RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}
MAX_RETRY_AFTER = 300
REDACTED = "[redacted]"


class ApiError(Exception):
    """A request failed (after its retries) or the response is unusable."""


class AuthError(ApiError):
    """THOR Cloud refused the API key (401/403) or the proxy refused its credentials (407): stop the run."""


class LogTooLarge(ApiError):
    """thor.json is larger than MAX_LOG_BYTES: it can never be ingested."""


class RetryableError(ApiError):
    def __init__(self, message: str, retry_after: Optional[float] = None):
        super().__init__(message)
        self.retry_after = retry_after


class IncompleteDownload(RetryableError):
    """The log download started but was cut short."""


class StopRun(Exception):
    """End the run now and keep the remaining work for the next run: reason signal, deadline or budget."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ThorCloudClient:
    def __init__(self, cfg: Config, deadline: Optional[float] = None, sleep: Callable[[float], None] = time.sleep):
        self.cfg = cfg
        self.base = urlsplit(cfg.url)
        self.deadline = deadline                     # time.monotonic() value, read live
        self.stop_requested = False
        self.sleep = sleep
        self._ssl = None
        if self.base.scheme == "https":
            self._ssl = ssl.create_default_context(cafile=cfg.ca_file)
            self._ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        self._secrets = [cfg.api_key] if cfg.api_key else []
        self._proxy: Optional[Tuple[str, int, Dict[str, str]]] = None
        if cfg.proxy:
            proxy = urlsplit(cfg.proxy)
            headers = {}
            if proxy.username is not None:
                user, password = unquote(proxy.username), unquote(proxy.password or "")
                token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
                headers["Proxy-Authorization"] = "Basic " + token
                self._secrets += [s for s in (proxy.password, password, token) if s]
            self._proxy = (proxy.hostname, proxy.port, headers)

    # -- stopping -------------------------------------------------------------------------------
    def stop(self) -> None:
        """Ask the run to end at the next check (safe to call from a signal handler)."""
        self.stop_requested = True

    def should_stop(self) -> Optional[str]:
        if self.stop_requested:
            return "signal"
        if self.deadline is not None and time.monotonic() > self.deadline:
            return "deadline"
        return None

    def check_stop(self) -> None:
        reason = self.should_stop()
        if reason:
            raise StopRun(reason)

    # -- public API -----------------------------------------------------------------------------
    def search_page(self, since: int, offset: int, limit: int) -> Tuple[List[Dict], Optional[int]]:
        query = {
            "limit": str(limit),
            "offset": str(offset),
            "condition": f'last_launcher_update >= {int(since)} AND (status = "successful" OR status = "failed")',
            "order_dir": "ASC",
            "order_field": "last_launcher_update",
        }
        body = self._with_retries(lambda: self._get("/v1/scan/search", query, max_bytes=SEARCH_MAX_BYTES))
        try:
            doc = json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise ApiError(f"scan search: response is not JSON ({exc})") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
            raise ApiError("scan search: response has no 'data' list")
        total = doc.get("total")
        total = total if isinstance(total, int) and not isinstance(total, bool) else None
        return [s for s in doc["data"] if isinstance(s, dict)], total

    def list_scans(self, since: int) -> Tuple[List[Dict], Optional[str]]:
        """All finished scans with last_launcher_update (llu) >= since, one entry per scan id.

        Keyset paging: each next page asks for llu >= the llu of the last scan of the previous page, so it
        reads that group of equal llu values again; repeated ids are dropped (the highest llu is kept). A
        scan that is updated or removed between two requests, or equal llu values returned in another order,
        therefore never shift a scan out of the list, and neither `total` nor the server's page size matter.
        Only a group of equal llu values larger than a page is continued by offset (a scan that such a group
        shifts out while it is paged is listed again only by the 6 h overlap: docs/design.md, Accepted
        limitations). Returns (scans,
        problem): when a page fails (an authentication error still ends the run) or the page budget runs
        out, the scans listed so far are kept and problem says why the list is incomplete.

        Keyset paging needs results sorted by llu. A page whose llu values go down, or start below the page's
        start, makes the whole listing unusable: no scan is returned, so no scan is processed and the
        watermark cannot pass scans that were never listed. The pages before it may look sorted only by
        chance, so they are not kept either.
        """
        by_id: Dict[str, Dict] = {}
        start, offset = since, 0
        for page in range(1, MAX_PAGES_PER_RUN + 1):
            try:
                items, _ = self.search_page(start, offset, PAGE_SIZE)
            except AuthError:
                raise
            except ApiError as exc:
                return list(by_id.values()), f"scan search failed after {len(by_id)} scans: {exc}"
            if not items:
                return list(by_id.values()), None
            disorder = _out_of_order(items, start)
            if disorder:
                return [], (f"scan search page {page} is not sorted by last_launcher_update ({disorder}); "
                            "no scan of this listing is ingested")
            for item in items:
                key = str(item.get("id"))
                if key not in by_id or scan_llu(item) >= scan_llu(by_id[key]):
                    by_id[key] = item
            last = scan_llu(items[-1])
            if last > start:
                start, offset = last, 0
            else:                                    # the whole page has one llu: continue it by offset
                offset += len(items)
        return list(by_id.values()), f"page budget reached ({MAX_PAGES_PER_RUN} pages): the rest follows"

    def download_log(self, scan_id: str, dest: str) -> str:
        """Stream the scan's thor.json into `dest` (size-limited); return its SHA-256."""
        if not UUID.match(scan_id):
            raise ApiError(f"refusing unexpected scan id {scan_id!r}")
        return self._with_retries(lambda: self._download(scan_id, dest))

    def check(self) -> int:
        """Authenticated request with one result: proves URL, proxy, TLS and key. Returns the total."""
        items, total = self.search_page(0, 0, 1)
        return total if total is not None else len(items)

    # -- transport ------------------------------------------------------------------------------
    def _connection(self) -> http.client.HTTPConnection:
        host, port = self.base.hostname, self.base.port or (443 if self._ssl else 80)
        peer = self._proxy[:2] if self._proxy else (host, port)       # a proxy tunnels to host with CONNECT
        if self._ssl:
            conn = http.client.HTTPSConnection(*peer, timeout=TIMEOUT, context=self._ssl)
        else:
            conn = http.client.HTTPConnection(*peer, timeout=TIMEOUT)
        if self._proxy:
            conn.set_tunnel(host, port, headers=self._proxy[2])
        return conn

    def _request(self, path: str, query: Dict[str, str]):
        self.check_stop()
        target = self.base.path.rstrip("/") + path + "?" + urlencode(query, quote_via=quote)
        headers = {
            "Authorization": self.cfg.api_key,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": f"thor-cloud-wazuh-collector/{__version__}",
        }
        conn = self._connection()
        try:
            conn.request("GET", target, headers=headers)
            resp = conn.getresponse()
        except ssl.SSLCertVerificationError as exc:
            conn.close()
            reason = getattr(exc, "verify_message", None) or exc
            raise ApiError(f"GET {path}: TLS certificate verification failed ({reason}); with a "
                           "TLS-inspecting proxy, set ca_file in collector.ini") from exc
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            if str(exc).startswith("Tunnel connection failed: 407"):
                raise AuthError("the proxy refused the credentials (407 Proxy Authentication Required): "
                                "check the user and password in proxy") from exc
            raise RetryableError(f"GET {path}: {type(exc).__name__}: {self._redact(str(exc))}") from exc
        if resp.status == 200:
            return conn, resp
        try:          # read enough to redact a secret that crosses the 512-byte cut, then cut
            body = resp.read(512 + max((len(s) for s in self._secrets), default=0))
            detail = self._redact(body.decode("utf-8", "replace").replace("\n", " "))[:512]
        except (OSError, http.client.HTTPException):
            detail = ""
        conn.close()
        message = self._redact(f"GET {path}: HTTP {resp.status} {resp.reason}: {detail}")
        if resp.status in (401, 403):
            raise AuthError(message)
        if resp.status == 407:
            raise AuthError("the proxy refused the credentials (407 Proxy Authentication Required): "
                            "check the user and password in proxy")
        if 300 <= resp.status < 400:
            raise ApiError(message + " (redirects are refused)")
        if resp.status in RETRY_STATUS:
            raise RetryableError(message, _retry_after(resp.getheader("Retry-After")))
        raise ApiError(message)

    def _get(self, path: str, query: Dict[str, str], max_bytes: int) -> bytes:
        conn, resp = self._request(path, query)
        try:
            body = resp.read(max_bytes + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise RetryableError(f"GET {path}: read failed: {self._redact(str(exc))}") from exc
        finally:
            conn.close()
        if len(body) > max_bytes:
            raise ApiError(f"GET {path}: response larger than {max_bytes} bytes")
        return body

    def _download(self, scan_id: str, dest: str) -> str:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:             # local errors are not network errors: not retried
            conn, resp = self._request("/v1/scan/log", {"scan": scan_id, "log": "thor.json"})
            try:
                return self._stream(scan_id, resp, out)
            finally:
                conn.close()

    def _stream(self, scan_id: str, resp, out) -> str:
        length = resp.getheader("Content-Length")
        expected = int(length) if length and length.isdigit() else None
        if expected is not None and expected > MAX_LOG_BYTES:
            raise LogTooLarge(f"scan {scan_id}: thor.json has {expected} bytes, more than {MAX_LOG_BYTES}")
        digest, size = hashlib.sha256(), 0
        while True:
            self.check_stop()
            try:
                chunk = resp.read1(READ_CHUNK)       # returns after one network read: stops are seen early
            except (OSError, http.client.HTTPException) as exc:
                raise IncompleteDownload(f"scan {scan_id}: download interrupted after {size} bytes: "
                                         f"{self._redact(str(exc))}") from exc
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_LOG_BYTES:
                raise LogTooLarge(f"scan {scan_id}: thor.json is larger than {MAX_LOG_BYTES} bytes")
            digest.update(chunk)
            out.write(chunk)
        if expected is not None and expected != size:
            raise IncompleteDownload(f"scan {scan_id}: truncated download ({size} of {expected} bytes)")
        out.flush()
        return digest.hexdigest()

    def _redact(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):    # a secret inside another one too
            text = text.replace(secret, REDACTED)
        return text

    # -- retries --------------------------------------------------------------------------------
    def _with_retries(self, call):
        delay = 2.0
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return call()                        # every request checks the stop first
            except RetryableError as exc:
                if attempt == ATTEMPTS:
                    raise
                wait = exc.retry_after if exc.retry_after is not None else delay * (0.5 + random.random())
                if self.deadline is not None and time.monotonic() + wait > self.deadline:
                    raise StopRun("deadline") from exc
                log.warning("%s; retry %d/%d in %.1fs", exc, attempt, ATTEMPTS - 1, wait)
                self._wait(wait)
                delay = min(delay * 2, 60.0)
        raise AssertionError("unreachable")

    def _wait(self, seconds: float) -> None:
        """Sleep in steps of at most one second, so that a stop request is seen quickly."""
        while seconds > 0:
            self.check_stop()
            step = min(1.0, seconds)
            self.sleep(step)
            seconds -= step


def scan_llu(scan: Dict[str, Any]) -> int:
    """A scan's last_launcher_update (epoch seconds); creation_date when it is missing, as in Elastic's CEL."""
    for key in ("last_launcher_update", "creation_date"):
        value = scan.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return 0


def _out_of_order(items: List[Dict[str, Any]], start: int) -> Optional[str]:
    """Why a search page cannot be keyset-paged, or None: its llu values must start at or after the page's
    start and never go down (equal values are fine)."""
    previous = start
    for item in items:
        llu = scan_llu(item)
        if llu < previous:
            return f"scan {str(item.get('id'))[:36]} has last_launcher_update {llu}, below {previous}"
        previous = llu
    return None


def _retry_after(value: Optional[str]) -> Optional[float]:
    if value and value.strip().isdigit():
        return float(min(int(value.strip()), MAX_RETRY_AFTER))
    return None
