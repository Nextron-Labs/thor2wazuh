"""Serialization of THOR Cloud events into syslog-framed lines for the Wazuh 4.x agent.

Wazuh behaviours this module is built for (verified in the lab on 4.14.11, see docs/design.md):

* the agent loses a line of 65,500 bytes or more. Budget: 60,000 bytes per framed line;
* the JSON decoder keeps 256 fields in parse order and drops the rest. Budget: 200 leaf fields, THOR's
  essential fields first;
* values outside arrays become strings, large numbers are printed as "N.000000". Every scalar is
  therefore written as a string at every depth;
* a NUL character ends a decoded value. It is replaced by the visible text ``\\u0000``.

A line that is still too large after the string and field budgets loses the raw original first, then
its THOR object becomes a stub of the essential scalar fields: the event is never dropped.
``thor_cloud.truncated`` counts what was shortened.

Pure functions, no I/O.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from .normalize import leaf_paths

INTEGRATION = "thor-cloud"
PROGRAM = "thor-cloud"          # must match the decoder <program_name>
HEADER_HOST = "thor-cloud"      # fixed: THOR host names never go into the header
MAX_LINE_BYTES = 60_000
MAX_FIELDS = 200
MAX_STRING_BYTES = 8_000
MAX_ORIGINAL_BYTES = 30_000     # below the 32,766-byte keyword limit even without the template
STUB_STRING_BYTES = 500
NUL_MARKER = "\\u0000"
TRUNCATION_MARK = "[...]"
CRITICAL_THOR_KEYS = ("time", "hostname", "level", "module", "message", "score", "scan_id",
                      "reason", "file", "process_text", "image", "reasons")
# Never dropped by the field budget; the stub keeps their scalar values (of "file" only file.path).
ESSENTIAL_THOR_KEYS = ("time", "hostname", "level", "module", "message", "score", "scan_id", "reason",
                       "process_text", "file")
TRUNCATION_KINDS = ("original", "strings", "fields", "stub")     # the leaves of thor_cloud.truncated
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_SURROGATE = re.compile("[\ud800-\udfff]")


def event_id(scan_id: str, line_no: int, raw_line: str) -> str:
    """Deterministic id: the same line of the same scan always gets the same id."""
    digest = hashlib.sha256()
    for part in (scan_id, str(line_no), raw_line):
        digest.update(part.encode("utf-8", "surrogatepass"))
        digest.update(b"\n")
    return digest.hexdigest()


def syslog_header(now: Optional[datetime] = None) -> str:
    now = now or datetime.now(timezone.utc)
    return (f"{_MONTHS[now.month - 1]} {now.day:2d} {now.hour:02d}:{now.minute:02d}:{now.second:02d} "
            f"{HEADER_HOST} {PROGRAM}: ")


# ---------------------------------------------------------------------------------------------
def build_thor_event(thor: Dict[str, Any], scan: Dict[str, Any], line_no: int, raw_line: str) -> Dict[str, Any]:
    """Envelope of one THOR event: integration, normalized thor.*, collector metadata, raw line."""
    raw_bytes = raw_line.encode("utf-8", "surrogatepass")
    return {"integration": INTEGRATION, "thor": _order_thor(thor), "thor_cloud": {
        "scan": scan,
        "event": {"id": event_id(str(scan.get("id", "")), line_no, raw_line), "line": line_no},
        "original_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "original_bytes": len(raw_bytes),
        "original": raw_line,
    }}


def build_collector_event(collector: Dict[str, Any], scan: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    if scan:
        meta["scan"] = scan
    meta["collector"] = collector
    return {"integration": INTEGRATION, "thor_cloud": meta}


def to_line(envelope: Dict[str, Any], now: Optional[datetime] = None) -> Tuple[bytes, Dict[str, int]]:
    """Return the framed line (bytes, ending in a newline) and what was truncated (kind -> count)."""
    truncated: Counter = Counter()
    env = _prepare(envelope, MAX_STRING_BYTES, truncated)
    meta = env.get("thor_cloud", {})
    if len(meta.get("original", "").encode("utf-8", "surrogatepass")) > MAX_ORIGINAL_BYTES:
        _drop_original(meta, truncated)
    _field_budget(env, truncated)
    header = syslog_header(now)
    line = _frame(header, env, truncated)
    if len(line) > MAX_LINE_BYTES and "original" in meta:                    # 1. the raw line
        _drop_original(meta, truncated)
        line = _frame(header, env, truncated)
    if (len(line) > MAX_LINE_BYTES or len(leaf_paths(env)) > MAX_FIELDS) and "thor" in env:
        env["thor"] = _stub(env["thor"])                                       # 2. essential scalars
        truncated["stub"] = 1
        line = _frame(header, env, truncated)
    if len(line) > MAX_LINE_BYTES or len(leaf_paths(env)) > MAX_FIELDS:      # oversized metadata
        env = _minimal(env, truncated)
        line = _frame(header, env, truncated)
    assert len(line) <= MAX_LINE_BYTES
    return line, dict(truncated)


# ---------------------------------------------------------------------------------------------
def _frame(header: str, env: Dict[str, Any], truncated: Counter) -> bytes:
    if truncated:
        env.setdefault("thor_cloud", {})["truncated"] = {k: str(v) for k, v in sorted(truncated.items())}
    text = json.dumps(env, separators=(",", ":"), ensure_ascii=False)
    return (header + text + "\n").encode("utf-8", "replace")


def _order_thor(thor: Dict[str, Any]) -> Dict[str, Any]:
    ordered = {key: thor[key] for key in CRITICAL_THOR_KEYS if key in thor}
    ordered.update((key, value) for key, value in thor.items() if key not in ordered)
    return ordered


def _prepare(value: Any, max_bytes: int, truncated: Counter, key: str = "") -> Any:
    """Stringify scalars at every depth, neutralize NUL and lone surrogates, cap string sizes.
    The raw line (thor_cloud.original) is kept as it is."""
    if isinstance(value, dict):
        return {k: (v if k == "original" and key == "thor_cloud" else _prepare(v, max_bytes, truncated, k))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_prepare(item, max_bytes, truncated, key) for item in value]
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = repr(value) if isinstance(value, float) else str(value)
    elif value is None:
        text = ""
    else:
        text = str(value)
    if "\x00" in text:
        text = text.replace("\x00", NUL_MARKER)
    if _SURROGATE.search(text):
        text = _SURROGATE.sub("�", text)
    capped = _cap(text, max_bytes)
    if capped is not text:
        truncated["strings"] += 1
    return capped


def _cap(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[: max_bytes - len(TRUNCATION_MARK)].decode("utf-8", "ignore") + TRUNCATION_MARK


def _drop_original(meta: Dict[str, Any], truncated: Counter) -> None:
    del meta["original"]                                 # original_sha256 and original_bytes stay
    truncated["original"] = 1


def _field_budget(env: Dict[str, Any], truncated: Counter) -> None:
    """At most MAX_FIELDS leaves (room kept for thor_cloud.truncated): drop THOR keys from the end of
    the THOR object, never an essential one."""
    budget = MAX_FIELDS - len(TRUNCATION_KINDS)
    count = len(leaf_paths(env))
    thor = env.get("thor")
    if count <= budget or not isinstance(thor, dict):
        return
    for key in reversed(list(thor)):
        if count <= budget:
            break
        if key in ESSENTIAL_THOR_KEYS:
            continue
        count -= len(leaf_paths(thor.pop(key)))
        truncated["fields"] += 1


def _stub(thor: Dict[str, Any]) -> Dict[str, Any]:
    stub: Dict[str, Any] = {}
    for key in ESSENTIAL_THOR_KEYS:
        value = thor.get(key)
        if key == "file":
            path = value.get("path") if isinstance(value, dict) else None
            if isinstance(path, str):
                stub["file"] = {"path": _cap(path, STUB_STRING_BYTES)}
        elif isinstance(value, str):
            stub[key] = _cap(value, STUB_STRING_BYTES)
    return stub


def _minimal(env: Dict[str, Any], truncated: Counter) -> Dict[str, Any]:
    """The metadata alone is too large: keep the THOR stub (it always fits), the collector event's
    essentials and the ids that find the source line; count the dropped metadata fields."""
    def pick(obj: Any, keys, limit: int) -> Dict[str, str]:
        obj = obj if isinstance(obj, dict) else {}
        return {k: _cap(obj[k], limit) for k in keys if isinstance(obj.get(k), str)}

    meta = env.get("thor_cloud", {})
    small: Dict[str, Any] = {}
    for key, keys, limit in (("scan", ("id", "hostname"), 100), ("event", ("id", "line"), 100),
                             ("collector", ("event", "status", "reason", "message"), STUB_STRING_BYTES)):
        picked = pick(meta.get(key), keys, limit)
        if picked:
            small[key] = picked
    out: Dict[str, Any] = {"integration": INTEGRATION}
    if "thor" in env:
        out["thor"] = env["thor"]
    out["thor_cloud"] = small
    meta.pop("truncated", None)
    truncated["fields"] += len(leaf_paths(meta)) - len(leaf_paths(small))
    return out
