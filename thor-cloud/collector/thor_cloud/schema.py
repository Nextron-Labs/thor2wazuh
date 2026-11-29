"""Field schema of the THOR Cloud events: shape guard and Wazuh indexer template.

The catalog (``catalog.py``, generated) lists every known normalized THOR path and its index type.
From it this module derives:

* the *shape guard*: every known path keeps one shape (object or value). A value that arrives in an
  unexpected shape - for example from a THOR module or version that did not exist when the catalog was
  built - is moved to ``<key>_text`` (a value where an object is expected) or ``<key>_json`` (an
  object where a value is expected, or a list that holds lists or objects, which Wazuh rules cannot
  use; serialized as compact JSON). Ingestion therefore never breaks on a mapping conflict, and the
  number of such moves is reported in the scan summary;
* the index template overlay for the Wazuh indexer, an OpenSearch ``_template``
  (``python3 -m thor_cloud.schema`` prints it; the shipped copy is wazuh/indexer/wazuh-thor-cloud-template.json).
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, Optional

from .catalog import DATE_FORMATS, FIELDS
from .serialize import TRUNCATION_KINDS

OBJECTS = frozenset(path.rsplit(".", depth)[0]
                    for path in FIELDS for depth in range(1, path.count(".") + 1))

INDEX_PATTERNS = ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"]

# Fields added by the collector (below ``thor_cloud.``) that need a non-keyword type.
_LONG = {"type": "long", "ignore_malformed": True}
_EPOCH = {"type": "date", "format": "epoch_second", "ignore_malformed": True}
COUNT_KEYS = ("alert", "warning", "notice", "info", "error", "other_level", "emitted", "debug_dropped",
              "invalid_lines", "unsupported_version", "oversized_source_lines", "shape_moved", "truncated")
API_COUNT_KEYS = ("alerts", "warnings", "notices", "infos", "errors")
RUN_KEYS = ("scans_seen", "scans_done", "scans_skipped", "scans_pending", "scans_failed", "events",
            "duration_seconds")
THOR_CLOUD_FIELDS = {
    "scan.last_launcher_update": _EPOCH,
    "event.line": _LONG,
    "original_bytes": _LONG,
    "original": {"type": "keyword", "index": False, "doc_values": False},
    **{f"truncated.{k}": _LONG for k in TRUNCATION_KINDS},
    "collector.run.watermark": _EPOCH,
    **{f"collector.counts.{k}": _LONG for k in COUNT_KEYS},
    **{f"collector.api_counts.{k}": _LONG for k in API_COUNT_KEYS},
    **{f"collector.run.{k}": _LONG for k in RUN_KEYS},
}


def compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def guard(thor: Dict[str, Any], moved: Optional[Counter] = None) -> Dict[str, Any]:
    """Return a copy of a normalized THOR object in which every path has its catalog shape."""
    return _guard(thor, "", moved if moved is not None else Counter())


def _guard(obj: Dict[str, Any], prefix: str, moved: Counter) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in obj.items():
        path = prefix + key
        if isinstance(value, dict) and path in OBJECTS:
            out[key] = _guard(value, path + ".", moved)
        elif isinstance(value, dict) or _nested_list(value):    # an object where a value is expected,
            _put(out, key + "_json", compact_json(value))       # or a list of lists or objects
            moved[path] += 1
        elif path in OBJECTS:                                   # a value where an object is expected
            _put(out, key + "_text", value)
            moved[path] += 1
        else:
            out[key] = value
    return out


def _nested_list(value: Any) -> bool:
    return isinstance(value, list) and any(isinstance(item, (dict, list)) for item in value)


def _put(out: Dict[str, Any], key: str, value: Any) -> None:
    while key in out:
        key += "_"
    out[key] = value


def index_template() -> Dict[str, Any]:
    """Index template overlay (OpenSearch ``_template``, order 1): types only the non-keyword THOR fields.

    Every typed field uses ``ignore_malformed`` so that a value THOR writes in an unexpected form is
    skipped instead of rejecting the alert. No boolean type is used (OpenSearch booleans have no
    ``ignore_malformed``). Strings are mapped by the base ``wazuh`` template (keyword).
    """
    thor: Dict[str, Any] = {}
    for path, typ in sorted(FIELDS.items()):
        if typ == "keyword":
            continue
        mapping: Dict[str, Any] = {"type": typ, "ignore_malformed": True}
        if typ == "date":
            mapping["format"] = DATE_FORMATS.get(path, "strict_date_optional_time_nanos||epoch_millis")
        _nest(thor, path, mapping)
    thor_cloud: Dict[str, Any] = {}
    for path, mapping in sorted(THOR_CLOUD_FIELDS.items()):
        _nest(thor_cloud, path, dict(mapping))
    return {
        "order": 1,
        "index_patterns": INDEX_PATTERNS,
        "mappings": {"properties": {"data": {"properties": {
            "thor": {"properties": thor},
            "thor_cloud": {"properties": thor_cloud},
        }}}},
    }


def _nest(tree: Dict[str, Any], dotted: str, mapping: Dict[str, Any]) -> None:
    *parents, last = dotted.split(".")
    for part in parents:
        tree = tree.setdefault(part, {"properties": {}})["properties"]
    tree[last] = mapping


if __name__ == "__main__":
    print(json.dumps(index_template(), indent=1, sort_keys=True))
