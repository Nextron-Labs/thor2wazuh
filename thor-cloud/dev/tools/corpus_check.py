#!/usr/bin/env python3
"""Corpus property check: run every THOR JSON v2 event of the reports through the collector's
normalize -> guard -> serialize chain and verify the Wazuh/indexer constraints.

  corpus_check.py [--reports DIR]

Checks (all must hold): lines <= 60,000 bytes and newline-terminated, valid UTF-8 without NUL bytes,
<= 200 leaf fields, every scalar a string, one shape per path across the corpus, no move by the shape
guard (the catalog knows every path of the reports), unique event ids, no Debug, only v2. Values of
typed fields that the index would ignore are reported per field.
Exit status 1 if a hard check fails.
"""
import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "collector"))
sys.path.insert(0, str(HERE.parent / "mock_api"))
from mock_thor_cloud import is_encrypted, report_files, reports_dir  # noqa: E402
from thor_cloud import normalize, schema, serialize  # noqa: E402
from thor_cloud.catalog import FIELDS  # noqa: E402

LONG = re.compile(r"^-?\d+$")
FLOAT = re.compile(r"^-?\d+(\.\d+)?([eE][-+]?\d+)?$")
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")
SLASH_DATE = re.compile(r"^\d{4}/\d{2}/\d{2}$")
DASH_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def typed_ok(typ, value, fmt):
    if typ == "long":
        return bool(LONG.match(value))
    if typ == "float":
        return bool(FLOAT.match(value))
    if typ == "ip":
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
    if typ in ("date", "date_nanos"):
        if fmt == "yyyy/MM/dd":
            return bool(SLASH_DATE.match(value))
        if fmt == "yyyy-MM-dd||yyyy/MM/dd":
            return bool(SLASH_DATE.match(value) or DASH_DATE.match(value))
        return bool(ISO.match(value))
    return True


def check(reports: Path) -> dict:
    """Run the whole corpus through the collector chain and return the report (see the module doc)."""
    stats = Counter()
    sizes, fields = [], []
    shapes = defaultdict(set)
    ids = set()
    typed_bad = Counter()
    typed_bad_examples = {}
    moved_total = Counter()
    truncations = Counter()
    failures = []
    for path in report_files(reports):
        if is_encrypted(path):
            continue
        scan = {"id": f"lab-{path.stem}"}
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line_no, raw_line in enumerate((line.rstrip("\r\n") for line in fh), 1):
                if not raw_line.strip():
                    continue
                stats["lines"] += 1
                raw = json.loads(raw_line)
                if normalize.is_debug(raw):
                    stats["debug_dropped"] += 1
                    continue
                if not normalize.is_supported_version(raw):
                    stats["unsupported_version"] += 1
                    continue
                moved = Counter()
                thor = schema.guard(normalize.normalize_event(raw), moved)
                moved_total.update(moved)
                env = serialize.build_thor_event(thor, scan, line_no, raw_line)
                data, truncated = serialize.to_line(env)
                truncations.update(truncated)
                stats["events"] += 1
                sizes.append(len(data))
                if not data.endswith(b"\n") or len(data) > serialize.MAX_LINE_BYTES or b"\x00" in data:
                    failures.append(f"{path.name}:{line_no}: framing/size/NUL")
                header, _, body = data.decode("utf-8").partition(": ")
                obj = json.loads(body)
                if obj["thor_cloud"]["event"]["id"] in ids:
                    failures.append(f"{path.name}:{line_no}: duplicate event id")
                ids.add(obj["thor_cloud"]["event"]["id"])
                leaves = list(normalize.leaf_paths(obj))
                fields.append(len(leaves))
                if len(leaves) > serialize.MAX_FIELDS:
                    failures.append(f"{path.name}:{line_no}: {len(leaves)} fields")
                for p, v in leaves:
                    values = v if isinstance(v, list) else [v]
                    if not all(isinstance(x, str) for x in values):
                        failures.append(f"{path.name}:{line_no}: non-string at {p}")
                    shapes[p].add("leaf")
                    for depth in range(1, p.count(".") + 1):
                        shapes[p.rsplit(".", depth)[0]].add("object")
                    if p.startswith("thor.") and p[5:] in FIELDS:
                        typ = FIELDS[p[5:]]
                        if typ != "keyword":
                            fmt = schema.DATE_FORMATS.get(p[5:])
                            for x in values:
                                if not typed_ok(typ, x, fmt):
                                    typed_bad[(p, typ)] += 1
                                    typed_bad_examples.setdefault((p, typ), x[:60])
    sizes.sort()
    fields.sort()
    return {
        "stats": stats,
        "line_bytes": {"max": sizes[-1], "p99": sizes[int(len(sizes) * .99)], "p50": sizes[len(sizes) // 2]},
        "leaf_fields": {"max": fields[-1], "p99": fields[int(len(fields) * .99)]},
        "shape_conflicts": sorted(p for p, s in shapes.items() if len(s) > 1),
        "guard_moves": dict(moved_total),
        "truncations": dict(truncations),
        "typed_values_ignored_by_index": {f"{p} ({t})": [n, typed_bad_examples[(p, t)]]
                                          for (p, t), n in typed_bad.most_common()},
        "failures": failures[:20],
        "failure_count": len(failures),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=Path, default=reports_dir())
    args = ap.parse_args()
    report = check(args.reports)
    print(json.dumps(report, indent=1, default=str))
    return 1 if report["failure_count"] or report["shape_conflicts"] or report["guard_moves"] else 0


if __name__ == "__main__":
    sys.exit(main())
