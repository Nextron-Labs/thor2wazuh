#!/usr/bin/env python3
"""Build thor_cloud/catalog.py: the THOR field catalog (normalized path -> index type).

Development tool (needs PyYAML only to read the Elastic fields.yml; the generated catalog is plain
Python and the collector never imports YAML).

Inputs (authorized sources only):
  * THOR JSON v2 reports      (--reports, default: ~/Documents/nextron_thor_working_docs/logs)
  * Elastic THOR integration  (--elastic, the thor.* field names and types of its fields.yml)

Method:
  1. Normalize every non-Debug v2 event of the reports and record each output path and value kind.
  2. Take the index type of each path from fields.yml when declared there (field names and types
     only; descriptions are not copied), mapping types the Wazuh template does not use:
     boolean/wildcard/match_only_text -> keyword.
  3. Infer a type for paths fields.yml does not declare (all integers -> long, all ISO-8601
     timestamps -> date, otherwise keyword).
  4. Report shape conflicts (a path that is both an object and a value) - there must be none.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "collector"))
sys.path.insert(0, str(HERE.parent / "mock_api"))
from mock_thor_cloud import is_encrypted, report_files, reports_dir  # noqa: E402
from thor_cloud import normalize  # noqa: E402

DEFAULT_ELASTIC = Path.home() / "Documents/nextron_thor_old/new integration/nextron_thor"
TYPE_MAP = {"boolean": "keyword", "wildcard": "keyword", "match_only_text": "keyword", "keyword": "keyword",
            "long": "long", "float": "float", "date": "date", "date_nanos": "date_nanos", "ip": "ip"}
# Explicit decisions for inferred paths (reason in the comment).
OVERRIDES = {
    "id": "keyword",  # meaning depends on the module (handle id number, STIX indicator id text)
}
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")


def iter_events(root):
    for path in report_files(root):
        if is_encrypted(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict):
                        yield event


def elastic_types(elastic_dir):
    import yaml  # dev-only dependency
    fields = yaml.safe_load(open(elastic_dir / "data_stream/thor_forwarding/fields/fields.yml"))
    out, formats = {}, {}

    def walk(items, prefix):
        for item in items:
            name = f"{prefix}{item['name']}"
            if item.get("type") == "group" or "fields" in item:
                walk(item.get("fields", []), name + ".")
            else:
                out[name] = TYPE_MAP.get(item.get("type", "keyword"), "keyword")
                if item.get("date_format"):
                    formats[name] = item["date_format"]

    walk(fields, "")
    thor = {k[len("thor."):]: v for k, v in out.items() if k.startswith("thor.")}
    fmts = {k[len("thor."):]: v for k, v in formats.items() if k.startswith("thor.")}
    return thor, fmts


def kind(value):
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "iso" if ISO.match(value) else "str"
    return type(value).__name__


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=Path, default=reports_dir())
    ap.add_argument("--elastic", type=Path, default=Path(os.environ.get("ELASTIC_THOR_DIR", DEFAULT_ELASTIC)))
    ap.add_argument("--out", type=Path, default=HERE.parents[1] / "collector/thor_cloud/catalog.py")
    args = ap.parse_args()

    observed = defaultdict(Counter)
    events = 0
    for raw in iter_events(args.reports):
        if normalize.is_debug(raw) or not normalize.is_supported_version(raw):
            continue
        events += 1
        for path, value in normalize.leaf_paths(normalize.normalize_event(raw)):
            values = value if isinstance(value, list) else [value]
            for v in values:
                observed[path][kind(v)] += 1

    declared, formats = elastic_types(args.elastic)
    leaf_set = set(observed) | set(declared)
    prefixes = {p.rsplit(".", i)[0] for p in leaf_set for i in range(1, p.count(".") + 1)}
    conflicts = sorted(leaf_set & prefixes)

    catalog, origin = {}, Counter()
    for path in sorted(leaf_set):
        if path in conflicts:
            continue
        if path in OVERRIDES:
            catalog[path] = OVERRIDES[path]
            origin["override"] += 1
        elif path in declared:
            catalog[path] = declared[path]
            origin["fields.yml"] += 1
        else:
            kinds = set(observed[path])
            if kinds <= {"int"}:
                catalog[path] = "long"
            elif kinds <= {"int", "float"}:
                catalog[path] = "float"
            elif kinds <= {"iso"}:
                catalog[path] = "date"
            else:
                catalog[path] = "keyword"
            origin["inferred from reports"] += 1

    # Elastic maps some keys as numbers or IPs that THOR also writes as words (e.g. 'Any'); the
    # template keeps them typed with ignore_malformed, so nothing is rejected.
    lines = [
        '"""THOR field catalog: normalized path (below ``thor.``) -> Wazuh indexer type.',
        "",
        "GENERATED by thor-cloud/dev/tools/build_catalog.py from the THOR JSON v2 reports and the",
        "THOR field names/types of the Elastic THOR Cloud integration (no descriptions copied).",
        f"Events profiled: {events}. Paths: {len(catalog)} ({dict(origin)}).",
        "Do not edit by hand; re-run the tool when THOR adds fields.",
        '"""',
        "",
        "FIELDS = {",
    ]
    lines += [f"    {path!r}: {typ!r}," for path, typ in catalog.items()]
    lines += ["}", "", "DATE_FORMATS = {"]
    default_format = "strict_date_optional_time_nanos||epoch_millis"
    all_formats = {p: formats.get(p, default_format) for p, t in catalog.items() if t == "date"}
    lines += [f"    {path!r}: {fmt!r}," for path, fmt in sorted(all_formats.items())]
    lines += ["}", ""]
    args.out.write_text("\n".join(lines), encoding="utf-8")

    unseen = sorted(set(observed) - set(declared))
    print(json.dumps({"events": events, "paths": len(catalog), "origin": origin, "conflicts": conflicts,
                      "types": Counter(catalog.values()),
                      "observed_not_in_fields_yml": {p: dict(observed[p]) for p in unseen}}, indent=1, default=str))


if __name__ == "__main__":
    main()
