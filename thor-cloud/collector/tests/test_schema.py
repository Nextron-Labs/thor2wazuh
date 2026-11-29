import json
import unittest
import xml.dom.minidom
from collections import Counter
from pathlib import Path

from thor_cloud import schema

WAZUH = Path(__file__).resolve().parents[2] / "wazuh"
MONITORS = Path(__file__).resolve().parents[2] / "deploy/monitoring"


def mappings(node, prefix=""):
    """(dotted path, mapping) of every leaf of an index template's properties."""
    for key, value in node.items():
        if "properties" in value:
            yield from mappings(value["properties"], f"{prefix}{key}.")
        else:
            yield prefix + key, value


def rule_ids(node):
    """Every rule id a monitor query names ({"terms": {"rule.id": [...]}})."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from (value if key == "rule.id" else rule_ids(value))
    elif isinstance(node, list):
        for value in node:
            yield from rule_ids(value)


class Guard(unittest.TestCase):
    def test_known_shapes_pass_unchanged(self):
        thor = {"file": {"path": "/a", "sha256": "aa"}, "score": 75, "reasons": {"name": ["x"]}}
        self.assertEqual(schema.guard(thor), thor)

    def test_value_where_object_expected(self):
        moved = Counter()
        out = schema.guard({"file": "just text"}, moved)
        self.assertEqual(out, {"file_text": "just text"})
        self.assertEqual(moved["file"], 1)

    def test_object_where_value_expected(self):
        moved = Counter()
        out = schema.guard({"score": {"a": 1}}, moved)
        self.assertEqual(out, {"score_json": '{"a":1}'})
        self.assertEqual(moved["score"], 1)

    def test_list_of_lists_or_objects_becomes_json_text(self):
        moved = Counter()
        out = schema.guard({"tags": [["a", "b"], ["c"]], "score": [1, {"x": 2}], "files": "C:\\a.exe"}, moved)
        self.assertEqual(out, {"tags_json": '[["a","b"],["c"]]', "score_json": '[1,{"x":2}]',
                               "files_text": "C:\\a.exe"})
        self.assertEqual(moved, Counter({"tags": 1, "score": 1, "files": 1}))
        self.assertEqual(schema.guard({"tags": ["a", "b"]}), {"tags": ["a", "b"]})

    def test_unknown_object_becomes_json_text(self):
        out = schema.guard({"brand_new": {"x": [1, 2]}, "brand_new_value": "v"})
        self.assertEqual(out, {"brand_new_json": '{"x":[1,2]}', "brand_new_value": "v"})


class Template(unittest.TestCase):
    def setUp(self):
        self.t = schema.index_template()

    def test_overlay_targets(self):
        self.assertEqual(self.t["order"], 1)
        self.assertEqual(self.t["index_patterns"], ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"])

    def test_typed_fields_never_reject_documents(self):
        maps = dict(mappings(self.t["mappings"]["properties"]))
        self.assertTrue(maps)
        for path, mapping in maps.items():
            self.assertNotEqual(mapping["type"], "boolean", path)
            if mapping.get("index") is False:
                continue
            self.assertTrue(mapping.get("ignore_malformed"), path)
        self.assertEqual(maps["data.thor.score"]["type"], "long")
        self.assertEqual(maps["data.thor.time"]["type"], "date")
        self.assertEqual(maps["data.thor.expires"]["format"], "yyyy/MM/dd")
        self.assertEqual(maps["data.thor.timestamp_1"]["type"], "date_nanos")
        self.assertEqual(maps["data.thor_cloud.original"], {"type": "keyword", "index": False, "doc_values": False})
        self.assertEqual(maps["data.thor_cloud.truncated.fields"]["type"], "long")


class ShippedWazuhContent(unittest.TestCase):
    def test_template_file_matches_the_schema(self):
        """wazuh/indexer/...json must be regenerated with 'python3 -m thor_cloud.schema' after a schema change."""
        shipped = json.loads((WAZUH / "indexer/wazuh-thor-cloud-template.json").read_text(encoding="utf-8"))
        self.assertEqual(shipped, schema.index_template())

    def test_decoders_and_rules_are_well_formed_xml(self):
        """wazuh-analysisd -t accepts some structurally broken files, so a strict parser checks them.
        Wazuh files have several top-level elements: each file is parsed inside one wrapper element."""
        files = sorted(WAZUH.rglob("*.xml"))
        self.assertEqual(len(files), 2)
        for path in files:
            with self.subTest(path.name):
                xml.dom.minidom.parseString("<root>" + path.read_text(encoding="utf-8") + "</root>")

    def test_monitors_use_defined_rules_and_typed_counts(self):
        """The indexer monitors name only rule ids of thor_cloud_rules.xml, and the completeness monitor's max
        needs the scan summary's emitted count typed as a number by the template overlay."""
        rules = (WAZUH / "rules/thor_cloud_rules.xml").read_text(encoding="utf-8")
        defined = {r.getAttribute("id") for r in
                   xml.dom.minidom.parseString("<root>" + rules + "</root>").getElementsByTagName("rule")}
        files = sorted(MONITORS.glob("*.json"))
        self.assertEqual([p.name for p in files], ["completeness-monitor.json", "heartbeat-monitor.json"])
        for path in files:
            with self.subTest(path.name):
                used = set(rule_ids(json.loads(path.read_text(encoding="utf-8"))))
                self.assertTrue(used)
                self.assertLessEqual(used, defined)
        typed = dict(mappings(schema.index_template()["mappings"]["properties"]))
        self.assertEqual(typed["data.thor_cloud.collector.counts.emitted"]["type"], "long")


if __name__ == "__main__":
    unittest.main()
