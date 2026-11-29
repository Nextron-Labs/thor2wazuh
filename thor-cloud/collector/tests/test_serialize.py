import json
import unittest
from datetime import datetime, timezone

from thor_cloud import serialize as s
from thor_cloud.normalize import leaf_paths

NOW = datetime(2000, 1, 1, tzinfo=timezone.utc)
SCAN = {"id": "9bd91102-398c-4a19-986a-e664411d5ba1"}


def decode(line):
    text = line.decode("utf-8")
    header, _, body = text.partition("thor-cloud: ")
    return header, json.loads(body)


class Framing(unittest.TestCase):
    def test_syslog_header(self):
        line, _ = s.to_line(s.build_thor_event({"level": "Info"}, SCAN, 1, "{}"), NOW)
        self.assertTrue(line.startswith(b"Jan  1 00:00:00 thor-cloud thor-cloud: {"))
        self.assertTrue(line.endswith(b"\n"))
        self.assertEqual(line.count(b"\n"), 1)

    def test_scalars_become_strings(self):
        env = s.build_thor_event({"duration": 85942996123, "ratio": 5717.51, "ok": True,
                                  "reasons": {"score": [75, 60]}}, SCAN, 3, "{}")
        _, obj = decode(s.to_line(env, NOW)[0])
        thor = obj["thor"]
        self.assertEqual(thor["duration"], "85942996123")
        self.assertEqual(thor["ratio"], "5717.51")
        self.assertEqual(thor["ok"], "true")
        self.assertEqual(thor["reasons"]["score"], ["75", "60"])
        self.assertEqual(obj["thor_cloud"]["event"]["line"], "3")

    def test_nul_and_surrogates(self):
        env = s.build_thor_event({"m": "abc\x00def", "u": "a\ud800b"}, SCAN, 1, "{}")
        line, _ = s.to_line(env, NOW)
        self.assertNotIn(b"\x00", line)
        _, obj = decode(line)
        self.assertEqual(obj["thor"]["m"], "abc\\u0000def")
        self.assertEqual(obj["thor"]["u"], "a�b")

    def test_event_id_is_deterministic_and_line_specific(self):
        self.assertEqual(s.event_id("a", 1, "x"), s.event_id("a", 1, "x"))
        self.assertNotEqual(s.event_id("a", 1, "x"), s.event_id("a", 2, "x"))
        self.assertNotEqual(s.event_id("a", 1, "x"), s.event_id("b", 1, "x"))

    def test_critical_fields_first_and_original_last(self):
        env = s.build_thor_event({"zzz": 1, "message": "m", "level": "Alert", "time": "t"}, SCAN, 1, "{raw}")
        _, obj = decode(s.to_line(env, NOW)[0])
        self.assertEqual(list(obj["thor"])[:3], ["time", "level", "message"])
        self.assertEqual(list(obj["thor_cloud"])[-1], "original")
        self.assertEqual(obj["thor_cloud"]["original"], "{raw}")


class Budgets(unittest.TestCase):
    def test_long_strings_are_capped(self):
        env = s.build_thor_event({"entry": "x" * 20_000}, SCAN, 1, "{}")
        line, truncated = s.to_line(env, NOW)
        _, obj = decode(line)
        self.assertLessEqual(len(obj["thor"]["entry"].encode()), s.MAX_STRING_BYTES)
        self.assertTrue(obj["thor"]["entry"].endswith("[...]"))
        self.assertEqual(truncated, {"strings": 1})
        self.assertEqual(obj["thor_cloud"]["truncated"], {"strings": "1"})

    def test_big_original_is_not_kept(self):
        raw = "{" + "x" * 40_000 + "}"
        env = s.build_thor_event({"level": "Alert"}, SCAN, 1, raw)
        line, truncated = s.to_line(env, NOW)
        _, obj = decode(line)
        self.assertNotIn("original", obj["thor_cloud"])
        self.assertEqual(obj["thor_cloud"]["original_bytes"], str(len(raw)))
        self.assertEqual(truncated, {"original": 1})

    def test_original_goes_first_then_the_stub(self):
        thor = {"time": "t", "hostname": "h", "level": "Alert", "module": "Filescan", "message": "m",
                "file": {"path": "/p", "size": 3}, "score": [1, 2],
                "reasons": {"matched": {"data": ["d" * 7_000] * 40, "context": ["c" * 7_000] * 40}}}
        env = s.build_thor_event(thor, SCAN, 1, "{" + "r" * 20_000 + "}")
        line, truncated = s.to_line(env, NOW)
        self.assertLessEqual(len(line), s.MAX_LINE_BYTES)
        _, obj = decode(line)
        self.assertEqual(obj["thor"], {"time": "t", "hostname": "h", "level": "Alert", "module": "Filescan",
                                       "message": "m", "file": {"path": "/p"}})       # scalars only
        self.assertEqual(truncated, {"original": 1, "stub": 1})
        self.assertEqual(obj["thor_cloud"]["truncated"], {"original": "1", "stub": "1"})
        self.assertEqual(obj["thor_cloud"]["event"]["line"], "1")

    def test_line_only_slightly_too_long_keeps_the_thor_object(self):
        thor = {"level": "Alert", "module": "M", "message": "m", "data": ["d" * 7_000] * 5}
        env = s.build_thor_event(thor, SCAN, 1, "{" + "r" * 29_000 + "}")
        line, truncated = s.to_line(env, NOW)
        _, obj = decode(line)
        self.assertEqual(truncated, {"original": 1})
        self.assertEqual(len(obj["thor"]["data"]), 5)

    def test_field_budget(self):
        thor = {"level": "Info", "module": "M", "message": "m"}
        thor.update({f"k{i:03d}": i for i in range(300)})
        line, truncated = s.to_line(s.build_thor_event(thor, SCAN, 1, "{}"), NOW)
        _, obj = decode(line)
        self.assertLessEqual(len(leaf_paths(obj)), s.MAX_FIELDS)
        self.assertEqual(obj["thor"]["level"], "Info")
        self.assertIn("k000", obj["thor"])                     # dropped from the end
        self.assertEqual(int(obj["thor_cloud"]["truncated"]["fields"]), 300 - len(obj["thor"]) + 3)
        self.assertEqual(set(truncated), {"fields"})

    def test_essential_fields_over_the_field_budget_give_the_stub(self):
        thor = {"level": "Info", "module": "M", "file": {f"k{i}": "v" for i in range(300)}}
        line, truncated = s.to_line(s.build_thor_event(thor, SCAN, 1, "{}"), NOW)
        _, obj = decode(line)
        self.assertLessEqual(len(leaf_paths(obj)), s.MAX_FIELDS)
        self.assertEqual(obj["thor"], {"level": "Info", "module": "M"})
        self.assertIn("stub", truncated)

    def test_hostile_event_stays_within_the_line_budget(self):
        thor = {"level": "Alert", "module": "M", "message": "x" * 20_000,
                "nested": {"list": [["y" * 5_000] * 50] * 50}}
        thor.update({f"key{i}": "z" * 3_000 for i in range(20_000)})
        line, truncated = s.to_line(s.build_thor_event(thor, SCAN, 1, "{" + "r" * 100 + "}"), NOW)
        self.assertLessEqual(len(line), s.MAX_LINE_BYTES)
        _, obj = decode(line)
        self.assertLessEqual(len(leaf_paths(obj)), s.MAX_FIELDS)
        self.assertEqual(obj["thor"]["level"], "Alert")
        self.assertLessEqual(len(obj["thor"]["message"].encode()), s.STUB_STRING_BYTES)
        self.assertEqual(set(truncated), {"original", "strings", "fields", "stub"})
        self.assertLessEqual(len(obj["thor_cloud"]["truncated"]), len(s.TRUNCATION_KINDS))

    def test_oversized_metadata_keeps_the_stub_and_is_counted(self):
        scan = dict(SCAN, **{f"meta{i}": "m" * 7_000 for i in range(20)})
        thor = {"time": "T", "hostname": "H", "level": "Alert", "module": "M", "message": "important"}
        line, truncated = s.to_line(s.build_thor_event(thor, scan, 9, "{}"), NOW)
        self.assertLessEqual(len(line), s.MAX_LINE_BYTES)
        _, obj = decode(line)
        self.assertEqual(obj["thor"], thor)
        self.assertEqual(obj["thor_cloud"]["scan"], {"id": SCAN["id"]})
        self.assertEqual(obj["thor_cloud"]["event"]["line"], "9")
        self.assertGreaterEqual(int(obj["thor_cloud"]["truncated"]["fields"]), 20)

    def test_oversized_collector_event_keeps_its_essentials(self):
        meta = dict(SCAN, hostname="\x01" * 7_999, campaign_id="\x02" * 7_999, thor_version='"' * 7_999,
                    signature_version="\\" * 7_999)
        collector = {"event": "scan_summary", "status": "degraded", "message": "1 lines that are not valid JSON",
                     "counts": {"alert": 1}}
        line, truncated = s.to_line(s.build_collector_event(collector, meta), NOW)
        self.assertLessEqual(len(line), s.MAX_LINE_BYTES)
        _, obj = decode(line)
        self.assertEqual({k: obj["thor_cloud"]["collector"][k] for k in ("event", "status", "message")},
                         {k: collector[k] for k in ("event", "status", "message")})
        self.assertEqual(obj["thor_cloud"]["scan"]["id"], SCAN["id"])
        self.assertIn("fields", obj["thor_cloud"]["truncated"])

    def test_raw_line_with_a_lone_surrogate(self):
        line, _ = s.to_line(s.build_thor_event({"level": "Alert"}, SCAN, 1, '{"a":"\ud800"}'), NOW)
        _, obj = decode(line)
        self.assertEqual(obj["thor"]["level"], "Alert")


if __name__ == "__main__":
    unittest.main()
