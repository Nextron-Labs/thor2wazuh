"""Golden test: our THOR source-field normalization vs the Elastic THOR Cloud integration.

Replays the Elastic pipeline test fixtures (read from the Elastic integration directory, never copied
into this repository) through ``normalize_event`` and compares every value that the Elastic pipeline
keeps below ``thor.`` with ours. Fields that the Elastic pipeline moves to ECS fields are not part
of the comparison (the Wazuh integration keeps them under ``thor.``).

Skipped when the Elastic integration is not available (set ELASTIC_THOR_DIR).
"""
import json
import os
import unittest
from pathlib import Path

from thor_cloud import normalize

ELASTIC_DIR = Path(os.environ.get(
    "ELASTIC_THOR_DIR", Path.home() / "Documents/nextron_thor_old/new integration/nextron_thor"))
FIXTURES = ELASTIC_DIR / "data_stream/thor_forwarding/_dev/test/pipeline"
# Added by the Elastic collector (CEL), not by THOR; the Wazuh collector writes thor_cloud.scan.*.
NOT_THOR_SOURCE = {"campaign_id"}
# For findings, the Elastic finding pipelines move the single account of `user` to ECS user.*
# *before* splitting the account keys, so its thor.user / thor.user_id can be a subset of ours.
ECS_CONSUMED_FOR_FINDINGS = {"user", "user_id"}


def comparable(elastic_thor):
    """Bring the Elastic thor object into the Wazuh shape: lists of objects become lists per field."""
    normalize._transpose_object_lists(elastic_thor)
    return elastic_thor


def as_list(value):
    return value if isinstance(value, list) else [value]


@unittest.skipUnless(FIXTURES.is_dir(), "Elastic THOR integration not available")
class GoldenElastic(unittest.TestCase):
    def test_thor_fields_match_the_elastic_pipeline(self):
        compared, mismatches, files = 0, [], 0
        for log in sorted(FIXTURES.glob("test-*.log")):
            expected_file = Path(str(log) + "-expected.json")
            if not expected_file.exists():
                continue
            files += 1
            expected = json.loads(expected_file.read_text())["expected"]
            lines = [l for l in log.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(lines), len(expected), log.name)
            for n, (line, doc) in enumerate(zip(lines, expected), 1):
                raw = json.loads(line)
                if doc is None:                                      # dropped by Elastic: Debug
                    self.assertTrue(normalize.is_debug(raw), f"{log.name}:{n}")
                    continue
                ours = dict(normalize.leaf_paths(normalize.normalize_event(raw)))
                for path, value in normalize.leaf_paths(comparable(doc.get("thor", {}))):
                    if path.split(".")[0] in NOT_THOR_SOURCE:
                        continue
                    compared += 1
                    if path not in ours:
                        mismatches.append(f"{log.name}:{n} {path}: missing (elastic={value!r})")
                    elif (path in ECS_CONSUMED_FOR_FINDINGS and raw.get("level") in normalize.FINDING_LEVELS
                          and set(as_list(value)) <= set(as_list(ours[path]))):
                        continue
                    elif as_list(ours[path]) != as_list(value):
                        mismatches.append(f"{log.name}:{n} {path}: ours={ours[path]!r} elastic={value!r}")
        print(f"\n[golden] fixture files={files} compared values={compared} mismatches={len(mismatches)}")
        for m in mismatches[:40]:
            print("  ", m)
        self.assertGreater(compared, 1000)
        self.assertEqual(mismatches, [])


if __name__ == "__main__":
    unittest.main()
