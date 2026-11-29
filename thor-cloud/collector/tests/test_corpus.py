"""Property test over every THOR JSON v2 event of the reports (skipped when they are not available)."""
import sys
import unittest
from pathlib import Path

DEV = Path(__file__).resolve().parents[2] / "dev"
sys.path.insert(0, str(DEV / "tools"))
sys.path.insert(0, str(DEV / "mock_api"))
from corpus_check import check  # noqa: E402
from mock_thor_cloud import reports_dir  # noqa: E402

REPORTS = reports_dir()


@unittest.skipUnless(REPORTS.is_dir(), "THOR reports not available")
class Corpus(unittest.TestCase):
    def test_every_event_meets_the_wazuh_constraints(self):
        report = check(REPORTS)
        self.assertEqual(report["failure_count"], 0, report["failures"])
        self.assertEqual(report["shape_conflicts"], [])
        self.assertEqual(report["guard_moves"], {})


if __name__ == "__main__":
    unittest.main()
