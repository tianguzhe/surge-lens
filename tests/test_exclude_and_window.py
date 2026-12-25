import tempfile
import unittest
from pathlib import Path

from surgelens.storage import FinalHitRow, SurgeLensDB


class MonthlyWindowTests(unittest.TestCase):
    def _hits(self, source: str, day: str, *, days: int, end: str) -> list[int]:
        with tempfile.TemporaryDirectory() as tmp:
            db = SurgeLensDB(Path(tmp) / "t.db")
            db.upsert_final_hits([FinalHitRow(day, "a.com", "P", "x", source, "a.com", "FINAL", 100)])
            return [o.request_count for o in db.query_final_observations(days=days, end_date=end)]

    def test_finished_month_counts_only_when_window_covers_all_of_it(self) -> None:
        source, day = "snapshot:last-month:2026-11", "2026-12-05"
        self.assertEqual(self._hits(source, day, days=1, end=day), [])
        self.assertEqual(self._hits(source, day, days=34, end=day), [])  # starts Nov 2
        self.assertEqual(self._hits(source, day, days=35, end=day), [100])  # starts Nov 1

    def test_this_month_snapshot_is_dropped_once_its_month_is_over(self) -> None:
        source = "snapshot:this-month:2026-11"
        self.assertEqual(self._hits(source, "2026-11-28", days=14, end="2026-11-28"), [100])
        self.assertEqual(self._hits(source, "2026-11-28", days=14, end="2026-12-05"), [])


if __name__ == "__main__":
    unittest.main()
