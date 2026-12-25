import tempfile
import unittest
from pathlib import Path

from surgelens.ruleset_builder import compile_tier_rules, render_build_summary_markdown
from surgelens.storage import FinalHitRow, SurgeLensDB


def _compile(**kw):
    values = {
        "tier": "t", "upstream_suffixes": set(), "upstream_exacts": set(), "custom_direct_suffixes": set(),
        "custom_direct_exacts": set(), "custom_exclude_suffixes": set(), "custom_exclude_exacts": set(),
    }
    return compile_tier_rules(**(values | kw))


class ExcludeSubdomainTests(unittest.TestCase):
    def test_domestic_public_suffix_still_respects_an_excluded_host(self) -> None:
        result = _compile(
            upstream_suffixes={"gov.cn", "www.beijing.gov.cn", "com.cn"},
            custom_direct_suffixes={"gov.cn"},
            custom_exclude_exacts={"keep.example.gov.cn"},
        )
        self.assertEqual(result.suffixes, ["com.cn", "www.beijing.gov.cn"])
        self.assertEqual(result.dropped_parents, ["gov.cn"])
        self.assertEqual(result.custom_direct_added, 0)

    def test_excluded_subdomain_drops_covering_parent_but_keeps_listed_siblings(self) -> None:
        for kind in ("custom_exclude_suffixes", "custom_exclude_exacts"):
            with self.subTest(kind):
                res = _compile(
                    upstream_suffixes={"foo.com", "img.foo.com", "bar.com"}, **{kind: {"keep.foo.com"}}
                )
                self.assertEqual(res.suffixes, ["bar.com", "img.foo.com"])
                self.assertEqual(res.dropped_parents, ["foo.com"])
                summary = render_build_summary_markdown([res], custom_direct_count=0, custom_exclude_count=1)
                self.assertIn("`foo.com`", summary)

    def test_exclude_also_wins_over_custom_direct_parent(self) -> None:
        res = _compile(custom_direct_suffixes={"foo.com"}, custom_exclude_suffixes={"keep.foo.com"})
        self.assertEqual(res.suffixes, [])
        self.assertEqual(res.custom_direct_added, 0)

    def test_unrelated_exclude_drops_nothing(self) -> None:
        res = _compile(upstream_suffixes={"foo.com"}, custom_exclude_suffixes={"keep.notfoo.com"})
        self.assertEqual((res.suffixes, res.dropped_parents), (["foo.com"], []))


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
        self.assertEqual(self._hits(source, "2026-11-28", days=28, end="2026-11-28"), [100])
        self.assertEqual(self._hits(source, "2026-11-28", days=14, end="2026-12-05"), [])


if __name__ == "__main__":
    unittest.main()
