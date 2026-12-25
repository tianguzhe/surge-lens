"""Unit tests for the L1 offline domain database parser, matcher, and canonical pruner."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from surgelens.cn_detector.domain_db import DomainDatabase, parse_domain_rule_line


class TestDomainDatabase(unittest.TestCase):
    def test_parse_multiple_rule_formats(self) -> None:
        self.assertEqual(parse_domain_rule_line("bilibili.com"), ("suffix", "bilibili.com"))
        self.assertEqual(parse_domain_rule_line(".taobao.com"), ("suffix", "taobao.com"))
        self.assertEqual(parse_domain_rule_line("+.jd.com"), ("suffix", "jd.com"))
        self.assertEqual(
            parse_domain_rule_line("DOMAIN-SUFFIX,xiaohongshu.com,DIRECT"),
            ("suffix", "xiaohongshu.com"),
        )
        self.assertEqual(
            parse_domain_rule_line("DOMAIN,only.exact.example.com,DIRECT"),
            ("exact", "only.exact.example.com"),
        )
        self.assertEqual(
            parse_domain_rule_line("full:strict.example.com"),
            ("exact", "strict.example.com"),
        )
        self.assertEqual(
            parse_domain_rule_line("domain:douyin.com"),
            ("suffix", "douyin.com"),
        )
        self.assertEqual(
            parse_domain_rule_line("server=/163.com/114.114.114.114"),
            ("suffix", "163.com"),
        )
        # Comments & unsupported rule types ignored
        self.assertIsNone(parse_domain_rule_line("# comment"))
        self.assertIsNone(parse_domain_rule_line("IP-CIDR,1.2.3.0/24,DIRECT"))
        self.assertIsNone(parse_domain_rule_line("DOMAIN-KEYWORD,baidu,DIRECT"))

    def test_suffix_vs_exact_and_no_sibling_leak(self) -> None:
        db = DomainDatabase()
        db.load_lines(
            [
                "bilibili.com",
                "DOMAIN,cn-only.shared.org",
                "DOMAIN-SUFFIX,cn.mixed.org",
            ]
        )

        # Suffix match covers subdomains
        m1 = db.match("api.live.bilibili.com")
        self.assertTrue(m1.matched)
        self.assertEqual(m1.match_type, "suffix")
        self.assertEqual(m1.matched_rule, "bilibili.com")

        # Exact match does NOT match sibling or child subdomains
        m2 = db.match("cn-only.shared.org")
        self.assertTrue(m2.matched)
        self.assertEqual(m2.match_type, "exact")
        self.assertFalse(db.match("other.shared.org").matched)
        self.assertFalse(db.match("sub.cn-only.shared.org").matched)

        # Subdomain suffix does NOT leak to root or sibling
        self.assertTrue(db.match("img.cn.mixed.org").matched)
        self.assertFalse(db.match("us.mixed.org").matched)
        self.assertFalse(db.match("mixed.org").matched)

    def test_exclusion_blocks_polluted_entries(self) -> None:
        db = DomainDatabase(
            suffix_domains=["apple.com", "bilibili.com"],
            exclude_suffixes=["apple.com"],
        )
        self.assertFalse(db.match("swscan.apple.com").matched)
        self.assertTrue(db.match("api.bilibili.com").matched)

    def test_dump_prunes_redundant_subdomains(self) -> None:
        db = DomainDatabase(
            suffix_domains=["bilibili.com", "api.bilibili.com", "live.bilibili.com", "qq.com"],
            exact_domains=["static.bilibili.com", "only.example.org"],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "cn_domains.txt"
            count = db.dump_normalized_file(out)
            # Only bilibili.com, qq.com, and full:only.example.org should remain
            self.assertEqual(count, 3)

            reloaded = DomainDatabase.from_files([out])
            self.assertTrue(reloaded.match("api.bilibili.com").matched)
            self.assertTrue(reloaded.match("only.example.org").matched)
            self.assertFalse(reloaded.match("other.example.org").matched)


if __name__ == "__main__":
    unittest.main()
