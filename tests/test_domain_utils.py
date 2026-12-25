"""Unit tests for domain normalization, IP/Fake-IP detection, eTLD+1, and process normalization."""

from __future__ import annotations

import unittest

from surgelens.cn_detector.domain_utils import (
    extract_root_domain,
    is_shared_multi_tenant_domain,
    iter_domain_suffixes,
    normalize_host,
    normalize_process_name,
)


class TestDomainUtils(unittest.TestCase):
    def test_query_url_cannot_replace_the_observed_host(self) -> None:
        for text in ("api.example.net/next?url=https://other.cn", "https://api.example.net/path"):
            self.assertEqual(normalize_host(text).normalized, "api.example.net")

    def test_normalize_standard_domains(self) -> None:
        h = normalize_host("  API.Bilibili.COM.:443  ")
        # Trailing dot before :443 -> strip port first, then trailing dot
        self.assertTrue(h.is_valid)
        self.assertEqual(h.normalized, "api.bilibili.com")
        self.assertEqual(h.root_domain, "bilibili.com")
        self.assertFalse(h.is_ip)
        self.assertFalse(h.is_local_domain)

    def test_normalize_url_and_idn_punycode(self) -> None:
        h = normalize_host("https://中国.cn/path?a=1")
        self.assertTrue(h.is_valid)
        self.assertEqual(h.normalized, "xn--fiqs8s.cn")
        self.assertEqual(h.tld, "cn")

        h2 = normalize_host("示例.中国")
        self.assertTrue(h2.is_valid)
        self.assertEqual(h2.tld, "xn--fiqs8s")

    def test_surge_fake_ip_and_private_ips(self) -> None:
        fake = normalize_host("198.18.0.123:443")
        self.assertTrue(fake.is_ip)
        self.assertTrue(fake.is_fake_ip)
        self.assertTrue(fake.is_private_or_special_ip)

        lan = normalize_host("192.168.1.10")
        self.assertTrue(lan.is_ip)
        self.assertFalse(lan.is_fake_ip)
        self.assertTrue(lan.is_private_or_special_ip)

        cgnat = normalize_host("100.64.12.34")
        self.assertTrue(cgnat.is_private_or_special_ip)

        v6_local = normalize_host("[fe80::1]:443")
        self.assertTrue(v6_local.is_ip)
        self.assertTrue(v6_local.is_private_or_special_ip)

        pub = normalize_host("223.5.5.5:443")
        self.assertTrue(pub.is_ip)
        self.assertEqual(pub.normalized, "223.5.5.5")
        self.assertFalse(pub.is_private_or_special_ip)
        self.assertFalse(pub.is_fake_ip)

    def test_local_and_single_label_domains(self) -> None:
        for raw in ("localhost", "macbook-pro", "printer.local", "router.lan", "svc.home.arpa"):
            h = normalize_host(raw)
            self.assertTrue(h.is_valid, raw)
            self.assertTrue(h.is_local_domain, raw)

    def test_extract_root_domain_multi_level_public_suffixes(self) -> None:
        cases = {
            "api.bilibili.com": "bilibili.com",
            "a.b.taobao.com.cn": "taobao.com.cn",
            "www.tsinghua.edu.cn": "tsinghua.edu.cn",
            "portal.sh.cn": "portal.sh.cn",
            "a.b.gov.gd.cn": "gov.gd.cn",
            "news.bbc.co.uk": "bbc.co.uk",
            "www.yahoo.co.jp": "yahoo.co.jp",
            "static.example.com.hk": "example.com.hk",
            "cdn.example.com.tw": "example.com.tw",
        }
        for host, expected in cases.items():
            self.assertEqual(extract_root_domain(host), expected, host)

    def test_iter_domain_suffixes(self) -> None:
        self.assertEqual(
            list(iter_domain_suffixes("a.b.c.example.com")),
            ["a.b.c.example.com", "b.c.example.com", "c.example.com", "example.com"],
        )

    def test_shared_multi_tenant_detection(self) -> None:
        self.assertEqual(is_shared_multi_tenant_domain("foo.github.io"), "github.io")
        self.assertEqual(is_shared_multi_tenant_domain("oss-cn-hangzhou.aliyuncs.com"), "aliyuncs.com")
        self.assertIsNone(is_shared_multi_tenant_domain("api.bilibili.com"))

    def test_normalize_process_name(self) -> None:
        self.assertEqual(
            normalize_process_name("/Applications/WeChat.app/Contents/MacOS/WeChat"),
            "wechat",
        )
        self.assertEqual(normalize_process_name("Feishu Helper (Renderer)"), "feishu")
        self.assertEqual(normalize_process_name("Google Chrome Helper (GPU)"), "google chrome")
        self.assertEqual(normalize_process_name("NeteaseMusic.app"), "neteasemusic")


if __name__ == "__main__":
    unittest.main()
