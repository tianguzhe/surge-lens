"""Unit tests for the unified Surge ruleset builder (dedup, de-pollution, overrides, fail-safe)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from surgelens.ruleset_builder import (
    build_all_rulesets,
    compile_tier_rules,
    render_surge_domain_set,
    render_surge_rule_set,
)


class TestRulesetBuilder(unittest.TestCase):
    def test_compile_dedups_prunes_strips_pollution_and_preserves_custom_direct(self) -> None:
        res = compile_tier_rules(
            tier="lean",
            upstream_suffixes={
                "bilibili.com",
                "api.bilibili.com",  # redundant subdomain -> pruned
                "live.bilibili.com",  # redundant subdomain -> pruned
                "apple.com",  # grey-zone pollution -> stripped
                "openai.com",  # hard overseas pollution -> stripped
                "aliyuncs.com",  # multi-region cloud root -> stripped
                "icloud.com.cn",  # explicit CN allowlist -> preserved!
                "noisy-direct.com",  # excluded by user custom_exclude -> stripped
            },
            upstream_exacts={
                "static.bilibili.com",  # covered by bilibili.com -> pruned
                "exact-only.cn-app.io",
            },
            custom_direct_suffixes={"moonvy.com"},
            custom_direct_exacts={"my-bucket.oss-cn-hangzhou.aliyuncs.com"},
            custom_exclude_suffixes={"noisy-direct.com"},
            custom_exclude_exacts=set(),
        )

        self.assertIn("bilibili.com", res.suffixes)
        self.assertIn("moonvy.com", res.suffixes)
        self.assertIn("icloud.com.cn", res.suffixes)
        self.assertIn("exact-only.cn-app.io", res.exacts)
        # User custom_direct overrides built-in multi-region cloud exclusion!
        self.assertIn("my-bucket.oss-cn-hangzhou.aliyuncs.com", res.exacts)

        # Redundant subdomains pruned
        self.assertNotIn("api.bilibili.com", res.suffixes)
        self.assertNotIn("live.bilibili.com", res.suffixes)
        self.assertNotIn("static.bilibili.com", res.exacts)

        # Pollution & user excludes stripped
        self.assertNotIn("apple.com", res.suffixes)
        self.assertNotIn("openai.com", res.suffixes)
        self.assertNotIn("aliyuncs.com", res.suffixes)
        self.assertNotIn("noisy-direct.com", res.suffixes)

        # Render formats
        domain_set = render_surge_domain_set(res)
        self.assertIn("\n.moonvy.com\n", domain_set)
        self.assertIn("\n.bilibili.com\n", domain_set)
        self.assertIn("\nmy-bucket.oss-cn-hangzhou.aliyuncs.com\n", domain_set)

        rule_set = render_surge_rule_set(res)
        self.assertIn("DOMAIN-SUFFIX,moonvy.com", rule_set)
        self.assertIn("DOMAIN,my-bucket.oss-cn-hangzhou.aliyuncs.com", rule_set)

    def test_build_all_rulesets_end_to_end_and_failsafe_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources_json = root / "sources.json"
            sources_json.write_text(
                json.dumps(
                    {
                        "lean": [{"name": "src-lean", "url": "https://mock/lean.list"}],
                        "full_extra": [{"name": "src-full", "url": "https://mock/full.list"}],
                    }
                ),
                encoding="utf-8",
            )
            custom_direct = root / "custom_direct.txt"
            custom_direct.write_text("moonvy.com\n", encoding="utf-8")
            custom_exclude = root / "custom_exclude.txt"
            custom_exclude.write_text("drop-me.com\n", encoding="utf-8")

            fake_fetcher = {
                "https://mock/lean.list": "\n".join(
                    [
                        "DOMAIN-SUFFIX,bilibili.com",
                        "DOMAIN-SUFFIX,api.bilibili.com",
                        "DOMAIN-SUFFIX,apple.com",
                        "DOMAIN-SUFFIX,drop-me.com",
                    ]
                ),
                "https://mock/full.list": "\n".join(
                    [
                        "server=/taobao.com/114.114.114.114",
                        "douyin.com",
                        "github.com",
                    ]
                ),
            }

            out_dir = root / "out"
            results = build_all_rulesets(
                sources_path=sources_json,
                custom_direct_path=custom_direct,
                custom_exclude_path=custom_exclude,
                out_dir=out_dir,
                min_lean_entries=1,
                min_full_entries=1,
                fetcher=fake_fetcher,
            )
            self.assertEqual(len(results), 2)
            lean_ds = (out_dir / "CN_Direct_Lean_DomainSet.list").read_text(encoding="utf-8")
            full_ds = (out_dir / "CN_Direct_Full_DomainSet.list").read_text(encoding="utf-8")
            summary = (out_dir / "BUILD_SUMMARY.md").read_text(encoding="utf-8")

            self.assertIn(".moonvy.com", lean_ds)
            self.assertIn(".bilibili.com", lean_ds)
            self.assertNotIn("apple.com", lean_ds)
            self.assertNotIn("drop-me.com", lean_ds)

            self.assertIn(".taobao.com", full_ds)
            self.assertIn(".douyin.com", full_ds)
            self.assertNotIn("github.com", full_ds)
            self.assertIn("构建摘要", summary)

            # Fail-safe abort when safety floor not met
            with self.assertRaises(RuntimeError):
                build_all_rulesets(
                    sources_path=sources_json,
                    custom_direct_path=custom_direct,
                    custom_exclude_path=custom_exclude,
                    out_dir=out_dir,
                    min_lean_entries=999,
                    min_full_entries=999,
                    fetcher=fake_fetcher,
                )


if __name__ == "__main__":
    unittest.main()
