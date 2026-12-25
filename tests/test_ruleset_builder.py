"""Unit tests for the unified Surge ruleset builder (dedup, de-pollution, overrides, fail-safe)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from surgelens.ruleset_builder import (
    build_all_rulesets,
    compile_tier_rules,
    fetch_url_text,
    render_build_summary_markdown,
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
                "https://mock/lean.list": (
                    "DOMAIN-SUFFIX,bilibili.com\nDOMAIN-SUFFIX,api.bilibili.com\n"
                    "DOMAIN-SUFFIX,apple.com\nDOMAIN-SUFFIX,drop-me.com"
                ),
                "https://mock/full.list": "server=/taobao.com/114.114.114.114\ndouyin.com\ngithub.com",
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


class TestFetchRetry(unittest.TestCase):
    URL = "https://example.com/a.list"

    def _unavailable(self) -> HTTPError:
        return HTTPError(self.URL, 503, "Service Unavailable", None, None)

    def test_recovers_from_repeated_503_with_exponential_backoff(self) -> None:
        responses = [self._unavailable() for _ in range(4)] + [io.BytesIO(b"qq.com")]
        with (
            patch("surgelens.ruleset_builder.urllib.request.urlopen", side_effect=responses),
            patch("surgelens.ruleset_builder.time.sleep") as sleep,
        ):
            self.assertEqual(fetch_url_text(self.URL), "qq.com")
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 4, 8, 16])

    def test_gives_up_after_bounded_attempts(self) -> None:
        with (
            patch(
                "surgelens.ruleset_builder.urllib.request.urlopen",
                side_effect=[self._unavailable() for _ in range(5)],
            ) as urlopen,
            patch("surgelens.ruleset_builder.time.sleep") as sleep,
            self.assertRaises(HTTPError),
        ):
            fetch_url_text(self.URL)
        self.assertEqual(urlopen.call_count, 5)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 4, 8, 16])

    def test_only_transient_failures_are_retried(self) -> None:
        errors = [
            TimeoutError("read timed out"),
            URLError(TimeoutError("connect timed out")),
            *(HTTPError(self.URL, code, "transient", None, None) for code in (429, 500, 599)),
        ]
        for error in errors:
            with (
                self.subTest(error=error),
                patch("urllib.request.urlopen", side_effect=[error, io.BytesIO(b"qq.com")]) as urlopen,
                patch("surgelens.ruleset_builder.time.sleep") as sleep,
            ):
                self.assertEqual(fetch_url_text(self.URL), "qq.com")
                self.assertEqual(urlopen.call_count, 2)
                sleep.assert_called_once_with(2)

    def test_permanent_failures_propagate_without_sleep(self) -> None:
        errors = [
            *(HTTPError(self.URL, code, "permanent", None, None) for code in (400, 403, 404, 600)),
            URLError("unknown host"),
            ValueError("invalid response"),
        ]
        for error in errors:
            with (
                self.subTest(error=error),
                patch("urllib.request.urlopen", side_effect=error) as urlopen,
                patch("surgelens.ruleset_builder.time.sleep") as sleep,
            ):
                with self.assertRaises(type(error)) as caught:
                    fetch_url_text(self.URL)
                self.assertIs(caught.exception, error)
                urlopen.assert_called_once()
                sleep.assert_not_called()


class TestSummaryLinks(unittest.TestCase):
    def _summary(self) -> str:
        res = compile_tier_rules(
            tier="lean",
            upstream_suffixes={"qq.com"},
            upstream_exacts=set(),
            custom_direct_suffixes=set(),
            custom_direct_exacts=set(),
            custom_exclude_suffixes=set(),
            custom_exclude_exacts=set(),
        )
        return render_build_summary_markdown([res], custom_direct_count=0, custom_exclude_count=0)

    def test_subscription_link_uses_real_repository(self) -> None:
        path = "/main/rules/CN_Direct_Lean_DomainSet.list"
        with patch.dict(os.environ):
            os.environ.pop("GITHUB_REPOSITORY", None)
            self.assertIn("githubusercontent.com/tianguzhe/surge-lens" + path, self._summary())
            os.environ["GITHUB_REPOSITORY"] = "someone/fork"
            self.assertIn("githubusercontent.com/someone/fork" + path, self._summary())


if __name__ == "__main__":
    unittest.main()
