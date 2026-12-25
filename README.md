# SurgeLens

**English** | [简体中文](README.zh-CN.md)

A routing audit tool for [Surge Mac](https://nssurge.com). It inspects the traffic that falls through to your `FINAL` rule, finds China mainland sites that should have gone `DIRECT`, and shows which rules are actually being used.

SurgeLens only reads from Surge. It never edits your configuration: every suggestion is for you to review and paste yourself.

## Features

- **Missed China sites**: classifies `FINAL` domains against an offline list of 110,000+ China domains and suggests rules.
- **Rule usage**: counts hits per rule and lists rules with no hits once there are at least 7 days of samples.
- **Matching speed**: records Surge's own rule matching benchmark over time.
- **Failed requests**: shows the hosts and apps with the most failures and timeouts.
- **Reports**: Markdown, plus an optional self-contained HTML page. Report text is currently in Chinese.
- **Ready-made rulesets**: deduplicated China direct lists, rebuilt daily.

Audits run offline and make no DNS queries by default. Active probing happens only when you pass `--probe-cn`.

## Requirements

- macOS with Surge Mac 6.13.1 or later, running
- Python 3.12 or later
- [uv](https://docs.astral.sh/uv/)

There are no third-party runtime dependencies.

## Quick start

```bash
git clone https://github.com/tianguzhe/surge-lens.git
cd surge-lens

# Download the offline China domain list (first run, then whenever you want to refresh it)
uv run surgelens update-db

# Collect today's traffic from Surge
uv run surgelens snapshot

# Write reports/latest.md and reports/latest.html
uv run surgelens report --days 1 --out reports/latest.md --html
open reports/latest.html
```

## Collecting data

| | `snapshot` | `watch` |
| :--- | :--- | :--- |
| How it runs | Once, then exits | Keeps running until `Ctrl+C` |
| Traffic covered | Everything Surge has recorded for the period | Only requests made while it is running |
| Domain detail | As aggregated by Surge, often the root domain | Full hostname |
| App attribution | Estimated from traffic share | Per request |
| Best for | Finding missed China sites | Rule cleanup and failure diagnosis |

Running `snapshot` once a day is enough for most people. You can use both: reports do not count the same day's traffic twice. Do not run more than one `watch` at a time, because their counts add up.

## Commands

| Command | Purpose |
| :--- | :--- |
| `snapshot` | Collect Surge's traffic statistics and rule usage |
| `watch` | Record requests in real time |
| `report` | Generate the audit report |
| `mark` | Record your decision on a domain |
| `classify` | Classify domains directly |
| `update-db` | Refresh the offline China domain list |
| `build-rules` | Build the merged rulesets |

Run `uv run surgelens <command> --help` for all options. Some examples:

```bash
# Audit the month so far; --days must reach back to the 1st
uv run surgelens snapshot --period this-month
uv run surgelens report --days 31

# Keep a domain on the proxy and hide it from later reports
uv run surgelens mark example.com keep-proxy

# Classify a domain
uv run surgelens classify bilibili.com

# Read from another Surge instance (password is read from stdin)
uv run surgelens snapshot --remote <host:port> --password-stdin
```

## Reading the report

| Label | Meaning |
| :--- | :--- |
| `CONFIRMED_CN` | Matched the offline China list; a rule is suggested |
| `PROBED_CN` | Active probing found it hosted in mainland China; review first |
| `LIKELY_CN` | Only indirect signals, such as the app or domain name; review first |
| `GREY_ZONE` | Cross-border service or global CDN; no rule is suggested |
| `OVERSEAS` | Overseas site |
| `UNKNOWN` | Not enough evidence |

A suggested suffix never covers a domain you marked `keep-proxy`.

## China direct rulesets

GitHub Actions rebuilds these lists daily at 20:00 UTC and commits any changes.

| Version | Contents | DOMAIN-SET | RULE-SET |
| :--- | :--- | :--- | :--- |
| **Lean** | Common China services, under 1,000 entries | [Link](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_DomainSet.list) | [Link](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_RuleSet.list) |
| **Full** | Broad coverage, 110,000+ entries | [Link](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Full_DomainSet.list) | [Link](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Full_RuleSet.list) |

Pick one and add it to the `[Rule]` section above `FINAL`:

```ini
DOMAIN-SET,https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_DomainSet.list,DIRECT
```

To customise the lists, fork the repository and edit [`custom_direct.txt`](rules/custom_direct.txt) or [`custom_exclude.txt`](rules/custom_exclude.txt). Exclusions take priority. See the [build summary](rules/BUILD_SUMMARY.md) for current counts and sources.

## Data and privacy

Collected data stays in `data/` and reports in `reports/`. Your audit database and reports are ignored by Git. They contain your browsing domains and app names, so check them before sharing.

Network access by SurgeLens itself is limited to `update-db`, `build-rules`, `--probe-cn` and `--remote`.

## Limitations

- Surge keeps a limited buffer of recent requests, so `watch` can miss some during heavy bursts. The `unresolved` count shows how many could not be matched to a rule.
- Surge resets its rule counters from time to time. Hits between two samples can be lost, so check a rule before deleting it.
- After you switch Surge profiles, hit counts may be underestimated.

## Development

```bash
uv run python -m unittest discover -s tests
```

The design document is [`plan.md`](plan.md) (Chinese).

## Acknowledgements

- Rule sources: [SukkaW](https://ruleset.skk.moe), [ConnersHua/RuleGo](https://github.com/ConnersHua/RuleGo), [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) and [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)
- [Public Suffix List](https://publicsuffix.org), distributed under MPL 2.0

SurgeLens is an independent project and is not affiliated with Surge.
