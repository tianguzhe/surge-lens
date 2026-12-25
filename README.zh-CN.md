# SurgeLens

[English](README.md) | **简体中文**

一个面向 [Surge Mac](https://nssurge.com) 的分流审计工具。它检查落入 `FINAL` 兜底规则的流量，找出本该直连却走了代理的国内网站，并统计哪些规则真正在用。

SurgeLens 只读取 Surge 的数据，不会修改你的配置。所有规则建议都由你确认后自行粘贴。

## 功能

- **找出漏网的国内站**：用 11 万余条离线国内域名比对 `FINAL` 域名，并给出规则建议。
- **统计规则命中**：记录每条规则的命中次数，积累至少 7 天样本后列出零命中的规则。
- **跟踪匹配速度**：记录 Surge 自带的规则匹配测速结果，方便前后对比。
- **发现异常请求**：列出失败和超时最多的域名与 App。
- **生成报告**：支持 Markdown，也可以另外导出单文件 HTML 页面。
- **现成的规则集**：去重后的国内直连列表，每日自动重建。

审计默认离线运行，不发起 DNS 查询。只有加上 `--probe-cn` 才会主动探测。

## 环境要求

- macOS，并且正在运行 Surge Mac 6.13.1 或更高版本
- Python 3.12 或更高版本
- [uv](https://docs.astral.sh/uv/)

运行时不依赖任何第三方库。

## 快速开始

```bash
git clone https://github.com/tianguzhe/surge-lens.git
cd surge-lens

# 下载离线国内域名库（首次必做，以后想更新时再运行）
uv run surgelens update-db

# 采集 Surge 今天的流量
uv run surgelens snapshot

# 生成 reports/latest.md 和 reports/latest.html
uv run surgelens report --days 1 --out reports/latest.md --html
open reports/latest.html
```

## 采集数据

| | `snapshot` | `watch` |
| :--- | :--- | :--- |
| 运行方式 | 运行一次就退出 | 持续运行，按 `Ctrl+C` 停止 |
| 覆盖的流量 | Surge 在该时段内记录的全部流量 | 仅限运行期间的请求 |
| 域名精度 | 由 Surge 汇总，很多只到根域名 | 完整主机名 |
| App 归属 | 按流量比例估算 | 逐个请求记录 |
| 适合 | 找漏网的国内站 | 清理规则、排查连接失败 |

大多数情况下，每天运行一次 `snapshot` 就够了。两者可以同时使用，报告不会重复计算同一天的流量。不要同时运行多个 `watch`，否则计数会累加。

## 命令

| 命令 | 用途 |
| :--- | :--- |
| `snapshot` | 采集 Surge 的流量统计和规则命中 |
| `watch` | 实时记录请求 |
| `report` | 生成审计报告 |
| `mark` | 标记你对某个域名的决定 |
| `classify` | 直接判断域名类别 |
| `update-db` | 更新离线国内域名库 |
| `build-rules` | 构建合并后的规则集 |

运行 `uv run surgelens <命令> --help` 可查看全部选项。常用示例：

```bash
# 审计本月至今的流量，--days 需要覆盖到 1 日
uv run surgelens snapshot --period this-month
uv run surgelens report --days 31

# 让某个域名继续走代理，以后的报告不再列出
uv run surgelens mark example.com keep-proxy

# 判断某个域名
uv run surgelens classify bilibili.com

# 读取另一台设备上的 Surge（密码从标准输入读取）
uv run surgelens snapshot --remote <host:port> --password-stdin
```

## 看懂报告

| 标签 | 含义 |
| :--- | :--- |
| `CONFIRMED_CN` | 匹配到离线国内域名库，会给出规则建议 |
| `PROBED_CN` | 主动探测发现服务器在中国大陆，需先复核 |
| `LIKELY_CN` | 只有 App、域名特征等间接线索，需先复核 |
| `GREY_ZONE` | 跨境服务或全球 CDN，不给出规则建议 |
| `OVERSEAS` | 海外网站 |
| `UNKNOWN` | 证据不足 |

建议的后缀规则不会覆盖你标记为 `keep-proxy` 的域名。

## 国内直连规则集

GitHub Actions 每天北京时间 04:00 重建以下列表，有变化时自动提交。

| 版本 | 内容 | DOMAIN-SET | RULE-SET |
| :--- | :--- | :--- | :--- |
| **Lean** | 常用国内服务，不到 1,000 条 | [链接](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_DomainSet.list) | [链接](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_RuleSet.list) |
| **Full** | 覆盖更广，11 万余条 | [链接](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Full_DomainSet.list) | [链接](https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Full_RuleSet.list) |

任选一个，加到 `[Rule]` 段中 `FINAL` 的上方：

```ini
DOMAIN-SET,https://raw.githubusercontent.com/tianguzhe/surge-lens/main/rules/CN_Direct_Lean_DomainSet.list,DIRECT
```

想自定义列表，可以 fork 本仓库，再修改 [`custom_direct.txt`](rules/custom_direct.txt) 或 [`custom_exclude.txt`](rules/custom_exclude.txt)，其中排除规则优先。当前条数和来源见[构建摘要](rules/BUILD_SUMMARY.md)。

## 数据与隐私

采集的数据保存在本机的 `data/`，报告保存在 `reports/`。审计数据库和报告不会提交到 Git。它们包含你访问过的域名和使用的 App，分享前请先检查。

SurgeLens 自身只会在使用 `update-db`、`build-rules`、`--probe-cn` 和 `--remote` 时联网。

## 已知限制

- Surge 保留的最近请求数量有限，流量突增时 `watch` 可能漏记。`unresolved` 表示有多少请求没能查到规则。
- Surge 会不定期清空规则计数，两次采样之间的命中可能丢失，删除规则前请先核对。
- 切换 Surge 配置后，命中次数可能被低估。

## 开发

```bash
uv run python -m unittest discover -s tests
```

设计文档见 [`plan.md`](plan.md)。

## 致谢

- 规则来源：[SukkaW](https://ruleset.skk.moe)、[ConnersHua/RuleGo](https://github.com/ConnersHua/RuleGo)、[felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list)、[blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)
- [Public Suffix List](https://publicsuffix.org)，以 MPL 2.0 许可分发

SurgeLens 是独立项目，与 Surge 官方无关。
