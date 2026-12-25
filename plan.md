# SurgeLens 开发计划

> 面向 Surge Mac (6.13.1+) 的轻量分流审计与规则优化工具：自动发现落入 `FINAL` 的漏网国内站，量化规则命中率与匹配性能，辅助精简与调优配置。

---

## 1. 目标与硬性边界

### 核心目标
1. **自动发现漏网国内站**：精准识别落入 `FINAL` 兜底规则的域名，区分“漏网国内站 / 国内 CDN”、“跨国灰区站”和“正常海外代理站”，输出可直接参考的 `DOMAIN-SUFFIX` 规则建议。
2. **量化规则命中率与性能**：持续汇总每条规则的真实命中次数与规则集匹配延迟（`average-ns`），找出高频热规则（可前置）与长期 0 命中的僵尸规则（可评估清理）。

### 硬性设计原则（Guardrails）
- **零侵入 Surge**：只通过 Surge 官方 `/Applications/Surge.app/Contents/Applications/surge-cli --raw` 只读采集，不改动 Surge 二进制，**绝不自动修改 `surge.conf`**（所有规则建议仅供人工确认后粘贴）。
- **零 DNS 泄露**：日常采集与默认报告 **100% 离线运行**，绝不在后台对 `FINAL` 或未知域名触发本地 DNS 查询。
- **零外部依赖**：纯 Python 3 标准库（`sqlite3` / `json` / `subprocess` / `urllib` / `argparse`），不引入第三方包或常驻重型服务。
- **跨端可扩展**：命令封装层原生透传 `--remote host:port` 与 `--password-stdin`，后续可直接用于审计手机端 Surge iOS。

---

## 2. 数据来源（基于 Surge 6.13.1 原生 CLI）

| Surge CLI 命令 | 用途 | 触发 DNS？ |
| :--- | :--- | :--- |
| `surge-cli --raw dump traffic-stat-records today\|this-month` | 获取按 `host × policy × interface` 聚合的请求数与上下行流量 | 否 |
| `surge-cli --raw rule match <host> 443` | 纯离线模拟规则匹配，识别该域名是否落入 `FINAL`；流量统计不含端口，已知时间服务器改用 123 端口模拟 | 否 |
| `surge-cli --raw dump rule-usage` | 获取各条规则的命中计数（只累计到 Surge 上次收集为止，会定期清空） | 否 |
| `surge-cli --raw benchmark rule-matching` | 测试当前完整规则集的最坏路径匹配平均耗时（纳秒） | 否 |
| `surge-cli --raw watch request` | 订阅新建请求，6.13.1 的创建事件通常尚无匹配规则 | 否 |
| `surge-cli --raw dump request` | 批量回查活跃和最近请求，补齐已订阅请求的实际规则、策略、状态与流量 | 否 |
| `surge-cli --raw dump profile` / `status` | 获取当前生效配置名、规则清单与引擎运行时间（用于检测引擎重启） | 否 |
| `surge-cli --raw dns lookup` + `geoip` | **仅在用户显式指定 `--probe-cn` 时**对少量人工待核验候选执行 | 仅手动按需 |

> **说明**：Surge 6.13.1 的原生 JS `Plugin` 系统目前仅支持 `ap-controller` 类型，不提供流量/规则事件钩子；因此采用官方 `surge-cli --raw` 是当前最稳定、准确且无版本偏移风险的接入方式。

---

## 3. “漏网国内站”四层分类器设计

针对“国内能访问、国外也能访问”的站点（如 B 站、小红书、抖音、网易云等），不以“海外能否连通”作为判断依据，而是按以下四层信号由强到弱分级标注：

### L1：离线全量国内域名真值库（零网络、零泄露，覆盖约 95%）
- 工具本地单独维护一份参考域名库（`data/cn_domains.txt`，默认来源 `ChinaMax_Domain.list` 约 11 万条纯域名，支持手工 `update-db` 刷新，**不加载进 Surge 内存**）。
- 报告阶段将 `FINAL` 域名及根域（eTLD+1）与本地后缀树/集合做内存比对：
  - 命中 → 标注为 **`CONFIRMED_CN`**（高置信漏网国内站，优先推荐加入直连）。

### L2：进程画像 + 国内云/CDN 静态特征（零网络、零泄露）
- **进程画像**（`watch` 模式可用）：若陌生域名主要由已知国产桌面应用发起（如 `WeChat`、`Feishu`、`NeteaseMusic`、`QQ`、`Bilibili`、`UURemoteServer` 等，可通过 `ClassifierConfig` 扩展，CLI 暂无入口），提升国内置信度。
- **后缀与云特征**：`.cn` / `.com.cn` 以及国内主流云/CDN 特征后缀（如阿里云、腾讯云、火山引擎、网宿、华为云、B 站视频 CDN 等）。
- 命中 → 标注为 **`LIKELY_CN`**（疑似国内站 / 国内 App 配套 CDN）。

### L3：跨国灰区保护名单（防误伤）
- 内置跨国灰区服务清单，可通过 `ClassifierConfig` 扩展（CLI 暂无入口）（Apple、Microsoft、GitHub、Steam、Cloudflare、Akamai、Fastly、Adobe 等）。
- 命中 → 标注为 **`GREY_ZONE`**，**不自动建议加入 `DIRECT`**，提示人工按个人体验决策。

### L4：显式按需 GeoIP 核验（默认关闭，绝不自动运行）
- 仅当用户手动执行 `report --probe-cn --top-probe N` 时，对未命中 L1–L3 且请求量靠前的少量候选域名，调用国内加密 DNS / `surge-cli dns lookup` + `surge-cli geoip`：
  - 解析 IP 全部归属 `CN` → **`PROBED_CN`**（ASN 属于国内运营商/云厂商时置信度更高）；
  - 国内外 IP 混合，或 CNAME 指向全球 CDN → **`GREY_ZONE`**；
  - 全部在海外 → **`OVERSEAS`**；没有可用 IP 时保留原判定。

---

## 4. 目录结构与本地存储设计

```text
SurgeLens/
├── plan.md                 # 本设计文档
├── src/surgelens/          # 源码（入口 cli.py，命令 `uv run surgelens`）
├── rules/                  # build-rules 的来源配置与产物（CI 每日更新）
├── data/
│   ├── surgelens.db        # 本地 SQLite 数据库（忽略同步到云盘/Git）
│   └── cn_domains.txt      # 离线全量国内域名参考库（用于 L1 离线比对）
└── reports/                # 可选导出的 Markdown / HTML 报告
```

### 规则安全与更新

- 分类器和构建器共用随包分发的 [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat)，包含 ICANN 与 PRIVATE 段。版本、来源和 MPL 2.0 许可说明见 `src/surgelens/cn_detector/public_suffix_list.dat` 文件头。更新此文件后需运行测试并重建规则。日常审计只读本地副本。
- Lean 和 Full 保留国内直连后缀 `com.cn`、`gov.cn`、`edu.cn`、`net.cn`、`org.cn`、`ac.cn`。该例外仅适用于规则集，仍尊重 `custom_exclude.txt`。其他公共后缀（如 `in.th`）及共享云平台根域不会整段直连。构建时被安全检查拒绝的自定义直连条目会显示警告，不计入新增数量。
- L1 和审计报告仍按注册域限制建议范围。仅有进程、地理位置等线索的主机按精确域名提供待复核建议。
- `rules/sources.json` 的 `format` 可选 `domain-set` 或 `auto`。Surge DOMAIN-SET 的裸主机表示精确匹配，前导点表示后缀。普通个人名单的裸域名仍表示后缀。对于常见的 `_Domain.list` 和 `_DomainSet.list` 文件名，未指定格式时按 DOMAIN-SET 读取。
- `build-rules` 在任一来源下载失败或低于该来源的 `min_entries` 时中止。默认 `update-db` 的两个公开源各需至少 90,000 条可解析记录，过滤后的结果也需至少 90,000 条。自定义源只要求非空。写入使用同目录临时文件和原子替换，失败保留旧库。
- 主动核验只读所选后端的域名缓存。`--no-probe-cache` 禁止读取和写入探测缓存。缺失部分公网 IP 的归属时不会给出全部国内或全部海外的结论。

### SQLite 表结构（按天聚合，避免体积膨胀）
1. **`runs`**：记录每次 `snapshot` / `watch` 会话元数据（时间、模式、profile 名、engine uptime、`benchmark_ns`）。
2. **`final_hits_daily`**：
   - 主键：`(date, device_key, hostname, policy, process, source)`
   - 字段：`root_domain`、`rule_text`、`request_count`、`up_bytes`、`down_bytes`、`fail_count`、`first_seen`、`last_seen`
   - 写入策略：`watch` 模式下在内存聚合，每 30 秒批量 `UPSERT` 一次，单月库体积控制在数 MB 内。
   - 监听期间通常每 2 秒回查一次待补齐的请求，每新增 64 条可提前回查，退出前再查。只匹配本次监听看到的引擎标识、请求 ID、开始时间和主机。已计入 FINAL 的请求只累加后续新增的字节和失败状态。近期缓冲区有限，突发流量、缺少 ID 或查询失败可能漏记。命令结束时 `unresolved` 表示未取得规则的请求数，`lookup_errors` 表示回查失败次数。
3. **`rule_usage_state` & `rule_usage_daily`**：
   - v3 按设备、配置和规则分别保存计数器，首次打开旧库时在事务内迁移。无法确定配置的旧记录只参与汇总。历史记录缺少逐规则采样证据时，等待新样本积累后再列出零命中规则。
   - Surge 的 `dump rule-usage` 在引擎重启或应用定期清空后会归零；
   - 存储上一次读取的 `(rule_key, last_counter, engine_uptime)`，按单调递增差值累计写入 `rule_usage_daily(date, rule_text, source_file, hit_delta)`：
     - 若 `current >= last`：`delta = current - last`
     - 若 `current < last`（发生重启/清零）：`delta = current`
   - 切换配置后，同一规则可能沿用设备计数，也可能恢复该配置自己的计数。未检测到引擎重启时，按这两种基线分别计算，采用较小的增量并归到当前配置。此保守估算可避免重复计算延续的计数器。若两个配置的计数完全独立且新读数已超过前一配置，可能低估。已检测到重启时使用新计数。
   - 两次采样之间被 Surge 清空的命中无法补回。仅当规则在同一设备和配置下有至少 7 天采样记录时，报告才会列出该零命中规则。
4. **`domain_decisions`**：
   - 记录用户人工标记过的域名状态：`ignore` / `keep_proxy` / `added_direct` + 备注与时间，后续报告自动过滤，避免反复刷屏；`keep_proxy` 域名仍参与冲突检测，建议规则不会用上级后缀覆盖它。
5. **`anomaly_events` 和 `anomaly_hits_daily`** 按请求日期、设备、引擎启动时间和请求 ID 去重，再汇总异常。缺少稳定 ID 时，最近请求缓冲区只能提供估计值。`watch` 退出时会等待正在写入的批次，写入失败时最多再尝试两次，仍未保存则以非零状态退出。
6. **`collection_times`** 保存每台设备相应周期的最近采集时间。并发快照以采集顺序为准，迟到的旧快照不能覆盖新数据，即使新结果为空。规则清单与计数器在同一事务中更新。

建表与旧库迁移集中在 `schema.py`，采集和监听在 `pipeline.py`，报告生成在 `reporting.py`。原有的 `surgelens.pipeline.generate_report` 等导入方式仍然可用。导出报告会检查输入与输出是否重名。指定 `--html --out reports/latest.html` 时，同目录还会生成 `latest.md`。

---

## 5. CLI 子命令规划

```bash
# 1. 零常驻模式：拉取今日/本月流量统计，离线反查 FINAL 域名 + 规则命中率 + 匹配耗时
uv run surgelens snapshot [--period today|this-month|last-month] [--top 300]

# 2. 可选轻量实时监听：订阅 watch request（含进程名与失败统计），并定时采样 rule-usage
uv run surgelens watch [--flush-interval 30] [--usage-interval 1800]

# 3. 更新本地离线国内域名参考库（不改动 Surge 配置）
uv run surgelens update-db

# 4. 生成分流体检与优化报告
uv run surgelens report [--days 14] [--min-hits 5] [--out reports/latest.md] [--html] [--probe-cn]

# 5. 标记已人工审核的域名，避免下次报告重复提醒
uv run surgelens mark <domain> <keep-proxy|added-direct|ignore>

# 6. 直接判定指定域名（默认离线）
uv run surgelens classify <domain>...

# 7. 合并上游列表，构建国内直连规则集（CI 每日运行）
uv run surgelens build-rules
```

月累计数据无法按天拆分，只有 `report --days` 覆盖到当月 1 日时才会计入。快照截止日之前及当日去重，之后的日数据另行累加。

### 报告输出内容（3 张核心表 + 建议片段）
1. **漏网国内站候选榜（`FINAL` 命中）**：按请求数/流量排序，显示根域、子域数、请求数、流量、常见进程、分级标签（`CONFIRMED_CN` / `LIKELY_CN` / `GREY_ZONE`）及原因。低于 `--min-hits` 的国内域名单独列出，其他低频域名不显示。
2. **规则命中率与性能体检**：
   - 当前 `benchmark rule-matching` 耗时（ns）及历史对比；
   - Top 15 高命中规则；
   - 统计窗口内 **0 命中的僵尸规则列表**（排除 `FINAL`，至少需要 7 天命中记录）。
3. **异常请求观察**：高频失败/超时域名与进程 Top 10（顺带发现失效订阅或失控后台探针）。
4. **可直接复制的规则建议块**：已确认的 `CONFIRMED_CN` 直接给出规则，待复核的以注释列出；只使用已确认的后缀范围，不会擅自放宽到整个根域，供人工审阅后手动粘贴到 `surge.conf`。

---

## 6. 分阶段实施路线

### Phase 1：MVP（零常驻闭环，立即可用）
- 实现 `surge-cli --raw` 通信适配层（实测确认 `traffic-stat-records`、`rule match`、`rule-usage`、`benchmark rule-matching` 的精确 JSON 字段结构）。
- 完成 SQLite Schema 初始化与跨重启单调差值累计逻辑。
- 实现 `update-db`、`snapshot`、`report`（Markdown 终端输出 + 文件导出），实现 L1 离线库匹配 + L3 灰区保护。

### Phase 2：实时采集与深度优化闭环
- 实现 `watch` 子命令（`watch request` 断线退避重连、30 秒内存批写、`SIGINT`/`SIGTERM` 优雅落盘、定时采样 `rule-usage`）。
- 补齐 L2 进程画像、`mark` 人工标记管理、失败/超时异常榜单。
- 补齐可选 L4 `--probe-cn` 显式单次核验开关。

### Phase 3：可视化与多端扩展（按需）
- `--html` 单文件静态报告（无外部 CDN 依赖，直接浏览器打开看图表与筛选）。
- 支持 `--remote` 参数采集手机 Surge iOS 并合并/分设备出报告。
- 可选配套半月一次的定时巡检提醒。

---

## 7. 验证与验收标准

1. **JSON 协议实测对齐**：在写解析逻辑前，先用只读命令核验本机 Surge 6.13.1 `surge-cli --raw` 各命令的真实返回字段，不猜测字段名。
2. **零 DNS 泄露验证**：运行 `snapshot` 与默认 `report` 前后对照 Surge 日志，确认全程 **0 条**新增 `SGDNSClient` 本地解析请求。
3. **离线单元测试**：覆盖后缀树/根域归并、跨重启 `rule-usage` 单调差值累计、`GREY_ZONE` 保护过滤、以及重复运行 `snapshot` 的幂等性。
4. **实机分类抽检**：在真实浏览数据上运行首轮 `snapshot` + `report`，验证典型国内站（如 B 站、淘宝等）与海外站（如 GitHub、OpenAI、browserleaks 等）分类准确无误伤。
