# SurgeLens

**哪些请求命中了 Surge 的 `FINAL` 规则，走了代理，却值得尝试直连？**

SurgeLens 是一个面向 [Surge Mac](https://nssurge.com/) 的 Rust 命令行工具。它读取实际请求，按完整域名汇总流量，结合 DNS、GeoIP 和 ASN 给出可复核的建议。它只读 Surge，是否添加规则由你决定。

| 完整域名 | 请求 | 流量 | 国内 DNS / 海外 DNS | 评分 | 判断 |
| --- | ---: | ---: | --- | ---: | --- |
| `video.example.com` | 18 | 86.2 MB | CN / CN | 95 | 🟢 建议直连 |
| `static.example.org` | 7 | 12.4 MB | CN / US | — | 🟡 待复核 |
| `api.example.net` | 3 | 640.0 KB | US / US | 0 | 🔵 保持代理 |

这是简化的示例报告。只有第一行达到阈值，SurgeLens 会建议一条精确匹配规则，保留同一网站其他子域的原有策略。

```ini
DOMAIN,video.example.com,DIRECT
```

> [!IMPORTANT]
> **旧版用户请注意**
>
> 当前版本提供 `audit` 和 `mark` 两个命令。原 Lean / Full 订阅已停止维护，`main/rules/` 下的旧链接不再可用。如果你的 Surge 配置还引用了这些链接，请先替换订阅。[旧版规则快照](https://github.com/tianguzhe/surge-lens/tree/fcd78caf722e228220f107b6491f868cc2deae0f/rules)仅供迁移时核对。

## 安装与第一次审计

启动 **Surge Mac 6.13.1 或更高版本**。从源码安装需要 [Rust 1.88+](https://rustup.rs/) 和 Xcode Command Line Tools。

```bash
cargo install --locked --git https://github.com/tianguzhe/surge-lens.git surgelens
surgelens audit --offline
```

如果手上已有 macOS 压缩包，解压后在该目录运行 `./surgelens audit --offline` 即可，无需安装 Rust。程序使用 Surge 自带的 `surge-cli`、macOS 的 SQLite 和 `/usr/bin/curl`。

### 选择检查范围

| 命令 | 读取本地记录 | 下载或更新 IP 库 | 向外部 DNS 发送候选域名 |
| --- | :---: | :---: | :---: |
| `surgelens audit --offline` | ✓ | — | — |
| `surgelens audit` | ✓ | 按需 | — |
| `surgelens audit --probe` | ✓ | 按需 | 默认最多 10 个域名 |

首次运行 `audit` 或 `audit --probe` 时会按需下载约 **94 MiB** 的 IP 数据。`--offline` 不下载文件，缺失信息由 Surge 本地 GeoIP 补充。

> [!NOTE]
> 看到「未查询」通常意味着本机没有可用的解析缓存。只有显式使用 `--probe` 才会把候选主机名发送给阿里 DNS（失败时尝试 DNSPod）和 Google Public DNS。两边都能看到查询的域名。

```bash
# 只对排名靠前的 3 个候选域名发起新查询
surgelens audit --probe --top 3

# 导出完整 Markdown 报告，含两家解析器各自的 IP 和 CNAME
surgelens audit --probe --top 3 > audit.md

# 关闭终端颜色
NO_COLOR=1 surgelens audit --offline
```

`--top` 限制新查询的域名数，已有缓存的结果仍会显示。`--top 0` 关闭主动解析，仍允许更新 IP 库。终端表格会根据窗口宽度隐藏次要列。报告包含访问域名，分享前请检查。

## 怎样判断是否值得直连

1. **筛选真实请求。** 读取 Surge 的活跃与最近请求，保留命中 `FINAL` 且走代理的记录。跨列表去重后按完整域名聚合，按请求次数降序核验，同次数时优先检查流量大的域名。缓冲区容量有限，活跃连接的字节数仍会增长，结果仅代表本次采样。
2. **核对两家 DNS。** 并行查询国内和海外解析器，每家分别查询 A 和 AAAA。允许其中一个地址族没有记录，但两次查询都要成功。程序检查 CNAME 链和所有公网 IP。两个解析器返回不同 IP 很常见，服务商所在地也不能保证查询的实际出口。
3. **核实地区与网络。** 用 IPLocate 国家库判断 IP 所在地区，用 ASN 库识别所属网络。大陆候选还需由 Surge 本地 GeoIP 复核。已有的 Surge 公网缓存也参与判断。

当结果同时包含大陆和境外节点、命中全球 CDN 或受保护的 CNAME、查询不完整，或本地数据相互冲突时，SurgeLens 会暂缓推荐直连。

| 评分依据 | 分值 |
| --- | ---: |
| 所有公网 IP 均有地区信息且均为 CN | 60 |
| 两家 DNS 均返回大陆节点 | +10 |
| 所有 ASN 均在内置大陆网络名单中 | +15 |
| 双源查询中出现已知国内 CDN 的 CNAME | +10 |
| 两次独立的双源核验都指向大陆，间隔 1 小时至 7 天 | +15 |

**满分 100，只有双源核验完整且达到 85 分，才会建议直连。** 一小时内复用缓存，重复读取不加分。分数用于排列候选优先级，无法证明网站归属或直连速度。请核对业务需求和实际可用性，再手动添加规则。

## 让已处理的域名不再出现

```bash
surgelens mark api.example.net keep-proxy --note "需要固定出口"
surgelens mark --list
surgelens mark api.example.net --remove
```

`keep-proxy` 表示保留代理，`added-direct` 表示已添加直连，`ignore` 表示忽略。三种标记都会跳过该域名和子域。只想跳过一个服务时，请标记完整主机名。

受保护的跨境或海外服务、解析器本身、局域网名称和 IP 字面量也会跳过外部查询。Surge 的本地覆盖规则、内网地址和 Fake IP 同样阻止外发。

## 数据与隐私

| 本地数据 | 默认位置 | 自定义路径 |
| --- | --- | --- |
| 人工标记 | `~/Library/Application Support/SurgeLens/marks.db` | `--db` |
| DNS 探测缓存 | `~/Library/Caches/SurgeLens/probe_cache.db` | `--probe-cache` |
| 国家库、ASN 库 | `~/Library/Caches/SurgeLens/*.mmdb` | `--mmdb-dir` |

标记和缓存按 macOS 用户保存，切换目录仍然生效。旧版用户如需沿用原有标记，请在 `audit` 和 `mark` 时使用 `--db /旧目录/data/surgelens.db`。过期缓存不再用于评分，记录可能仍保存在磁盘上。

`ip-to-country.mmdb` 和 `ip-to-asn.mmdb` 从 [IPLocate 官方仓库](https://github.com/iplocate/ip-address-databases) 下载，独立于程序分发。每份库满 7 天后在下次审计时检查更新，未变化时跳过下载。新文件经过 SHA-256、数据库类型及字段校验后原子替换，失败时保留旧库。查询在本机完成，下载请求不包含待查 IP 或访问域名。

IP 数据由 [IPLocate.io](https://www.iplocate.io) 提供，原始数据库使用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。

## 开发与打包

```bash
git clone https://github.com/tianguzhe/surge-lens.git
cd surge-lens
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 可选，使用已下载的两份 MMDB 验证更新与失败回退
SURGELENS_TEST_MMDB="$HOME/Library/Caches/SurgeLens" cargo test --locked --release -- --include-ignored

bash build-macos.sh
./dist/surgelens audit --offline
```

打包脚本默认构建本机架构，也可传入 `arm64` 或 `x86_64`。跨架构编译需先安装相应的 Rust Apple Darwin target。`dist/` 中会生成可执行文件、压缩包和 SHA-256 校验文件。程序使用本地临时签名，未进行 Developer ID 签名或 Apple 公证。静态名单位于 [src/lists](src/lists)，修改后需重新编译。
