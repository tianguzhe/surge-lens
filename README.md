# SurgeLens

面向 Surge Mac 的分流审计工具。检查实际命中 `FINAL` 且走代理的最近请求，结合两家 DNS、IPLocate 和 Surge 本地 GeoIP，列出值得尝试直连的完整域名。只读 Surge，不会替你改动规则。

## 快速开始

启动 Surge Mac 6.13.1 或更高版本。解压对应架构的 macOS 包，在解压目录运行以下命令。也可在源码目录执行 `bash build-macos.sh`，然后运行 `./dist/surgelens`。

```bash
./surgelens audit                     # 按需维护 IP 库，不主动解析候选域名
./surgelens audit --offline           # 完全离线，跳过数据库下载和更新
./surgelens audit --probe --top 10    # 允许双 DNS 核验，最多查询 10 个域名
./surgelens audit --offline > audit.md
```

终端显示自适应彩色表格。`NO_COLOR=1` 可关闭颜色，重定向和管道输出完整 Markdown。报告包含访问过的域名和查询结果，分享前请检查。

## 分流判断

从 Surge 的活跃与最近请求缓冲区读取实际命中规则和最终策略，跨列表去重，按完整域名统计请求及流量。缓冲区容量有限，活跃连接的字节仍会增长，这些数字不能代表全天流量。

**只有 `--probe` 会将候选域名发给外部 DNS**。阿里 DNS（失败时尝试 DNSPod）与 Google Public DNS 并行查询，每家分别查 A 和 AAAA。默认按请求次数、流量排序，最多核验 10 个域名。`--top 0` 禁止主动解析，仍允许维护 IP 库。解析器可以看到主机名，其所属地区不保证实际的解析出口。

- 已标记域名及子域、受保护的海外或跨境服务、解析器本身、局域网名称和 IP 字面量均跳过外部查询。Surge 的本地覆盖、内网地址和 Fake IP 同样阻止外发。
- 公网缓存仍可补查。两家 DNS 的 A、AAAA 查询都必须成功，允许其中一个地址族无记录。核对返回的域名、CNAME 链与公网 IP。两侧 IP 可以不同。
- 双源结果一小时内复用，重复读取不会多加分。单源结果只供参考。国家归属混合、全球 CDN、受保护的 CNAME、查询不完整或本地证据冲突均不生成直连规则。

| 证据 | 分数 |
| --- | ---: |
| 所有公网 IP 均有地区信息且均为 CN | 60 |
| 国内与海外 DNS 都返回大陆节点 | +10 |
| 全部 ASN 在内置大陆网络列表中 | +15 |
| 双源查询中出现已知国内 CDN 的 CNAME | +10 |
| 两次独立的双源核验均为大陆，间隔 1 小时至 7 天 | +15 |

上限 100 分。仅完整双源核验达到 85 分时输出 `DOMAIN,host,DIRECT`，不放宽到父域。分数用于排序，无法证明站点归属或直连速度。

## 标记与本地数据

```bash
./surgelens mark example.com keep-proxy --note "保留代理"
./surgelens mark --list
./surgelens mark example.com --remove
```

`keep-proxy`、`added-direct` 和 `ignore` 表示不同的人工决定，都会让审计跳过该域名和子域。标记和探测结果按当前 macOS 用户保存，换目录运行仍然生效。

| 文件 | 默认路径 | 自定义路径 |
| --- | --- | --- |
| 人工标记 | `~/Library/Application Support/SurgeLens/marks.db` | `--db` |
| DNS 探测结果 | `~/Library/Caches/SurgeLens/probe_cache.db` | `--probe-cache` |
| 国家库、ASN 库 | `~/Library/Caches/SurgeLens/*.mmdb` | `--mmdb-dir` |

旧版使用当前目录下的 `data/`。如有旧标记，请在首次使用 `--probe` 前通过 `--db /旧目录/data/surgelens.db` 指定原文件，或将关闭后的有效标记库迁到默认位置。缓存过期后不再用于评分，记录可能仍保存在本机。

## IP 数据

首次执行 `audit` 按需从 [IPLocate 官方仓库](https://github.com/iplocate/ip-address-databases) 下载 `ip-to-country.mmdb` 和 `ip-to-asn.mmdb`，合计约 94 MiB。每份文件独立计时，满 7 天后在下次审计时用 ETag 检查更新。下载不携带待查 IP 或访问域名。新文件校验 SHA-256、库类型和字段后原子替换，失败时保留旧文件。两份库均在本地读取，不随程序分发。

用国家库判断 IP 所在地区，用 ASN 库判断所属网络。大陆候选需由 Surge 本地 GeoIP 复核，复核失败或对大陆归属有分歧时不建议直连。缺失字段由 Surge 补充。程序使用 macOS 自带的 SQLite 和 `/usr/bin/curl`，并调用 Surge 自带的 `surge-cli`。

IP 数据由 [IPLocate.io](https://www.iplocate.io) 提供，原始数据库按 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授权。

## 开发与打包

使用 Rust 1.88+ 和 Xcode Command Line Tools。在仓库根目录执行以下命令。

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# 使用已下载的两份 MMDB，在临时目录测试更新与失败回退
SURGELENS_TEST_MMDB="$HOME/Library/Caches/SurgeLens" cargo test --locked --release -- --include-ignored

bash build-macos.sh
```

打包脚本也可指定 `arm64` 或 `x86_64`，交叉编译需安装相应的 Apple Darwin target。`dist/` 中生成压缩包与 SHA-256 校验文件。包内只有本地临时签名的可执行文件，未做 Developer ID 签名或 Apple 公证。静态名单位于 `src/lists/`，修改后需重新编译。
