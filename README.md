# SurgeLens

**哪些走了代理的 `FINAL` 请求值得尝试直连？**

SurgeLens 是 [Surge Mac](https://nssurge.com/) 的 Rust 命令行审计工具。它按完整域名统计近期流量，对照国内外 DNS 结果，生成供你核对的规则。**无需常驻，不会修改 Surge 配置。**

[快速开始](#快速开始) · [核验域名](#核验域名) · [处理结果](#处理结果) · [评分与数据](#评分与数据) · [旧版迁移](#旧版迁移) · [开发与打包](#开发与打包)

![SurgeLens 彩色终端示例。四个域名中，只有 video.example.com 获得直连建议。](https://cdn.jsdelivr.net/gh/tianguzhe/surge-lens@cb83acb7780159b80c50f91db6eae5ff072942ba/docs/terminal.png)

图中是模拟请求和已缓存的解析结果。两家 DNS 都把 `video.example.com` 解析到中国大陆，但 `api.example.com` 分别指向大陆和美国。建议只覆盖视频域名，保留 API 原有的分流策略。

## 快速开始

启动 **Surge Mac 6.13.1 或更高版本**。安装好 [Rust 1.88+](https://rustup.rs/) 和 Xcode Command Line Tools 后，在终端运行以下命令。

```bash
cargo install --locked --git https://github.com/tianguzhe/surge-lens.git surgelens
surgelens audit --offline
```

已有编译好的程序时，直接运行 `./surgelens audit --offline`，无需安装 Rust。程序依赖 Surge 自带的 `surge-cli` 和 macOS 自带的 SQLite、`curl`。

如果没有结果，先访问常用网站或打开 App，再运行一次。程序会对 Surge 的活跃请求和最近请求去重，只统计缓冲区内实际走代理的 `FINAL` 请求。活跃连接的字节数会继续增长。

## 核验域名

| 你想做什么 | 命令 | 联网范围 |
| --- | --- | --- |
| 先看本机已有记录 | `surgelens audit --offline` | 完全离线 |
| 补充本地 IP 归属信息 | `surgelens audit` | 按需下载或更新 IP 库 |
| 对照国内和海外 DNS | `surgelens audit --probe` | 维护 IP 库，并查询候选域名 |

> [!NOTE]
> 只有 `--probe` 会把候选主机名发送给外部解析器。阿里 DNS（失败时尝试 DNSPod）和 Google Public DNS 都能看到这些域名。

「未查询」通常表示缺少解析缓存。想先核验少量域名，可以把本次新增查询限制为 3 个。

```bash
surgelens audit --probe --top 3
```

`--top` 默认为 10。优先核验请求次数多的域名，次数相同时按流量排序。已有的双源缓存不占名额。`--top 0` 只关闭主动解析，仍允许更新 IP 库。

首次联网审计会按需下载约 **94 MiB** 的 IP 数据，下载请求不携带访问域名或待查 IP。想完全离线，请用 `--offline`。

## 处理结果

| 判断 | 下一步 |
| --- | --- |
| 建议直连 | 确认服务允许本地出口，将建议的 `DOMAIN` 规则加到 `FINAL` 前，再验证连接 |
| 待复核 | 检查两家 DNS 的 IP、CNAME 和归属差异，暂时保留当前策略 |
| 保持代理 | 沿用当前配置。若已确认需要代理，可用 `mark` 跳过后续检查 |
| 未查询 / 查询失败 | 查看原因。缺少缓存时可选择主动核验，查询失败时稍后重试 |

### 记住已处理的域名

```bash
surgelens mark api.example.com keep-proxy --note "需要固定出口"
surgelens mark --list
surgelens mark api.example.com --remove
```

`keep-proxy`、`added-direct`、`ignore` 分别表示保留代理、已添加直连和忽略。标记会让后续审计跳过该域名及其子域。只想跳过 API 时，请标记 `api.example.com`。

### 导出报告

终端会根据窗口宽度隐藏次要列。重定向到文件可保留全部字段和已有的双源 DNS 明细。报告含访问域名，分享前请检查。

```bash
surgelens audit --offline > audit.md
NO_COLOR=1 surgelens audit --offline
```

## 评分与数据

**只有两家 DNS 核验完整且达到 85 分（满分 100），才会给出直连建议。** 两边的 IP 可以不同。如果结果同时包含大陆和境外节点，或存在全球 CDN、受保护的 CNAME、归属缺失及本地数据冲突等情况，程序会提示复核。

<details>
<summary>为什么示例中的视频域名得到 95 分？</summary>

| 证据 | 分值 |
| --- | ---: |
| 所有公网 IP 都有地区信息且均为 CN | 60 |
| 两家 DNS 均返回大陆节点 | +10 |
| 所有 ASN 均在内置大陆网络名单中 | +15 |
| 双源查询命中已知国内 CDN 的 CNAME | +10 |
| 两次独立核验均指向大陆，间隔 1 小时至 7 天 | +15 |

视频域名满足前四项，合计 95 分。一小时内复用缓存，重复查看不加分。单源结果只供参考。

两家解析器并行查询 A 和 AAAA 记录，允许其中一个地址族没有记录。解析器所在地不能保证实际解析出口。程序用国家库判断 IP 位置，用 ASN 库识别所属网络，大陆候选还需 Surge 本地 GeoIP 复核。分数反映这批节点的证据强度，不能预测直连速度。

</details>

<details>
<summary>标记、缓存和 IP 数据库保存在哪里？</summary>

| 数据 | 默认路径 | 自定义选项 |
| --- | --- | --- |
| 人工标记 | `~/Library/Application Support/SurgeLens/marks.db` | `--db` |
| DNS 探测缓存 | `~/Library/Caches/SurgeLens/probe_cache.db` | `--probe-cache` |
| 国家库和 ASN 库 | `~/Library/Caches/SurgeLens/*.mmdb` | `--mmdb-dir` |

同一 macOS 用户在不同目录下共用这些文件。过期记录可能仍保存在磁盘上。

已标记域名、受保护服务、解析器本身、局域网名称和 IP 字面量都不会被发送给外部 DNS。Surge 的本地覆盖规则、内网地址和 Fake IP 也会阻止外部查询。

[IPLocate 官方数据库](https://github.com/iplocate/ip-address-databases)独立于程序分发。`ip-to-country.mmdb` 和 `ip-to-asn.mmdb` 分别在满 7 天后的下一次联网审计时检查更新。内容未变就跳过下载，新文件通过 SHA-256、类型和字段校验后再原子替换。更新失败会保留旧文件，缺失信息由 Surge 补充。

</details>

IP 数据来自 [IPLocate.io](https://www.iplocate.io)，原始数据库使用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。

## 旧版迁移

Rust 版保留 `audit` 和 `mark` 两个命令。旧版 Lean / Full 订阅已停止维护，`main/rules/` 链接已失效，请替换配置中的相关订阅。[旧版规则快照](https://github.com/tianguzhe/surge-lens/tree/fcd78caf722e228220f107b6491f868cc2deae0f/rules)可用于核对历史内容。

如果旧标记保存在工作目录的 `data/surgelens.db`，请在 `audit` 和 `mark` 时使用 `--db /旧目录/data/surgelens.db`，尤其是在首次启用 `--probe` 前。

## 开发与打包

<details>
<summary>从源码构建、测试和打包</summary>

```bash
git clone https://github.com/tianguzhe/surge-lens.git
cd surge-lens
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash build-macos.sh
./dist/surgelens audit --offline
```

如已下载两份 MMDB，运行完整测试时可额外验证更新和失败回退。

```bash
SURGELENS_TEST_MMDB="$HOME/Library/Caches/SurgeLens" cargo test --locked --release -- --include-ignored
```

打包脚本默认构建本机架构，也支持 `arm64` 和 `x86_64`。交叉编译需先安装对应的 Apple Darwin target。`dist/` 中会生成可执行文件、压缩包和 SHA-256 校验文件。程序使用本地临时签名，未做 Developer ID 签名或 Apple 公证。[静态名单](src/lists)修改后需重新编译。

</details>
