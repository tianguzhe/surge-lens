# SurgeLens 自动合并国内规则集构建摘要

- 个人自定义直连 (`rules/custom_direct.txt`)：**1** 条
- 个人自定义排除 (`rules/custom_exclude.txt`)：**0** 条

## 产物统计

| 版本 | 上游原始去重 | 剔除灰区、海外、多区云及公共后缀 | 剪枝冗余子域 | 最终规则数 | 推荐 Surge 引用方式 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **lean** | 917 | 28 | 6 | **884** | `DOMAIN-SET,https://raw.githubusercontent.com/<USER>/<REPO>/main/rules/CN_Direct_Lean_DomainSet.list,DIRECT` |
| **full** | 113,381 | 148 | 334 | **112,899** | `DOMAIN-SET,https://raw.githubusercontent.com/<USER>/<REPO>/main/rules/CN_Direct_Full_DomainSet.list,DIRECT` |

## 上游来源健康度

| 来源 | 状态 | 解析条数 | 备注 |
| :--- | :--- | ---: | :--- |
| `sukkaw-domestic` | `OK` | 877 | https://ruleset.skk.moe/List/non_ip/domestic.conf |
| `connershua-direct` | `OK` | 21 | https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Direct.list |
| `connershua-direct-plus` | `OK` | 21 | https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Direct+.list |
| `connershua-wechat` | `OK` | 1 | https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/WeChat.list |
| `dnsmasq-china-list` | `OK` | 107,605 | https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf |
| `blackmatrix7-chinamax` | `OK` | 110,427 | https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ChinaMax/ChinaMax_Domain.list |
