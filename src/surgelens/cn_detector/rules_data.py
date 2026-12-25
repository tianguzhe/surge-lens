"""Curated static knowledge base for China Mainland classification.

All sets are immutable defaults that can be extended or overridden per-user
through ClassifierConfig without modifying source code.
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# 1. Explicit CN-localized entities under global brands (exempt from Veto)
# ---------------------------------------------------------------------------
CN_EXPLICIT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "icloud.com.cn",
        "apple-cloudkit.cn",
        "cdn-apple.com.cn",
        "apple.com.cn",
        "amazonaws.com.cn",
        "chinacloudapi.cn",
        "chinacloudsites.cn",
        "azure.cn",
        "bing.cn",
        "msn.cn",
        "linkedin.cn",
        "steamchina.com",
        "steampowered.com.cn",
        "dota2.com.cn",
        "csgo.com.cn",
        "amazon.cn",
    }
)

# Strictly Mainland China institutional second-level TLDs
CN_INSTITUTIONAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "mil.cn",
    }
)

# Mainland China ccTLDs (ASCII + IDN Punycode for .中国 / .中國)
CN_CCTLDS: frozenset[str] = frozenset(
    {
        "cn",
        "xn--fiqs8s",  # .中国
        "xn--fiqz9s",  # .中國
    }
)

# Non-Mainland geographic ccTLDs (explicitly includes HK / MO / TW; excludes generic tech ccTLDs like .io/.ai/.co/.me/.tv)
NON_MAINLAND_CCTLDS: frozenset[str] = frozenset(
    {
        "hk",
        "mo",
        "tw",
        "jp",
        "kr",
        "sg",
        "uk",
        "de",
        "fr",
        "au",
        "ca",
        "ru",
        "eu",
        "nl",
        "ch",
        "se",
        "no",
        "fi",
        "dk",
        "be",
        "at",
        "it",
        "es",
        "pt",
        "pl",
        "cz",
        "ie",
        "nz",
        "br",
        "mx",
        "ar",
        "cl",
        "in",
        "my",
        "th",
        "vn",
        "id",
        "ph",
        "tr",
        "ua",
        "za",
        "il",
        "ae",
        "sa",
    }
)

# ---------------------------------------------------------------------------
# 2. Hard Overseas Guard (never misclassify as CN even under WeChat / polluted DB)
# ---------------------------------------------------------------------------
HARD_OVERSEAS_SUFFIXES: frozenset[str] = frozenset(
    {
        # Google / YouTube
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "googlevideo.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "ggpht.com",
        "gmail.com",
        "g.co",
        "withgoogle.com",
        "android.com",
        "chromium.org",
        "googleblog.com",
        "appspot.com",
        "firebaseio.com",
        # AI platforms (overseas)
        "openai.com",
        "chatgpt.com",
        "oaiusercontent.com",
        "oaistatic.com",
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "perplexity.ai",
        "x.ai",
        "grok.com",
        "huggingface.co",
        "hf.co",
        "midjourney.com",
        "cursor.sh",
        "cursor.com",
        "poe.com",
        # Social / Messaging / Communities
        "x.com",
        "twitter.com",
        "twimg.com",
        "t.co",
        "telegram.org",
        "t.me",
        "telegra.ph",
        "tdesktop.com",
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "reddit.com",
        "redd.it",
        "redditstatic.com",
        "redditmedia.com",
        "facebook.com",
        "fbcdn.net",
        "fb.com",
        "instagram.com",
        "cdninstagram.com",
        "whatsapp.com",
        "whatsapp.net",
        "threads.net",
        "signal.org",
        "line.me",
        "snapchat.com",
        "pinterest.com",
        "tumblr.com",
        "quora.com",
        "medium.com",
        "substack.com",
        "v2ex.com",
        # ByteDance / Feishu overseas equivalents (must NOT be confused with Douyin / Feishu CN)
        "tiktok.com",
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "byteoversea.com",
        "ibytedtos.com",
        "ibyteimg.com",
        "muscdn.com",
        "musical.ly",
        "sgsnssdk.com",
        "isnssdk.com",
        "larksuite.com",
        "larkoffice.com",
        "capcut.com",
        # Media / Knowledge / Privacy & Leak Test sites
        "wikipedia.org",
        "wikimedia.org",
        "wikidata.org",
        "netflix.com",
        "nflxvideo.net",
        "nflximg.net",
        "nflxso.net",
        "spotify.com",
        "scdn.co",
        "twitch.tv",
        "ttvnw.net",
        "vimeo.com",
        "bbc.com",
        "bbc.co.uk",
        "nytimes.com",
        "wsj.com",
        "bloomberg.com",
        "reuters.com",
        "theguardian.com",
        "economist.com",
        "ft.com",
        "archive.org",
        "arxiv.org",
        "dropbox.com",
        "proton.me",
        "protonmail.com",
        "browserleaks.com",
        "ipleak.net",
        "dnsleaktest.com",
        "whoer.net",
        "ipinfo.io",
        "whatismyipaddress.com",
    }
)

# ---------------------------------------------------------------------------
# 3. Grey-Zone Protection (cross-border / global CDN / user-preference routing)
# ---------------------------------------------------------------------------
GREY_ZONE_SUFFIXES: frozenset[str] = frozenset(
    {
        # Apple (global; icloud.com.cn is exempted via CN_EXPLICIT_ALLOWLIST)
        "apple.com",
        "icloud.com",
        "mzstatic.com",
        "cdn-apple.com",
        "apple-cloudkit.com",
        "aaplimg.com",
        "me.com",
        "apple.news",
        "itunes.com",
        # Microsoft (global)
        "microsoft.com",
        "cloud.microsoft",
        "msftncsi.com",
        "live.com",
        "office.com",
        "office365.com",
        "outlook.com",
        "windows.com",
        "windowsupdate.com",
        "msn.com",
        "bing.com",
        "azure.com",
        "azureedge.net",
        "azurewebsites.net",
        "msecnd.net",
        "visualstudio.com",
        "xboxlive.com",
        "onedrive.com",
        "sharepoint.com",
        # GitHub / Dev ecosystems
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "github.io",
        "github.dev",
        "ghcr.io",
        "gitlab.com",
        "gitlab.io",
        "docker.com",
        "docker.io",
        "npmjs.org",
        "npmjs.com",
        "pypi.org",
        "pythonhosted.org",
        "crates.io",
        "rubygems.org",
        "jetbrains.com",
        "atlassian.com",
        "atlassian.net",
        "oracle.com",
        # Steam / Gaming (global)
        "steampowered.com",
        "steamcommunity.com",
        "steamstatic.com",
        "steamcontent.com",
        "steamgames.com",
        "valvesoftware.com",
        "epicgames.com",
        "playstation.com",
        "playstation.net",
        "nintendo.net",
        "nintendo.com",
        "unity3d.com",
        # Global CDNs & Multi-tenant PaaS
        "cloudflare.com",
        "cloudflare.net",
        "cloudflareinsights.com",
        "workers.dev",
        "pages.dev",
        "r2.dev",
        "akamai.net",
        "akamaiedge.net",
        "akamaized.net",
        "akamaihd.net",
        "edgesuite.net",
        "edgekey.net",
        "fastly.net",
        "fastlylb.net",
        "cloudfront.net",
        "amazonaws.com",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "fly.dev",
        "onrender.com",
        "firebaseapp.com",
        "web.app",
        # SaaS / Creative / Payments / Cross-border apps
        "adobe.com",
        "adobedtm.com",
        "typekit.net",
        "paypal.com",
        "stripe.com",
        "zoom.us",
        "notion.so",
        "figma.com",
        "linear.app",
        "slack.com",
        "sentry.io",
        "datadoghq.com",
        "wechat.com",  # International WeChat domain; Mainland uses weixin.qq.com
    }
)

# ---------------------------------------------------------------------------
# 4. Region-Aware Multi-Region CN Cloud Suffixes
# ---------------------------------------------------------------------------
MULTI_REGION_CN_CLOUD_SUFFIXES: frozenset[str] = frozenset(
    {
        "aliyuncs.com",
        "myqcloud.com",
        "myhuaweicloud.com",
        "huaweicloud.com",
        "volces.com",
        "baidubce.com",
        "bcebos.com",
        "qcloud.com",
        "ksyun.com",
    }
)

# Checked BEFORE Mainland tokens so `cn-hongkong` is accurately classified as overseas (HK).
OVERSEAS_CLOUD_REGION_RE = re.compile(
    r"(?:^|[.-])("
    r"cn-hongkong|ap-hongkong|hongkong|hk-\d+|"
    r"ap-taipei|cn-taipei|taipei|ap-macau|macau|"
    r"us-west-\d+|us-east-\d+|us-gov-[a-z0-9-]+|"
    r"eu-central-\d+|eu-west-\d+|eu-north-\d+|eu-south-\d+|"
    r"ap-southeast-\d+|ap-northeast-\d+|ap-south-\d+|"
    r"ap-singapore|singapore|ap-tokyo|tokyo|ap-seoul|seoul|"
    r"ap-mumbai|ap-sydney|ap-jakarta|ap-bangkok|ap-manila|"
    r"na-siliconvalley|na-ashburn|na-toronto|"
    r"sa-saopaulo|sa-east-\d+|me-east-\d+|me-central-\d+|af-south-\d+|"
    r"oversea|overseas|intl|global"
    r")(?:$|[.-])",
    re.IGNORECASE,
)

MAINLAND_CLOUD_REGION_RE = re.compile(
    r"(?:^|[.-])("
    r"cn-hangzhou|cn-beijing|cn-shanghai|cn-shenzhen|cn-guangzhou|"
    r"cn-qingdao|cn-zhangjiakou|cn-huhehaote|cn-wulanchabu|cn-chengdu|"
    r"cn-heyuan|cn-nanjing|cn-fuzhou|cn-wuhan|cn-zhengzhou|"
    r"cn-north-\d+|cn-east-\d+|cn-south-\d+|cn-southwest-\d+|cn-northwest-\d+|"
    r"ap-guangzhou|ap-shanghai|ap-beijing|ap-chengdu|ap-chongqing|ap-nanjing|ap-shenzhen|ap-wuhan|"
    r"(?:bj|gz|su|bd|fsh)\.bcebos"
    r")(?:$|[.-])",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# 5. Pure Mainland CN CDN / Infrastructure / Asset / SDK Suffixes
# ---------------------------------------------------------------------------
CN_CDN_INFRA_SUFFIXES: frozenset[str] = frozenset(
    {
        # Alibaba / Taobao / Ant CDN & Telemetry
        "alicdn.com",
        "tbcdn.cn",
        "tanx.com",
        "mmstat.com",
        "alipayobjects.com",
        "alibabausercontent.com",
        "alibabachengdun.com",
        "kunluncan.com",
        "kunlunca.com",
        "kunlunar.com",
        "kunlunsl.com",
        "kunlunpi.com",
        "kunlungr.com",
        "kunlunhuf.com",
        "cdngslb.com",
        "danuoyi.tbcache.com",
        # Tencent / WeChat / QQ CDN & DNS
        "qcloudcdn.com",
        "qpic.cn",
        "gtimg.cn",
        "gtimg.com",
        "qlogo.cn",
        "idqqimg.com",
        "myqcloud.com.cn",
        "tdnsv5.com",
        "tdnsv6.com",
        "dnsv1.com",
        "dnsv1.com.cn",
        "cdntip.com",
        "spcdntip.com",
        "tcdnlive.com",
        "smtcdns.com",
        "smtcdns.net",
        # ByteDance / Douyin / Volcengine (Mainland only)
        "byteimg.com",
        "bytecdn.cn",
        "bytetos.com",
        "bytedns.net",
        "bytedns1.com",
        "bytednsdoc.com",
        "bytefcdn.com",
        "feishucdn.com",
        "volccdn.com",
        "volcimagex.com",
        "douyincdn.com",
        "douyinpic.com",
        "douyinvod.com",
        "douyinstatic.com",
        "snssdk.com",
        "amemv.com",
        "pstatp.com",
        "toutiaocdn.com",
        "toutiaostatic.com",
        # Bilibili / Video CDNs
        "hdslb.com",
        "bilivideo.com",
        "bilivideo.cn",
        "bilivideo.net",
        "biliapi.net",
        "biliapi.com",
        "acgvideo.com",
        "mcdn.bilivideo.cn",
        # Huawei Cloud CDN
        "cdnhwc1.com",
        "cdnhwc2.com",
        "cdnhwc3.com",
        "cdnhwc4.com",
        "cdnhwc5.com",
        "cdnhwc6.com",
        "cdnhwc7.com",
        "cdnhwc8.com",
        "cdnhwc9.com",
        "cdnhwczba.com",
        "hwccdn.com",
        # Baidu CDN
        "bdstatic.com",
        "baidupcs.com",
        "bdimg.com",
        "bdydns.com",
        "baiduyundns.com",
        "jomodns.com",
        # Wangsu (ChinaNetCenter) / Qiniu / Upyun / Kingsoft / UCloud
        "wscdns.com",
        "wsglb0.com",
        "wswebpic.com",
        "wsdvs.com",
        "ourdvs.com",
        "lxdns.com",
        "qiniucdn.com",
        "qiniudns.com",
        "qbox.me",
        "qnssl.com",
        "clouddn.com",
        "upyun.com",
        "upaiyun.com",
        "aicdn.com",
        "ksyuncdn.com",
        "ks-cdn.com",
        "ucloudgda.com",
        # Major CN consumer platforms & SDKs
        "126.net",
        "127.net",
        "netease.com",
        "music.126.net",
        "360buyimg.com",
        "jdcloud.com",
        "jcloudcs.com",
        "pddpic.com",
        "yangkeduo.com",
        "xhscdn.com",
        "xiaohongshu.com",
        "meituan.net",
        "dpfile.com",
        "sankuai.com",
        "amap.com",
        "autonavi.com",
        "geetest.com",
        "umeng.com",
        "umengcloud.com",
        "getui.com",
        "jpush.cn",
        "sensorsdata.cn",
        "talkingdata.com",
        "sinaimg.cn",
        "weibocdn.com",
        "zhimg.com",
        "mi-img.com",
        "xiaomi.net",
        "ksapisrv.com",
        "kuaishou.com",
        "kwimgs.com",
        "yximgs.com",
    }
)

# CNAME targets that strongly identify a Mainland China CDN (used in L4 CNAME inspection)
CN_CDN_CNAME_SUFFIXES: frozenset[str] = frozenset(
    {
        "cdngslb.com",
        "kunluncan.com",
        "kunlunca.com",
        "kunlunar.com",
        "kunlunsl.com",
        "kunlunpi.com",
        "kunlungr.com",
        "kunlunhuf.com",
        "alikunlun.com",
        "dnsv1.com",
        "dnsv1.com.cn",
        "tdnsv5.com",
        "tdnsv6.com",
        "cdntip.com",
        "spcdntip.com",
        "tcdnlive.com",
        "smtcdns.com",
        "smtcdns.net",
        "wscdns.com",
        "wsglb0.com",
        "wsdvs.com",
        "ourdvs.com",
        "lxdns.com",
        "bdydns.com",
        "baiduyundns.com",
        "jomodns.com",
        "bytedns1.com",
        "bytefcdn.com",
        "bytecdn.cn",
        "cdnhwc1.com",
        "cdnhwc2.com",
        "cdnhwc3.com",
        "cdnhwc4.com",
        "cdnhwc5.com",
        "cdnhwc6.com",
        "cdnhwc7.com",
        "cdnhwc8.com",
        "cdnhwc9.com",
        "hwccdn.com",
        "qiniudns.com",
        "aicdn.com",
        "ksyuncdn.com",
        "ks-cdn.com",
        "jcloudcs.com",
        "sched.dma.qcloud.com",
    }
)

# CNAME targets that identify global / cross-border CDNs (veto in L4 even if a CN edge IP appears)
GLOBAL_CDN_CNAME_SUFFIXES: frozenset[str] = frozenset(
    {
        "cloudfront.net",
        "akamaiedge.net",
        "akamaized.net",
        "akamaihd.net",
        "edgesuite.net",
        "edgekey.net",
        "fastly.net",
        "fastlylb.net",
        "cloudflare.net",
        "cdn.cloudflare.net",
        "azureedge.net",
        "msecnd.net",
        "trafficmanager.net",
        "edgecastcdn.net",
        "lldns.net",
        "incapdns.net",
        "herokudns.com",
        "vercel-dns.com",
        "netlifyglobalcdn.com",
        "ghs.googlehosted.com",
        "aaplimg.com",
    }
)

# ---------------------------------------------------------------------------
# 6. Mainland China ISP / Backbone / Cloud / CDN ASNs (for L4 GeoIP+ASN verification)
# ---------------------------------------------------------------------------
CN_ASNS: frozenset[int] = frozenset(
    {
        # China Telecom (Chinanet / CN2 / Provincial)
        4134,
        4809,
        4812,
        4813,
        4816,
        4835,
        23724,
        36678,
        58519,
        58542,
        134764,
        140061,
        # China Unicom (CNC / CUII / 9929)
        4837,
        9929,
        4808,
        17621,
        17622,
        17623,
        17816,
        134542,
        134543,
        # China Mobile (CMNET / CMI Mainland)
        9808,
        56040,
        56041,
        56042,
        56044,
        56046,
        56047,
        56048,
        24400,
        24547,
        # China Education / Science / Broadcast Networks
        4538,   # CERNET
        7497,   # CSTNET
        9394,   # China TieTong
        7641,   # China Broadcasting Network (CBN)
        17964,  # Beijing Telecom / Dr.Peng
        # Alibaba / Aliyun (Mainland)
        37963,  # Hangzhou Alibaba Advertising
        45102,  # Alibaba (US/Global & CN) — checked jointly with country_code == "CN"
        24429,  # Zhejiang Taobao Network
        134963, # Alibaba Cloud
        # Tencent / QCloud (Mainland)
        45090,  # Shenzhen Tencent Computer Systems
        132203, # Tencent Building (checked jointly with country_code == "CN")
        132591, # Tencent Cloud
        # Huawei Cloud (Mainland)
        55990,
        136907,
        # Baidu (Mainland)
        55967,
        38365,
        # ByteDance / Volcengine (Mainland)
        138699,
        150469,
        59019,
        # JD Cloud / Jingdong
        137753,
        59077,
        # Wangsu / ChinaNetCenter / Qiniu / UCloud / Kingsoft / NetEase / Bilibili / Meituan
        58543,  # ChinaNetCenter / Wangsu
        45062,  # NetEase
        135377, # UCloud
        138950, # Kingsoft Cloud
        59028,  # Qiniu
        136958, # ChinaNetCenter
        133111, # Bilibili / Shanghai Kuanyu
        139007, # Meituan
        136758, # Meituan
        38283,  # CHINANET Sichuan / IDC
        132525, # Beijing BaishanCloud
        141180, # China Telecom Cloud
    }
)

# ---------------------------------------------------------------------------
# 7. Process Archetypes (normalized lowercase names)
# ---------------------------------------------------------------------------
# Dedicated domestic apps (strong CN affinity; rarely used for arbitrary overseas browsing)
DEDICATED_CN_PROCESSES: frozenset[str] = frozenset(
    {
        "neteasemusic",
        "qqmusic",
        "kugoumusic",
        "kuwomusic",
        "bilibili",
        "baidunetdisk",
        "baidunetdisk_mac",
        "adrive",
        "aliyundrive",
        "douyin",
        "weibo",
        "wpsoffice",
        "wps",
        "tencentmeeting",
        "wemeetapp",
        "uuremoteserver",
        "uuremote",
        "todesk",
        "sunloginclient",
        "oray",
        "thunder",
        "xunlei",
        "iqiyi",
        "youku",
        "tencentvideo",
        "qlvb",
        "ximalaya",
        "aliworkbench",
        "qianniu",
        "taobao",
        "jd",
        "weread",
        "quark",
        "quarkclouddrive",
        "115browser",
        "115",
        "mihome",
        "douyu",
        "huya",
        "xiaohongshu",
        "rednote",
        "gaode",
        "amap",
        "easytier",
        "sogouinput",
        "baiduinput",
    }
)

# Super-apps / IM with embedded webviews & link previews (moderate signal; requires high purity)
SUPERAPP_CN_PROCESSES: frozenset[str] = frozenset(
    {
        "wechat",
        "weixin",
        "qq",
        "feishu",
        "lark",
        "dingtalk",
        "wecom",
        "wxwork",
        "tim",
    }
)

# Clearly overseas apps (negative CN signal)
OVERSEAS_PROCESSES: frozenset[str] = frozenset(
    {
        "telegram",
        "discord",
        "spotify",
        "slack",
        "chatgpt",
        "claude",
        "cursor",
        "whatsapp",
        "signal",
        "line",
        "notion",
        "figma",
        "linear",
        "dropbox",
        "1password",
        "raycast",
        "arc",  # wait: Arc is a general browser — keep browsers in NEUTRAL below
    }
) - {"arc"}

# Neutral browsers / CLI / system daemons (contribute 0 CN signal, dilute super-app purity)
NEUTRAL_PROCESSES: frozenset[str] = frozenset(
    {
        "safari",
        "google chrome",
        "chrome",
        "chromium",
        "arc",
        "firefox",
        "microsoft edge",
        "edge",
        "brave browser",
        "brave",
        "orion",
        "dia",
        "opera",
        "vivaldi",
        "zen",
        "curl",
        "wget",
        "python",
        "python3",
        "node",
        "deno",
        "bun",
        "git",
        "ssh",
        "uv",
        "pip",
        "brew",
        "nsurlsessiond",
        "cloudd",
        "trustd",
        "mdnsresponder",
        "electron",
        "code",
        "visual studio code",
        "zed",
        "iterm2",
        "terminal",
        "warp",
        "ghostty",
    }
)
