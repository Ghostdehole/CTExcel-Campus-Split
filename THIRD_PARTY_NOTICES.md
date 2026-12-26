# 第三方数据与许可

CTExcel Campus Split 于 2026-12-26 改用 [Ghostdehole/routing-rules 的正式发布](https://github.com/Ghostdehole/routing-rules/releases)。项目从同一版 `router.tar.gz` 读取 `policy.order` 和 SRS 规则，将域名、正则及地址范围转换为可编辑的 Mihomo 内联模板 `data/rules.template`，按校园网和 CTExcel 热点调整出站与 DNS 策略。每版实际采用的上游标签、时间和校验值见发行包内的 `data/sources.json`。

**许可范围**　采用 GPL 第 3 版数据形成的合并改编规则按 [GNU GPL 第 3 版](LICENSES/Loyalsoldier-GPL-3.0.txt)分发。各来源保留原有版权、署名、许可和免责声明。此声明仅涵盖规则数据及其改编，独立的生成工具和第三方软件各自适用其原有条款。

## 规则来源

双线策略额外依据微软公开的 [Windows 更新与商店端点](https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions)和[传递优化服务](https://learn.microsoft.com/en-us/windows/deployment/do/delivery-optimization-endpoints)说明，单独处理更新下载和分发服务。校园认证、本地解析和已知 DNS 例外由本项目在 `policy/` 维护。

| 来源 | 使用范围和许可 |
| --- | --- |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | GeoSite 域名分类，适用 [GPL 第 3 版](LICENSES/Loyalsoldier-GPL-3.0.txt)。间接来源包括 [domain-list-custom](https://github.com/Loyalsoldier/domain-list-custom)（© 2020 Loyalsoldier，[MIT](LICENSES/Loyalsoldier-domain-list-custom-MIT.txt)）和 [GFWList](https://github.com/gfwlist/gfwlist)（[LGPL 2.1](LICENSES/GFWList-COPYING.txt)）。 |
| [V2Fly/domain-list-community](https://github.com/v2fly/domain-list-community) 和 [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) | 域名分类、区域标签和国内解析候选。© 2018–2019 V2Ray，[MIT](LICENSES/v2fly-MIT.txt)。© 2013 Felix Yan，[WTFPL 第 2 版](LICENSES/felixonmars-WTFPL-2.0.txt)。 |
| [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip/blob/e1c7dda900c2b269dfc40cf5f37ab83ee59614b8/README.md#license) 和 [china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | 大陆及保留地址分类。前者同时列明 [CC BY-SA 4.0](LICENSES/Loyalsoldier-CC-BY-SA-4.0.txt) 和 [GPL 第 3 版](LICENSES/Loyalsoldier-GPL-3.0.txt)。运营商地址数据 © 2017 Yifan Gao，[MIT](LICENSES/gaoyifan-MIT.txt)。 |
| IP Geolocation by [DB-IP](https://db-ip.com/) | 上游将 Country Lite 地址范围转换为 CIDR，调整与大陆前缀重叠的部分。本项目按出口选取地址范围。适用 [CC BY 4.0](LICENSES/DB-IP-CC-BY-4.0.txt)。[网页使用或展示结果时须在相应页面链接至 DB-IP](https://db-ip.com/db/lite.php)。 |
| [HaGeZi Multi LIGHT](https://github.com/hagezi/dns-blocklists) 和 [anti-AD](https://github.com/privacy-protection-tools/anti-AD) | 基础广告组使用 Gerd HaGeZi 的清单与 GeoSite 广告分类的交集，适用 GPL 第 3 版。国内广告补充组另使用 anti-AD，© 2017–2019 gently，[MIT](LICENSES/anti-AD-MIT.txt)。 |

[GeoSite 的广告分类构建过程](https://github.com/Loyalsoldier/v2ray-rules-dat/blob/b50a6a4e51d2b65e3630bed7b3d8b91427447180/.github/workflows/run.yml#L87-L92)还引用了 [The EasyList authors](https://easylist.to/) 和 [EasyList China](https://github.com/easylist/easylistchina)（采用[许可中的 GPL 第 3 版选项](https://easylist.to/pages/licence.html)）、[AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter)、[Peter Lowe](https://pgl.yoyo.org/adservers/) 和 [Dan Pollock](http://someonewhocares.org/hosts/) 的清单。

## 自选规则和扩展

基础包将路由器发行包中的 SRS 规则转成可读资料。默认分流依据上游策略顺序，另处理 `reviewed-cn`、`PfAdsSafe`、`ads-cn-extra` 和 `PfTaboola`。自选组按用户选择启用。以下署名也适用于随包提供但尚未启用的资料。

- `cn-bgp-agreement` 使用 [Misaka Network, Inc. 和 chnroutes2 贡献者](https://github.com/misakaio/chnroutes2)的 IPv4 观察结果。上游与大陆地址库求交，本项目转换格式。原仓库许可文件列明 [CC BY-SA 4.0](LICENSES/Misaka-CC-BY-SA-4.0.txt)，README 另链接 [CC BY-SA 2.0](https://creativecommons.org/licenses/by-sa/2.0/)。交集资料及其格式转换保留 CC BY-SA 4.0。
- 运营商地址观察数据来自 [IPverse](https://github.com/ipverse/as-ip-blocks)，适用 [CC0](LICENSES/IPverse-CC0.txt)。高校目录的辅助线索包括 [XUEHANGAI/GlobalUniversityHomePages](https://huggingface.co/datasets/XUEHANGAI/GlobalUniversityHomePages)，© 2026 XUEHANG AI，[MIT](LICENSES/XUEHANGAI-MIT.txt)。
- `PfOptStatLogger` 使用 [PhishIndex 的 IP Logger 域名记录](https://github.com/PhishIndex/phishindex-blocklist/tree/1732847ef2434ae4ff283e18cd85f746ca858c37)，© 2026 PhishIndex，[MIT](LICENSES/PhishIndex-MIT.txt)。
- 地理库的 `win-spy`、`win-update`、`win-extra` 分类由上游提取自 [WindowsSpyBlocker](https://github.com/crazy-max/WindowsSpyBlocker/tree/87266541e57a5f4332d8fd939f2a03675566e17c/data/hosts)，© 2016–2022 CrazyMax，[MIT](LICENSES/WindowsSpyBlocker-MIT.txt)。`greatfire-analyzer` 分类来自 [Loyalsoldier/cn-blocked-domain](https://github.com/Loyalsoldier/cn-blocked-domain)，该项目汇总 [GreatFire Analyzer](https://en.greatfire.org/) 的公开观测，© 2020 Loyalsoldier，[MIT](LICENSES/Loyalsoldier-domain-list-custom-MIT.txt)。

扩展与基础路由包来自同一次上游发布。PRO、TIF、秋风和活跃仿冒网站清单默认关闭。扩展来源见同版 `extensions-index.json` 各组的 `attribution` 和 `extensions-NOTICES.txt`。

- HaGeZi 扩展和 [TG-Twilight 的秋风清单](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)均按 GNU GPL 第 3 版分发，分别保留 [HaGeZi 许可原文](LICENSES/Loyalsoldier-GPL-3.0.txt)和[秋风许可原文](LICENSES/AWAvenue-GPL-3.0.txt)。
- 社区分类沿用 V2Fly 的 MIT 许可。活跃仿冒网站组只采用 [PhishDestroy](https://github.com/phishdestroy/destroylist) 的主库与对应排除项，© 2019 PhishDestroy，[MIT](LICENSES/PhishDestroy-MIT.txt)。

## 独立 DNS 目录

公共解析器沿用 2026-11-22 独立整理的 `resolverCatalog`，其中列出各服务商公布的端点出处。部分名称、主机名和地址采自 [Chromium 的 DNS 服务商目录](https://github.com/chromium/chromium/blob/0a0558087894bb552e17ef47da837069d06d929f/net/dns/public/doh_provider_entry.cc)，© The Chromium Authors，保留 [BSD 三条款许可](LICENSES/Chromium-BSD-3-Clause.txt)。旧版合并的域名与 IP 规则已整体替换。

## 随包材料

`CTExcel-Campus-Split.zip` 包含可编辑模板、转换脚本 `tools/build.py`、[许可原文](LICENSES/) 和以下同批次上游文件。其他地址、校园及服务资料的来源、修改说明和免责条款见随附记录。

| 发行包内路径 | 上游文件 |
| --- | --- |
| `data/manifest.json` | 核心来源清单 `manifest.json` |
| `data/core-NOTICES.txt` | 核心声明 `NOTICES.txt` 原文 |
| `data/NOTICES.txt` | 基础客户端声明 `feed-NOTICES.txt` 原文 |
| `data/extensions-NOTICES.txt` | 扩展规则声明 `extensions-NOTICES.txt` 原文 |
| `data/cn-bgp-provenance.json` | 中国大陆 BGP 交叉核验来源 |

再分发改编规则时，请一并提供适用的许可、署名、可编辑数据和对应源文件，并标明修改内容及日期。基础规则的转换输入和构建资料见同一发行版 `source.zip` 中的 `source/`。其中 `source/upstream/source.tar.gz` 仅覆盖扩展及其所用的部分基础组，分发扩展时也应保留该源码包及同版扩展声明。分享本机生成的 YAML 前，请先移除网卡名称、内网地址和校园 DNS 等本机信息。
