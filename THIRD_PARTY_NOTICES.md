# 第三方数据与许可

本项目在 2026-11-22 把多个公开来源整理为可编辑的 [Mihomo 规则模板](data/rules.template)。整理步骤包括规范化域名、合并重复条目、保留区域例外、处理冲突、合并相邻 IP 网段，以及提取公共 DNS 端点。[来源清单](data/sources.json)记录了下载版本、校验值、筛选方法和各服务商公布的端点来源。

以下说明针对引用的上游材料。各项目保留各自的版权及许可。生成器的 PowerShell 和批处理脚本与下列上游许可证分别列示。

| 来源 | 在本项目中的用途 | 上游许可与署名 |
| --- | --- | --- |
| [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) | 提取并整理域名分类、大陆 IP 段和港澳台例外 | [上游 GPL 第 3 版](LICENSES/MetaCubeX-GPL-3.0.txt) |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 提取并核对地理域名分类和区域例外 | [上游 GPL 第 3 版](LICENSES/Loyalsoldier-GPL-3.0.txt) |
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | 提取域名及精确匹配、后缀匹配和区域标记 | Copyright (c) 2018-2019 V2Ray · [MIT](LICENSES/v2fly-MIT.txt) |
| [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) | 从 ChinaMax 和 Global 列表选取域名并合并 | [上游 GPL 第 2 版](LICENSES/blackmatrix7-GPL-2.0.txt) · [项目声明和来源说明](https://github.com/blackmatrix7/ios_rule_script/blob/master/README.md) |
| [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) | 从 accelerated-domains.china.conf 补充大陆 DNS 分类 | Copyright © 2013 Felix Yan · [WTFPL 第 2 版及作者声明](LICENSES/felixonmars-WTFPL-2.0.txt) |
| [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | 使用运营商 IPv4、IPv6 范围核对并增补大陆地址 | Copyright (c) 2017 Yifan Gao · [MIT](LICENSES/gaoyifan-MIT.txt) |
| [IP Geolocation by DB-IP](https://db-ip.com/) | 使用 Country Lite 2026-11 的国别记录交叉核对并筛选新增大陆网段，输出经合并的 CIDR | [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/) · [许可原文](LICENSES/DB-IP-CC-BY-4.0.txt) · [数据提供方说明](https://db-ip.com/db/lite.php) |
| [Chromium 的内置 DNS 服务商目录](https://github.com/chromium/chromium/blob/0a0558087894bb552e17ef47da837069d06d929f/net/dns/public/doh_provider_entry.cc) | 从当时默认启用的条目中补充解析器名称、地址及主机名 | The Chromium Authors · [Chromium BSD 三条款许可](LICENSES/Chromium-BSD-3-Clause.txt) |

[17mon/china_ip_list](https://github.com/17mon/china_ip_list) 和 [misakaio/chnroutes2](https://github.com/misakaio/chnroutes2) 提供了地址覆盖对照。其原始数据文件只用于核查。公共 DNS 服务商名称及端点的官方出处可在来源清单的 `resolverCatalog` 字段中查阅。
