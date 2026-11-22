# CTExcel Campus Split

在 Windows 10/11 上同时使用校园网和手机热点。校园网通过以太网接入，CTExcel 漫游流量通过 Wi-Fi 热点接入。生成器读取当前电脑的网卡、路由和 DNS，生成可导入 Clash Verge Rev 的 Mihomo 配置。中国大陆网站优先走校园网，海外网站优先走热点。

## 使用

1. 在本仓库选择 **Code → Download ZIP** 并完整解压。接好网线，同时连接手机热点。
2. 双击 **Generate.cmd**。生成器会在同一目录写入 **Dual-Uplink-电脑名.yaml**。
3. 在 Clash Verge Rev 的「订阅」页导入生成的 YAML，选择**规则模式**，开启 **IPv6** 和 **TUN**，关闭 **DNS 覆写**。曾手动设置过 TUN 时，核对自动路由和严格路由已开启，自动检测出口接口已关闭。
4. 新配置生效后，可双击 **Refresh-DNS.cmd** 刷新 Windows 的 DNS 缓存，再回到浏览器按 **Ctrl+F5** 重新加载页面。分别访问百度和 GitHub，在 Clash 的「连接」页核对校园网和热点两个出口。

换电脑、改网卡名或更换了网段或校园 DNS 时，重新运行生成器并导入新配置。如果存在多个候选网卡，可在解压目录的 PowerShell 窗口指定真实名称。

```powershell
.\Generate.cmd -CampusInterfaceAlias "Ethernet 2" -RoamingInterfaceAlias "Wi-Fi"
```

## GitHub 头像、图片或成就徽章加载失败

旧版配置在 IPv4 热点上可能出现「仓库能打开，头像和徽章却是空白」。浏览器有时会直接连接图片 CDN 的公网 IPv6 地址，即使规则选中了热点，旧配置也可能报 `ip version error`。升级时请重新运行 **Generate.cmd**，在 Clash Verge 中导入并启用新生成的 YAML。

生成器检测到热点只支持一种 IP 地址族时，会让 Mihomo 对 443、8443 端口上能识别域名的 TLS 和 QUIC 请求按域名重新解析。这样，浏览器选中的 IPv6 图片地址可以通过仅支持 IPv4 的热点访问。本地直连网段和校园私有地址排除在这项处理之外。

验证时可打开 GitHub 个人主页，分别看头像和成就徽章，并在 Clash「连接」页确认 `avatars.githubusercontent.com` 与 `github.githubassets.com` 都走 **CTExcel热点**。若网页仍保留旧的失败结果，运行 **Refresh-DNS.cmd** 后按 **Ctrl+F5**。其他仍缺失的图片可在浏览器开发者工具「网络」中查看请求地址和错误。

## 规则与兼容性

2026-11-22 快照包含 142,830 条精确域名或后缀规则、160 条正则规则和 9,860 个大陆 IPv4/IPv6 网段。未收录域名按目标 IP 判断。GitHub 页面与静态资源使用真实 DNS 回答，以兼容浏览器的本地网络访问检查。

规则已内置，生成时可离线运行。公开数据会随时间变化，跨地区 CDN 可能影响归类。生成器已在 Windows 11 实机运行，Windows 10 兼容性通过 PowerShell 5.1 和模拟网卡测试检查。

[详细使用说明](./使用说明.txt) · [规则来源、校验和及验证记录](./data/sources.json)
