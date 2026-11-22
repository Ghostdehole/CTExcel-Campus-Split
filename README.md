# CTExcel Campus Split

在 Windows 10/11 上同时使用校园网和手机热点。校园网通过以太网接入，CTExcel 漫游流量通过 Wi-Fi 热点接入。生成器读取当前电脑的网卡、路由和 DNS，生成可导入 Clash Verge Rev 的 Mihomo 配置。中国大陆网站优先走校园网，海外网站优先走热点。

## 使用

1. 在本仓库选择 **Code → Download ZIP** 并完整解压。接好网线，同时连接手机热点。
2. 双击 **Generate.cmd**。生成器会在同一目录写入 **Dual-Uplink-电脑名.yaml**。
3. 在 Clash Verge Rev 的「订阅」页导入生成的 YAML，选择**规则模式**，开启 **IPv6** 和 **TUN**，关闭 **DNS 覆写**。曾手动设置过 TUN 时，核对自动路由和严格路由已开启，自动检测出口接口已关闭。
4. 重新打开浏览器。可以分别访问百度和 GitHub，在 Clash 的「连接」页核对两条连接对应的出口。

换电脑、改网卡名或更换了网段或校园 DNS 时，重新运行生成器并导入新配置。如果存在多个候选网卡，可在解压目录的 PowerShell 窗口指定真实名称。

```powershell
.\Generate.cmd -CampusInterfaceAlias "Ethernet 2" -RoamingInterfaceAlias "Wi-Fi"
```

## 规则与兼容性

2026-11-22 快照包含 142,830 条精确域名或后缀规则、160 条正则规则和 9,860 个大陆 IPv4/IPv6 网段。未收录域名按目标 IP 判断。GitHub 页面与静态资源使用真实 DNS 回答，以兼容浏览器的本地网络访问检查。

规则已内置，生成时可离线运行。公开数据会随时间变化，跨地区 CDN 可能影响归类。生成器已在 Windows 11 实机运行，Windows 10 兼容性通过 PowerShell 5.1 和模拟网卡测试检查。

[详细使用说明](./使用说明.txt) · [规则来源、校验和及验证记录](./data/sources.json)
