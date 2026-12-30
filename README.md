# CTExcel Campus Split

**用校园网下载，用 CTExcel 手机热点访问海外服务。** 适用于 Windows 10/11 上同时接入两条线路的电脑。工具按本机网卡和 DNS 生成一份可直接导入 Clash Verge Rev 的 Mihomo 配置。只在电脑上运行，校园网与热点各自直连，不需要购买代理节点。

规则取自 [Ghostdehole/routing-rules 正式发行版](https://github.com/Ghostdehole/routing-rules/releases/latest)。本项目保留它的平台分类、域名、IPv4/IPv6 范围和可选防护，为校园认证、网卡绑定、漫游开销和单栈热点单独调整。上游来源包括 V2Fly、Loyalsoldier、felixonmars、DB-IP、HaGeZi 和秋风等，详见[来源与许可](./THIRD_PARTY_NOTICES.md)。[Windows 更新下载](https://learn.microsoft.com/en-us/windows/privacy/windows-11-endpoints-non-enterprise-editions)和[传递优化](https://learn.microsoft.com/en-us/windows/deployment/do/delivery-optimization-endpoints)另按微软端点说明核对。

[下载 Windows 完整包](https://github.com/Ghostdehole/CTExcel-Campus-Split/releases/latest/download/CTExcel-Campus-Split.zip) · [版本和校验值](https://github.com/Ghostdehole/CTExcel-Campus-Split/releases/latest) · [双线排障](./docs/双线排障.md) · [构建记录](https://github.com/Ghostdehole/CTExcel-Campus-Split/actions/workflows/split.yml)

## 三步开始

1. 下载并**完整解压**上面的 Windows 包。先通过校园网认证，再连 CTExcel 热点。双击 `Check-Links.cmd`，确认校园网和热点对应两张不同的网卡。默认有线接校园网、Wi-Fi 接热点。校园 Wi-Fi 搭配手机 USB 共享时要手动指定角色。
2. 双击 `Generate.cmd`，得到 `Dual-Uplink-电脑名.yaml`。它包含完整内联目录。若设备内存有限或客户端导入较慢，用 `Generate-Active.cmd` 仅导出当前引用的规则。**在选择相同的情况下，两者的路由、DNS 和保留的规则内容相同。** 两个入口均支持 CRLF 和 LF 换行的规则模板，默认使用同一个文件名。
3. 保留原有配置，在 Clash Verge Rev 的「订阅」中导入并选中新文件。选**规则模式**，开启 **TUN 和 IPv6**，关闭 **DNS 覆写**。核对 TUN 自动路由和严格路由已开启、自动检测出口接口已关闭。先打开校内网页和 GitHub，在「连接」中确认出口，再开始大文件下载。

只接入一条线路时请继续使用原配置。预检只读取本机信息，无法判断哪张卡实际计费、校园认证是否有效，也不会打开代理或改系统网络。更换热点、网卡、地址族、网段或校园 DNS 后，请重新检查、生成并导入。

## 哪些流量会用到手机

| 场景 | 默认出口 | 需要注意 |
| --- | --- | --- |
| 校内名称、`.edu.cn`、认证入口、校园私网 | 校园网内网 | 使用校园接口提供的解析服务。热点本地网段保留在热点接口。 |
| 微信、国内视频、国内游戏 CDN、镜像、Windows 更新下载 | 校园网 | 更新下载与微软登录、商店网页分开处理。 |
| GitHub 及其头像、图片和静态资源 | CTExcel 热点 | GitHub 和 GitHub Copilot 的专用 GeoSite 与扩展选项也保留真实地址。单栈线路可按能识别的 TLS 或 QUIC 域名重新选取可用地址。 |
| Steam | 大陆下载走校园网，全球下载和社区走热点 | 流量紧张时可单独调整全球下载。 |
| 已知国内、海外公共加密 DNS | 分别走校园网、热点 | 未识别的 853 和常用海外 STUN 端口默认走热点，校内地址和微信优先。 |
| 未命中域名规则的请求 | 先用热点 DNS，再按目标 IP 判断，最终走热点 | 直接访问或解析到热点本地网段时，均优先走热点本地接口。即使目标 IP 归属大陆，解析也可能产生少量热点流量。 |

**省流建议**　查看 [Choices.metered.txt](./Choices.metered.txt)，按需另存为同目录的 `Choices.txt` 再生成。已有个人选择时只合并需要的行。预设优先使用校园网下载 Steam 游戏，保留商店、社区、登录原出口，补充国内游戏 CDN、镜像与存储，拒绝已知国内 PCDN 域名。无法保证所有 P2P 对端、共享 CDN、加密 DNS 或未识别流量都走校园网。下载前请以实际连接为准。

## 选择某个服务

双击正式包里的 `data/catalog.html`，可离线查看全部内联规则集。按名称、ID 或命中样本搜索，再按默认出口或省流预设筛选。页面区分默认引用、可选、等价映射和广告例外，列出 `Choices.txt` 可填的值。它不联网，也不写入配置。

建议先找平台 ID，例如 `PfYoutube`。某个 Geo 标签与整个平台内容完全等价时，两个名称不能设置相反出口。只覆盖平台一部分的标签仅调整相应条件。例如，单选 `geoip-telegram=campus` 只改变命中的地址，不会连带改变 Telegram 域名的出口。

**查看优先级**　对原本被完全覆盖的选项，构建时会检查能否把它放在最后一个覆盖它的可调整平台之前。只在明确选择时插入，保留前面的校园、微信、DNS、广告与细分服务规则。目录中的“单选时”样本用于确认该选项能被命中。多项同时开启时仍由第一条匹配决定出口。

有些标签保留给规则查阅。例如 `geosite-category-stun` 已由国内和海外通话规则分别处理。筛选“受前置规则限制”即可查看，命令行也会提示。请勿据此推断所有 UDP 通话都可识别或拦截。

网页随正式包发布。`Update-Rules.cmd` 只更新规则缓存。更新后，在解压目录打开 PowerShell，用 `-FindRule` 按名称或 ID 查询当前可选项。要查看新版网页，请下载并解压新的正式包。

```powershell
.\Generate.cmd -FindRule "Steam"
.\Generate.cmd -FindRule "微软"
.\Generate.cmd -Rules "PfSteamDownloadWorld=campus,PfYoutube=hotspot" -OutputPath ".\trial.yaml"
```

长期使用可复制 [Choices.example.txt](./Choices.example.txt) 为 UTF-8 编码的 `Choices.txt`，每行填写一个选择。允许的值见 `-FindRule` 结果的 `via` 列。指定 `-Rules` 会替代本次文件选择。删除某行可恢复默认，`off` 表示默认未启用。不要把同一服务及其别名设为两个不同方向。

| 用途 | 可填写的示例 |
| --- | --- |
| Steam 全球下载改用校园网 | `PfSteamDownloadWorld=campus` |
| 只阻断 Steam 全球下载 | `PfSteamDownloadWorld=reject` |
| 让 GitHub 继续使用热点 | `PfGithub=hotspot` |
| 选用 PRO + TIF Mini + 秋风 | `ext:balanced-combined=reject` |
| 启用活跃仿冒网站防护 | `ext:phishing-active=reject` |

平台选项修改原位置。扩展按同版 `selections.json` 指定的顺序插入，同时保护校内、微信和解析规则。地区集合通常位于具体服务之后。优先级由第一条命中的规则决定，和 `Choices.txt` 的行序无关。广告例外只解除对应的广告命中，不强制改出口，也不豁免独立威胁拦截。

**石头科技和 Suno**　校园版的 `reviewed-cn` 优先处理 `roborock.cn`、`roborock.com`、`rockrobo.cn`、`rockrobo.com` 及其子域。这些请求走校园网和校园公共 DNS。桌面完整版可以手选平台覆盖地区规则。校园版手选 `PfRoborock` 或 `geosite-roborock` 只改变其余 7 个后缀的出口，即使选择 `reject`，上述四项仍走校园网。

这 7 个后缀和 Suno 的 `suno.ai`、`suno.com` 默认走热点。Suno 可用 `PfSuno` 或 `geosite-suno` 单独切换。旧规则包可能没有这两组。新版可在 `data/checks.json` 的 `regression.platform_regions` 核对根域和子域的回放结果。

**如何验证广告例外**　以 `assets.adobe.com` 和 `secure.na2.adobesign.com` 为例。启用三合一后，这两个主机仍跟随 `PfAdobe`。手选 `PfAdobe=campus` 后，流量和 DNS 一起改走校园网。例外只匹配完整主机名，子域仍按原规则判断。生成器使用同批原始分片与精确例外。归档里的 `shared/` 供其他客户端使用，校园版无需另行导入。

**启用设备过滤前**　小米、华为和 TikTok 扩展有独立的拒绝规则，可能影响推送、内容或授权服务。广告例外不会覆盖这些开关。构建时会对照同批原始分片，检查额外开启设备过滤前后的路由、DNS 和 Fake-IP。默认安装保留原选择。

**限时防护以生成时的系统时间为准。** 目录列出 UTC 生效和到期时间。尚未生效、已到期或旧缓存缺少完整时间的独立防护会跳过，组合包改用 PRO 和秋风。请核对系统时间，更新规则后重新生成并导入。已经导入的静态 YAML 不会自动变化。

需要手动指定接口时，以 `Get-NetAdapter -Physical` 返回的 `Name` 为准，预检和生成都要指定。下例适用于校园 Wi-Fi 加手机 USB 网卡。

```powershell
.\Check-Links.cmd -CampusInterfaceAlias "Wi-Fi" -RoamingInterfaceAlias "以太网 2"
.\Generate.cmd -CampusInterfaceAlias "Wi-Fi" -RoamingInterfaceAlias "以太网 2"
```

## 更新和回退

每次构建都会核对[固定的 685 个公共服务样本](./tests/services.json)，并回放同批上游源包中的全部公共服务。基线主机缺失或方向改变会阻止发布。观察样本只检查是否误拒。可在 `data/checks.json` 的 `regression.services` 查看基线外主机、样本文件摘要和还需按 IP 判断的主机。样本仅用于测试，不会改变个人选择或广告例外。

[上游指定的 28 个关键海外服务](https://github.com/Ghostdehole/routing-rules/blob/a4974def5439985248d49dbd0ff8e447d335d779/routing_rules/checks/route_dns_consistency.py#L21-L26)另有严格要求。联网检测、Apple 账户和 Perplexity 等域名必须明确使用热点和热点 DNS。即使最终兜底同样通往热点，缺少域名命中也会阻止发布。这组样本包含在已有业务测试里。

校园版会把 `app-endpoints.json` 中的完整主机名与同批公开样本逐项核对。只有尚未引入应用端点的旧版可以缺少这份声明。新版缺文件、漏掉已审核的主机或更换归属时，构建会停止，等待复核。共享云后缀可能覆盖其他租户，因此这份清单只接受完整主机名。其中 30 个境外主机必须明确走热点和热点 DNS。国内入口另按公开服务清单核验校园网和 DNS。结果见 `data/checks.json` 的 `regression.app_endpoints`。这些样本可能与公共服务重复，各组数量不能直接相加。

- GitHub Actions 每日北京时间 **09:17** 检查上游，**13:17** 补查。调度可能延迟。上游版本、清单、例外和本项目提交都没变时，跳过耗时的 Windows 构建。
- 在你选好的网络中运行 `Update-Rules.cmd`。它用单独发布的 `sources.json` 摘要核对包内清单，只从缓存的正式包读取规则数据，不执行包内脚本。同一上游标签的来源冲突、版本倒退或校验失败时，保留已校验的本地版本。请核对「可用规则包」的完整标签。命令正常结束可能表示旧版仍可用，不能单凭退出码认定已升级。保留原有配置，重新生成、导入并选中新 YAML 后才会切换。脚本升级请解压新的完整包并带回个人选择。
- 从仓库下载的源码不含大体积规则。用源码时先运行 `Update-Rules.cmd`。普通生成、预检和查找不会在漫游期间静默下载整包。
- 异常时先暂停大流量任务，在 Clash Verge Rev 中切回保留的上一份配置，恢复先前的模式与开关。详情见[排障与回退](./docs/双线排障.md)。

## GitHub 下载与手选冲突

GitHub Actions 的部分制品使用 Azure 存储。为防止同一平台的其他租户误用热点，`PfGithub` 和 `ext:dev-github` 只接收上游已核实的完整存储主机名。构建时检查两组的清单是否相同，并在成品模板中逐一确认存储主机先匹配 `pfgithub`、使用热点及热点 DNS、保留真实地址。若原始 `geosite-github` 将一批账户写成数字正则，[构建脚本](./tools/storage.py)会在生成可选项时将已核对的表达式还原到同一份精确名单，不改归档里的上游原件。旧版只有 20 个明列账户时保留其原始范围。

[软件与网站入口](https://github.com/Ghostdehole/routing-rules/blob/main/docs/application-evidence.md)中，52 个公开样本和 3 个 Altium 等待登录与旧版安装接口先匹配 `pfoverseasregion`。下载可能消耗热点流量。另有 9 个应用或测速入口保留原专用组优先级，`pfdomainsworld` 仅作域名备选。查看 `data/checks.json` 的 `regression.regional_hotspots` 和 `regression.world_hotspots` 可分别核对这两项。与 `services` 重合的主机只算一次。

含新版网络服务清单的批次还会核对 26 个 Box 和 Moonlight iOS 测试入口走热点，2 个 Light Ink 入口走校园网和校园公共 DNS。前者计入 `regression.regional_hotspots`，后者见 `regression.network_domestic`。上游给 `app.box.com` 和 `upload.app.box.com` 标注的 `short-links` 是可选过滤，默认仍走热点。

有些主机同时提供多地区页面或仍待核实。对这 9 个主机及未限定方向的观察样本，保留先用热点 DNS、再按 IP 判断的路径。`regression.services.fallback` 列出实际没有命中域名规则的名称。只看最后一条规则无法确定实际出口。

使用 NI Package Manager 或 NI Update Service 时，官网和[厂商列出的软件源及更新主机](https://www.ni.com/en/support/security/configuring-software-and-hardware-firewalls-to-support-national-.html)默认随 `PfOverseasRegion` 走热点。这里共检查 7 个完整主机，下载大型安装包时注意热点流量。学校自建的许可服务器和共享 CDN 保持原有策略。详见[上游主机依据](https://github.com/Ghostdehole/routing-rules/blob/main/docs/application-evidence.md)。

以下分开选择的示例需要新版规则。`Update-Rules.cmd` 若提示失败并保留旧包，请暂时关闭 `ext:dev-github`，旧包可能让通用 GitHub 规则盖过 Copilot。更新成功后，重新生成 YAML，确认 `PfGithubCopilot` 排在 `ext:dev-github` 前面，再导入并选中它。

想让 Copilot 走校园网、其他 GitHub 请求走热点，可以选 `PfGithubCopilot=campus,ext:dev-github=hotspot`。Copilot 包含实时连接、代码比对和报告主机，优先于通用 GitHub 扩展。单独开启的 `ext:ai-copilot` 只覆盖其中一部分主机且优先匹配。如果同时手选它和 `PfGithubCopilot`，两项需要选择同一出口，冲突时生成器会提示。上面这组校园网用法请保持 `ext:ai-copilot` 关闭。构建会核对 GitHub 专用主机是否保留真实地址。

某些平台与扩展可能覆盖完全相同的主机。例如新清单中的 `PfSignal` 和 `ext:im-signal` 都包含注册验证码服务。选其中一项即可。若为两个别名指定冲突的出口，生成器会提示冲突。原始 `geosite-signal` 另作独立选择。

### 同一个服务出现多个名字时怎么选

优先设置 `Pf` 开头的平台，保留相应的 `geosite-` 原始名单和 `ext:` 扩展为关闭。例如只选 `PfSignal=hotspot` 可以同时覆盖 Signal 的原始名单和补充的验证入口。只选 `geosite-signal` 不包含本次补入的验证主机。

如果同一服务的原始名单比平台少的仅是经核实的应用主机，两者可以单选或同向选择。相反选择可能让登录、验证和使用分别走两条线路，生成器会停止并提示冲突。请只保留一项，或把两项设为同一出口。此限制只作用于核实过的同服务组合。GitHub 和 Copilot 等不同服务仍可分别选线。

阿里云国际业务优先选 `PfAliyunIntl`。当上游规则包含香港和法兰克福两地的 [OSS 公网双栈入口](https://help.aliyun.com/zh/oss/user-guide/regions-and-endpoints)时，平台同时匹配两个地域的[桶域名](https://help.aliyun.com/zh/oss/user-guide/access-oss-via-bucket-domain-name)。旧批次可能仅识别普通公网入口。生成时会核对两个平台和原始 GeoSite 名单的差异，不会把内网入口、全部 OSS 租户或自定义域名加入此补充。

例如，`PfAppleIntelligence`、`geosite-apple-intelligence` 和 `ext:apple-intelligence` 共享部分主机。要拒绝 Apple Intelligence，请只选 `PfAppleIntelligence=reject`，保留热点扩展关闭。普通 Apple 服务仍可单独选线。

对于来源一致、完整域名条件也相同的已核实组合，例如 Cursor、Docker、Discord 和 Tailscale，三个选项也不能指定不同出口。Tailscale 默认走热点，单选 `ext:mesh-tailscale=campus` 才启用校园网扩展。更新后若旧选择提示冲突，保留需要的那项并重新生成。此前导入的 YAML 不会自动切换。核验结果见 `data/checks.json` 中的 `choice_priority.same_packs` 和 `same_packs_review`。

`data/checks.json` 的 `choice_priority.equivalent` 列出条件完整相同的组合。`same_service` 列出额外保留冲突检查的同服务子集。`same_service_review` 记录当前内容无法确认的关系。每次更新都会重新比对本批名单和应用端点声明。

## 如何核对覆盖

要核实一次手选是否能改变出口，先在目录查看「单选时」的首条命中样本，再核对所选组是否受前置规则限制。例如，地区媒体包里的域名可能已全部由相应视频平台和广告保护接管。此时应查具体平台的出口。提前插入整个地区包可能覆盖平台选择。

每次发布都有 [sources.json](https://github.com/Ghostdehole/CTExcel-Campus-Split/releases/latest/download/sources.json)。完整包中的 `data/coverage.md` 说明收录量、默认实际引用量和首条规则回放结果。两者的差额包括未选择的地区、专项控制与扩展。一个服务可拆成域名、正则、IPv4 和 IPv6 多个内联组。不同服务可能共享域名或网段，匹配条件数不等于独立网站数。

| 文件或目录 | 用途 |
| --- | --- |
| `data/catalog.csv` | 本次完整包的可选项、默认值、允许出口和有效期。更新缓存后用 `-FindRule` 查询当前目录。 |
| `data/bindings.json` | 核心 SRS 路径、复用关系和端口条件。UDP 443 只记录为可选传输条件，不全局阻断。Mihomo 通过已知域名和端口处理 STUN，不能识别所有自定义端口。 |
| `data/checks.json`、`data/reachability.json` | 首条匹配、需依赖 IP 的样本、各平台能命中的具体例子。 |
| `policy/` 与 `tests/` | 校园例外、DNS 分类、优先级、公开测试样本。 |
| `tools/`、`source.zip` | 构建程序与同次发行的可编辑数据、输入清单和上游原件。 |

上游旧版本可能转为草稿。需要复现时，请保留同批次的四个发布附件。用对应的源代码，在仓库目录执行 `python -B -m tools.audit_bundle dist --run 8`，其中 `dist` 放四个原始附件，将 `8` 换成发布标签末尾 `-r` 后的运行编号。

[发布核验](./tools/audit_bundle.py)会比对归档策略和同批路由器包，读取已解码的分组，重建模板、覆盖报告与离线目录，并与 Windows 包逐项核对。还会从 `source.zip` 留存的同批 `source.tar.gz` 重新读取公共服务样本，用还原的模板逐项复核首条命中报告。该步骤无需连接校园网、修改代理或重新下载规则。若需从二进制开始重建，请参阅 [构建脚本](./tools/build.py) 和 [发布脚本](./tools/publish.py)。

构建使用官方 sing-box 1.14.9 读取 SRS，核对 GeoData、扩展分片、许可和 SHA-256。生成的 YAML 直接内联，运行时无需下载 GeoSite、GeoIP 或外部规则文件。Windows PowerShell 5.1、PowerShell 7、Mihomo 1.19.33 和 1.19.36 在模拟双网卡上离线验证。实际出口、认证和计费仍需在两条真实线路上核对。

[使用说明](./使用说明.txt) · [第三方声明](./THIRD_PARTY_NOTICES.md) · [IP Geolocation by DB-IP](https://db-ip.com/)
