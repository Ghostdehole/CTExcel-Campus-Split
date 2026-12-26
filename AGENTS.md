# CTExcel Campus Split 维护约定

本项目服务于 Windows 电脑上的两条独立物理线路。默认校园网有线接入，CTExcel 漫游热点通过 Wi-Fi 接入。只生成绑定网卡的 Mihomo YAML。别把路由器的节点、第三方机场分组、个人网卡、域名历史或订阅写进仓库。

## 先判断变更是否适合双线

- 校内认证、私网、单标签主机和 edu.cn 用校内解析。校内、微信、已知加密 DNS 和国内通话保护优先于通用端口与宽泛品牌。热点本地网段由热点接口处理。
- 国内服务、镜像和已核实的国内下载优先校园网。海外和未知解析用热点，保留域名未命中后的地址判断及热点兜底。分开处理游戏商店、登录、国内下载和全球下载。不得把共享 CDN 的所有地址都划到校园网。
- 平台改原位，扩展读取同版 selections.json 的顺序和 before。检查别名、互斥、过期和地区优先级。域名路由、DNS、Fake-IP 和首条匹配必须一致。广告例外只排除广告命中，独立安全列表继续适用。
- 默认交付完整内联目录，允许仅导出已启用的集合。关闭的扩展不能影响默认分流。校验两个输出头部与每个保留的规则集完全相同。选择预设时回放 Steam 大陆下载、全球下载、社区、登录与 Windows 更新。
- 网络变化要求重新生成并导入。不要自动打开代理、TUN、改 DNS、启动下载或替换用户在用的配置。日常检查使用合成网卡和 Mihomo 的离线配置测试，不能据此声称实际出口或流量账单已验证。

## 数据与发布

1. 上游只使用 Ghostdehole/routing-rules 已发布的同一版输入。核验 API 元数据、回执、SHA-256、大小、来源、分片、例外与许可。新增类别需要审查语义。不支持的匹配条件不得静默忽略。
2. 固定策略放 policy/。公共回归样本放 tests/，附出处。动态大文件随 Release 发布，程序使用 data/ 或已验证的 .rules-cache/current.zip。源码分支不提交生成物、个人 Choices.txt 或编译器。
3. 修改运行时或交付物时，同步 tools/bundle.py 白名单、tools/audit_bundle.py、README、使用说明和回归。PowerShell 5.1 脚本使用 UTF-8 BOM 和 CRLF。不要改写许可原文的换行。
4. 先运行 `python -B -m unittest discover -s tests -p "test_*.py"`。Windows 双版本与两套核心的完整命令见 .github/workflows/split.yml。验证选择、规则更新失败、网段重叠、第三张网卡、单栈和双栈组合。检查不同配置下的 DNS 与路由首条命中，包括误杀、绕行和额外漫游成本。
5. 构建命令为 `python -B -m tools.build --core .tools/sing-box.exe --run 1`。使用空的构建输出目录。同版 source.zip 的 source/upstream、source/upstream-meta.json 和 source/guards 可分别作为 --pinned、--metadata 和 --guards 参数。发布前运行 `python -B -m tools.audit_bundle dist --run 1`，正式版 run 使用 Actions 的运行编号。
6. 仅主分支通过检查后可发布。构建或校验失败保留上次可用版本。不要把下载到的上游脚本当作本机可执行代码，不自动改动路由器、校园认证或 Clash Verge 的持久设置。
7. GitHub 刚创建的草稿可能暂时不在列表中。使用创建响应返回的 ID 上传和发布，只有读操作可以自动重试。重新运行失败的发布作业时先核对已存在的草稿和附件，只补齐缺失文件。任何摘要、所有者或提交冲突都应停止。
