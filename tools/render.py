"""Render a readable, offline template. Generate.ps1 fills only machine-specific slots."""
from .project import DNS
from .release_rules import require


def render(tag, groups, instructions):
    providers, dns, real, rules, resolved = [], [], [], [], []
    anchors = set()
    for name, group in groups.items():
        behavior = group["behavior"]
        providers.extend([f"  {name}:", "    type: inline", f"    behavior: {behavior}", "    payload:"])
        providers.extend("      - '" + value.replace("'", "''") + "'" for value in group["payload"])
    for slot in instructions:
        target = slot["route"]
        if "ports" in slot:
            rules.extend(f"  - DST-PORT,{n},{target}" for n in slot["ports"])
            continue
        name = slot["provider"]
        group = groups[name]
        behavior = group["behavior"]
        action = f"  - RULE-SET,{name},{target}"
        if behavior == "ipcidr":
            # First pass is strictly for already available destination addresses.
            # Resolve only after *all* domain rules, via the default roaming resolver.
            rules.append(action + ",no-resolve")
            if slot["lookup"]:
                resolved.append(action)
            continue
        rules.append(action)
        key = DNS[target]
        policy = f"    'rule-set:{name}': "
        if key in anchors:
            dns.append(policy + "*" + key)
        else:
            anchors.add(key)
            dns.append(policy + "&" + key)
            dns.append("      - 'rcode://name_error'" if key == "blocked" else "# @" + key + "@")
        mode = "real-ip" if slot["real"] else "fake-ip"
        real.append(f"    - 'RULE-SET,{name},{mode}'")
    require(anchors == set(DNS.values()), "Missing DNS policy anchor")
    require(len(real) >= 4 and resolved, "Missing policy section")
    sections = [
        f"""# CTExcel Campus Split
# Ghostdehole/routing-rules {tag}
# 本文件由 Generate.cmd 按本机网络生成。请勿公开分享含网卡与 DNS 的个人副本。
# IP Geolocation by DB-IP https://db-ip.com/ · 规则改编及各上游许可见 THIRD_PARTY_NOTICES.md。
mode: rule
mixed-port: 7897
allow-lan: false
log-level: info
ipv6: true
profile:
  store-fake-ip: true

proxies:
# @interfaces@

tun:
  enable: true
  stack: mixed
  auto-route: true
  auto-detect-interface: false
  strict-route: true
  dns-hijack:
    - any:53
    - tcp://any:53
  inet6-address:
    - fdfe:dcba:9876::1/126
  route-exclude-address:
# @exclude@

dns:
  enable: true
  ipv6: true
  ipv6-timeout: 1500
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fdfe:dcba:9876::1/64
  fake-ip-filter-mode: rule
  fake-ip-filter:""",
        *real,
        """    - MATCH,fake-ip
  # 未知域名用热点解析，保留两个地址族供最后的 IP 判断。
  nameserver: &bootstrap
# @bootstrap@
  nameserver-policy:""",
        *dns,
        """
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
# @skip@
  sniff:
    HTTP:
      ports: [80, 8080]
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]

rules:
# @local@""",
        *rules,
        "# @unsupported@",
        "  # 未知域名最后才按真实 IP 判断归属。",
        *resolved,
        "  - MATCH,CTExcel热点",
        "",
        "rule-providers:",
        *providers,
    ]
    return "\n".join(sections) + "\n"
