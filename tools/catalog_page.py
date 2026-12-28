"""Render a portable, read-only index from the actual Windows template."""
from base64 import b64encode
from hashlib import sha256
import json
import re

from .choices import INTERFACES
from .project import ROOT
from .release_rules import require


HEADER = re.compile(rb"(?m)^  ([a-z0-9_-]+):\n    type: inline\n    behavior: (domain|ipcidr|classical)\n    payload:\n")
# These labels describe non-selectable parts of the campus plan. Provider
# names, routing decisions and payload counts always come from this build.
TITLES = {
    "campus-private-ip": "私网与本地地址", "local-net": "校内名称与教育网",
    "pfwechat": "微信 · 消息、支付与通话", "pfeducationbistu": "北京信息科技大学",
    "pfeducationchaoxing": "超星学习通", "pflocaldirect": "本地直连",
    "rtc-cn": "国内通话与 STUN", "rtc-world": "海外通话与 STUN",
    "dns-cn": "国内公共加密 DNS", "dns-roaming": "海外公共加密 DNS",
    "firefox-canary": "Firefox 加密 DNS 提示", "education-direct": "国内高校",
    "campus-cn": "校园服务", "academic-cn": "国内学术服务", "academic-global": "国际学术服务",
    "microsoft-download-cn": "Windows 更新与微软下载", "apple-cn": "苹果中国",
    "game-launch-cn": "国内游戏启动与下载", "game-mihoyo-cn": "米哈游国服",
    "game-netease-cn": "网易游戏", "game-tencent-cn": "腾讯游戏",
    "anticheat-cn": "国内游戏反作弊", "games-cn": "国内游戏", "mirrors-cn": "国内镜像站",
    "video-cn": "国内视频", "sport-cn": "国内体育", "storage-cn": "国内存储与网盘",
    "ads-cn-extra": "国内应用广告增强", "ext-ad-guard-cn": "广告例外 · 分片 1",
    "ext-ad-guard-world": "广告例外 · 分片 2", "payment-cn": "国内支付", "bank-cn": "国内银行",
    "net-check-cn": "国内联网检测", "gov-direct": "国内政务", "ai-cn": "国内 AI",
    "ai-global": "海外 AI", "cn-ip": "大陆 IP 兜底", "cn-supplement": "大陆补充集",
}


def _preset():
    result = {}
    for line in (ROOT / "Choices.metered.txt").read_text(encoding="utf-8-sig").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            key, value = (v.strip() for v in line.split("=", 1))
            require(key not in result, "Duplicate metered choice")
            result[key] = value
    return result


def inventory(metadata, availability, witnesses, template, preset):
    """One row per provider. Never confuse optional membership with a live route."""
    selection, counts = metadata["selection"], metadata["counts"]
    active = {r["provider"]: r["route"] for r in selection["plan"] if "provider" in r}
    options = {r["id"]: r for r in selection["options"]}
    linked = {name: row for row in options.values() for name in row["parts"]}
    require(len(options) == len(selection["options"])
            and len(linked) == sum(len(o["parts"]) for o in options.values()),
            "Ambiguous catalog choice")
    require(all(k in options and v in options[k]["via"] for k, v in preset.items()),
            "Unknown metered choice")
    guards = set(availability["guards"])
    aliases = availability["equivalents"]
    extra = linked.keys() - active.keys()
    names = [*active, *(k for k in linked if k in extra), *sorted(aliases), *sorted(guards)]
    headers = list(HEADER.finditer(template))
    parts = {}
    for i, match in enumerate(headers):
        end = headers[i+1].start() if i+1 < len(headers) else len(template)
        parts[match[1].decode()] = (match[2].decode(), template.count(b"\n", match.end(), end))
    require(len(headers) == len(set(names)) == len(names) == counts["providers"]
            and set(names) == parts.keys() and len(extra) == availability["optional"]
            and len(active) == availability["active"] == counts["active_providers"]
            and set(aliases.values()) <= extra, "Offline catalog inventory mismatch")
    rows = []
    for name in names:
        kind, number = parts[name]
        option = linked.get(aliases.get(name, name), {})
        key = option.get("id", "")
        title = option.get("title") or TITLES.get(re.sub(r"-(?:v4|v6|pattern)$", "", name), name)
        route = active.get(name, "")
        if name in linked:
            require(option["current"] == (INTERFACES[route] if route else "off"), "Incorrect default " + name)
        role = "guard" if name in guards else "alias" if name in aliases else "on" if route else "off"
        rows.append([name, title, key, kind, number, route, role, option.get("via", []),
                     witnesses.get(name, ""), preset.get(key, ""), option.get("expires", ""),
                     aliases.get(name, ""), option.get("covered_by", []), option.get("witness", ""),
                     option.get("source_utc", "")])
    require(sum(r[4] for r in rows) == counts["matchers"]
            and sum(r[4] for r in rows if r[5]) == counts["active_matchers"], "Catalog payload count mismatch")
    return {"release": metadata["release"], "rows": rows, "preset": len(preset),
            "pairs": selection["aliases"], "exclusive": selection["exclusive"]}


def directory(metadata, availability, witnesses, template):
    records = inventory(metadata, availability, witnesses, template, _preset())
    # JSON in a script element is raw text. Never let a remote label end the
    # data block, and allow execution of only the fixed local script.
    data = json.dumps(records, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    page = (ROOT / "tools/catalog.html.in").read_text(encoding="utf-8")
    script, = re.findall(r"<script>(.*?)</script>", page, re.S)
    checksum = b64encode(sha256(script.encode()).digest()).decode("ascii")
    return page.replace("__DIGEST__", checksum).replace("__PAYLOAD__", data).encode()
