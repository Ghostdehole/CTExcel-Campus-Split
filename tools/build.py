"""Build both Windows exports from a single sealed routing-rules publication."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import tempfile

from . import extensions, geodata, inline_geo
from .bundle import APP, bundle, dumps
from .catalog import audit_availability, complete_core
from .catalog_page import directory
from .check_addresses import check_addresses
from .check_notices import check_notices
from .choices import as_csv, choices, protect_exceptions
from .fetch_release import fetch_release
from .project import ROOT
from .publish import INPUTS, upstream_provenance
from .reachability import reachability
from .release_rules import decode, digest, read_order, read_pinned, require, unpack
from .render import render
from .selection_order import align_options
from .storage import project_storage
from .verify import verify


def coverage(meta, report):
    counts, stats = meta["counts"], report["regression"]
    rows = [("regional", "地区边界"), ("services", "公共服务"), ("cases", "校园双线与高频业务")]
    if "critical" in stats:  # Reproduce older signed-off archives without this additional breakdown.
        rows.append(("critical", "其中必须显式命中热点的关键服务"))
    if "app_endpoints" in stats:
        rows.append(("app_endpoints", "海外应用精确主机"))
    services = stats["services"]
    additions = (f"公共服务包含 {services['baseline']} 个固定样本和当批基线外的 {len(services['added'])} 个主机。"
                 "观察样本只检查是否误拒。未命中域名的主机另列，不计入已确定的热点出口。\n\n"
                 if "baseline" in services else "")
    inventory = report["availability"]
    priority = report["choice_priority"]
    return f"""# 双线分流覆盖报告

双线版本 `{meta['release']}` · {upstream_provenance(meta['upstream'])}

| 项目 | 数量 |
| --- | ---: |
| 核心 SRS 逻辑路径 | {counts['srs']:,} |
| 平台服务 | {counts['services']:,} |
| 固定保护 | {counts['protected']} |
| 默认关闭的专项控制 | {counts['controls']} |
| GeoSite 与 GeoIP 标签 | {counts['geo_labels']:,} |
| 可选扩展 | {counts['extension_groups']:,} |
| 完整 YAML 的内联规则集 | {counts['providers']:,} |
| 默认引用的规则集 | {counts['active_providers']:,} |
| 另可按需选择 | {inventory['optional']:,} |
| 已逐条核对的等价分组 | {len(inventory['equivalents']):,} |
| 构建时使用的广告例外组 | {len(inventory['guards']):,} |
| 全量匹配条件 | {counts['matchers']:,} |
| 默认引用的匹配条件 | {counts['active_matchers']:,} |
| 路由 / DNS 策略 | {stats['rules']:,} / {stats['dns_rules']:,} |

打开同目录的 [双线规则目录](catalog.html) 可按默认出口、分类和省流预设查找。完整目录由默认引用、按需选择、等价分组和广告例外四部分组成。等价分组复用已有 Geo 选项，广告例外只用于校正有关拦截表。

按默认顺序单独插入时，可证明有 {priority['before']:,} 项会被前置规则完全覆盖。已为其中 {len(priority['moved']):,} 项调整显式选择时的插入位置，保留更早的具体服务和保护规则。另有 {len(priority['covered']):,} 项仍由前置规则接管，详见目录提示与 checks.json。未调整默认出口。这项检查只报告能证明的完全覆盖，不推断不同正则之间的包含关系。

规则集有父子层级，多个服务也可能共享域名或网段。匹配条件按各组实际载荷计数，不代表互不重复的网站数量。地址和域名分开处理，协议端口条件独立于规则集。未开启的规则不会抢先决定出口。

| 首条匹配回放 | 主机 | 域名直接决定 | 需要 IP 或最终兜底 |
| --- | ---: | ---: | ---: |
""" + "".join(f"| {label} | {stats[k]['hosts']} | {stats[k]['explicit']} | {stats[k]['fallback_count']} |\n"
              for k, label in rows) + f"""
{additions}另回放了 {report['addresses']['tested']} 个 IP 与端口样本。首条命中证据见 reachability.json，未显式命中的名单见 checks.json。未知域名通过热点 DNS 解析，随后按地址判断，最终兜底走热点。测试不代表特定校园网络、运营商线路或应用一定可用。
"""


def stats_for(groups, active, rep, geo, ext, regression):
    names = {s["provider"] for s in active if "provider" in s}
    counts = {k: rep[k] for k in ("srs", "objects", "platforms", "services", "protected", "controls")}
    counts.update({k: regression[k] for k in ("providers", "active_providers", "matchers", "active_matchers")})
    counts.update(geo_labels=len(geo), extension_groups=len(ext),
                  primary=sum(not g.startswith(("ext-", "geo-")) for g in groups),
                  geo_providers=sum(g.startswith("geo-") for g in groups),
                  extension_providers=sum(g.startswith("ext-") for g in groups))
    for key, chosen in (("all", groups.keys()), ("active", names)):
        kinds = Counter()
        for name in chosen:
            kinds[groups[name]["behavior"]] += len(groups[name]["payload"])
        counts[key + "_conditions"] = dict(sorted(kinds.items()))
    require(counts["providers"] == len(groups) and counts["active_providers"] == len(names)
            and counts["srs"] >= 1300 and counts["services"] >= 1100 and counts["geo_labels"] >= 2100
            and counts["extension_groups"] >= 135 and counts["matchers"] >= 3_000_000
            and counts["active_matchers"] >= 280_000, "Material coverage loss, stop before publication")
    return counts


def assemble(raw, meta, detail, core, run, work, out, cache=None):
    tag = meta["tag"]
    require(raw.keys() == INPUTS and 0 < run < 10**18, "Incomplete edition or invalid run")
    blobs = unpack(raw["router.tar.gz"], tag, detail)
    order = read_order(blobs)
    report = {"notices": check_notices(ROOT, raw, blobs)}
    print("Release, manifests, licenses and source hashes OK", tag, flush=True)
    guards = extensions.fetch_guards(raw, cache)
    ext_data = {**raw, **guards}
    ext_index = json.loads(raw["extensions-index.json"])
    ext_report = extensions.inventory(ext_data)[1]
    geo_report = geodata.inventory(raw)[1]
    report.update(geodata=geo_report["counts"], extensions=ext_report["counts"])
    print("Verified native labels and extension partitions. Decoding core SRS.", flush=True)
    decoded = decode(core, blobs)
    groups, instructions, mapping = complete_core(raw, blobs, order, decoded)
    core_text = render(tag, groups, instructions)
    (work / "core.template").write_bytes(core_text.encode())
    primary = len(groups)
    print("Core inline groups", primary, "decoding all geographic labels", flush=True)
    geo, geo_labels = inline_geo.to_inline(raw, core)
    ext, ext_labels = extensions.to_inline(ext_data)
    report["ad_guards"] = protect_exceptions(ext, ext_labels, ext_index)
    require(not groups.keys() & (geo.keys() | ext.keys()) and not geo.keys() & ext.keys(),
            "Overlapping provider identifiers")
    groups.update(geo)
    groups.update(ext)
    options = choices(mapping, groups, geo_labels, ext_labels, ext_index, ext_report["groups"])
    options["plan"] = instructions
    project_storage(groups, options)
    report["availability"] = audit_availability(groups, options)
    report["choice_priority"] = align_options(groups, options, app_endpoints=ext_report["app_endpoints"],
                                               extension_groups=ext_index["groups"])
    print("Verifying domain, network and DNS priority", len(groups), flush=True)
    template = render(tag, groups, instructions)
    require(template.startswith(core_text), "The optional catalog changed active behavior")
    report["regression"] = verify(template, groups, instructions, ext_report["public_services"],
                                  ext_report["app_endpoints"])
    report["addresses"] = check_addresses(template, groups, instructions)
    reach = reachability(groups, instructions)
    report["reachability"] = {k: v for k, v in reach.items() if isinstance(v, int)}
    protected = {"pfeducationbistu", "pfeducationchaoxing", "pflocaldirect", "pfwechat"}
    require(not (set(reach["shadowed_platforms"] + reach["unproven_platforms"]) - protected),
            "A selectable service has lost all known paths to its exit")
    counts = stats_for(groups, instructions, mapping, geo_labels, ext_labels, report["regression"])
    require(primary == counts["primary"], "Ambiguous source prefix")
    body = template.encode()
    release = f"split-{tag[6:]}-r{run}"
    sources = {"schema": 1, "format": "ctexcel-inline-v1", "release": release, "upstream": meta,
               "template": {"bytes": len(body), "sha256": digest(body)},
               "guards": {k: digest(v) for k, v in sorted(guards.items())},
               "counts": counts, "selection": options}
    summary = coverage(sources, report)
    docs = {"coverage.md": summary.encode(), "checks.json": dumps(report),
            "reachability.json": dumps(reach), "bindings.json": dumps(mapping),
            "catalog.html": directory(sources, report["availability"], reach["witnesses"], body)}
    # Preserve human-editable material even if an upstream release is later retired.
    material = {"decoded/core.json": dumps(dict(sorted(decoded.items()))),
                "decoded/geodata.json": dumps(geo), "decoded/extensions.json": dumps(ext),
                **{"policy/" + k: v for k, v in blobs.items() if k.endswith(".json")}}
    bundle(out, sources, body, as_csv(options), raw, guards, docs, material)
    (work / "data").mkdir(exist_ok=True)
    for name, data in [("rules.template", body), ("sources.json", dumps(sources)), *docs.items()]:
        (work / "data" / name).write_bytes(data)
    print(summary)
    print(f"{APP} {(out / APP).stat().st_size} bytes", flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary_file:
            summary_file.write(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--out", type=Path, default=Path("dist"))
    parser.add_argument("--work", type=Path, default=Path("build"))
    parser.add_argument("--pinned", type=Path)
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--guards", type=Path)
    args = parser.parse_args()
    if bool(args.pinned) != bool(args.metadata):
        parser.error("Specify both --pinned and --metadata")
    require(not args.out.exists() or args.out.is_dir() and not any(args.out.iterdir()),
            "Refusing to overwrite an existing delivery")
    args.work.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        folder = args.pinned or Path(tmp) / "release"
        meta = (json.loads(args.metadata.read_bytes()) if args.pinned else
                fetch_release(folder, INPUTS))
        raw, detail = read_pinned(folder, meta)
        assemble(raw, meta, detail, args.core, args.run, args.work, args.out, args.guards)


if __name__ == "__main__":
    main()
