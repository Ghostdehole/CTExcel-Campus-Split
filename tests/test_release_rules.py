"""Exercise content-addressed packages in memory with no network or external binaries."""
import gzip
from io import BytesIO
import json
from pathlib import Path
import tarfile
from unittest import TestCase
from unittest.mock import patch

from tools import release_rules as rr

TAG = "rules-202612252203-665b44bf4f3f"


def package(fault=None):
    rules, policy = rr.digest(b"srs"), rr.digest(b"policy")
    objects = {rules: b"srs", policy: b"policy"}
    links = {"policy.json": policy, "sing-box/PfWechat.srs": rules}
    table = {"geosite-cn": rules}
    if fault == "path":
        links["split/../x.srs"] = rules
    if fault == "non-srs":
        table["geosite-cn"] = policy
    if fault == "orphan":
        objects[rr.digest(b"unlinked")] = b"unlinked"
        table["geosite-cn"] = rr.digest(b"unlinked")
    layout = json.dumps({"schema": 2, "canonical_tag": TAG, "links": links, "selectors": table}).encode()
    rows = [("layout.json", layout)] + [("objects/"+k, v) for k, v in objects.items()]
    if fault == "order":
        rows.reverse()
    if fault == "duplicate":
        rows.append(rows[-1])
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, raw in rows:
            info = tarfile.TarInfo(name)
            if fault == "special" and name != "layout.json":
                info.type = tarfile.CONTTYPE
            info.size = len(raw)
            tar.addfile(info, BytesIO(raw))
        end = tar.offset
    data = stream.getvalue()
    if fault == "trailing":
        data += b"x" * 512
    if fault == "truncated":
        data = data[:end + 512]
    archive = gzip.compress(data)
    detail = {"sha256": rr.digest(archive), "bytes": len(archive), "layout_sha256": rr.digest(layout),
              "files": len(links), "objects": len(objects), "uncompressed_bytes": sum(map(len, objects.values())),
              "_selectors": len(table), "_policy_sha256": policy,
              "_selectors_sha256": rr.digest(json.dumps(table, separators=(",", ":")).encode())}
    return archive, detail


def policy():
    order, blobs = [], {}
    for part, names in (("names", ("PfWechat", "PfEducationBistu", "PfAdsSafe", "PfGithub", "firefox-canary")),
                        ("ranges", ("dns-public-world", "dns-public-cn", "cn-ip", "cn-supplement")),
                        ("transport", ("dot-doq", "stun-turn-ports"))):
        for key in names:
            directory = "network" if part == "transport" else "sing-box"
            filename = f"{directory}/{key}.srs"
            blobs[filename] = key.encode()
            action = "reject" if key in ("PfAdsSafe", "firefox-canary", "dot-doq") else "direct"
            row = {"id": key, "priority": len(order)+1, "part": part, "file": filename, "outbound": action}
            if part == "names":
                row["dns"] = "adg" if action == "direct" else "reject"
            if key == "firefox-canary":
                row["dns_rcode"] = "NXDOMAIN"
            order.append(row)
    return blobs, {"order": order, "schema": 2, "final": "default", "dns_final": "remote"}


class RuleTests(TestCase):
    def test_unpack_verifies_full_object_graph(self):
        archive, detail = package()
        self.assertEqual(rr.unpack(archive, TAG, detail),
                         {"policy.json": b"policy", "sing-box/PfWechat.srs": b"srs"})
        for fault in ("path", "non-srs", "orphan", "duplicate", "order", "special", "trailing", "truncated"):
            damaged, signed = package(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                rr.unpack(damaged, TAG, signed)
        for field in ("sha256", "layout_sha256", "_selectors_sha256", "_policy_sha256",
                      "files", "objects", "uncompressed_bytes", "_selectors"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rr.unpack(archive, TAG, {**detail, field: 0})

    def test_policy_rejects_swapped_file_and_ignored_conditions(self):
        blobs, doc = policy()
        blobs["policy.json"] = json.dumps(doc).encode()
        self.assertEqual(rr.read_order(blobs), doc["order"])
        for change in ({"file": "sing-box/PfGithub.srs"}, {"priority": True}, {"invert": True},
                       {"dns": "remote"}, {"part": "ranges"}):
            bad = [{**doc["order"][0], **change}, *doc["order"][1:]]
            blobs["policy.json"] = json.dumps({**doc, "order": bad}).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                rr.read_order(blobs)

    @patch.object(rr.subprocess, "check_output", return_value=b"sing-box version 1.14.9\n")
    def test_full_decode_deduplicates_and_selected_decode_still_scopes_files(self, version):
        def decompile(command, **kwargs):
            inp, output = Path(command[3]), Path(command[5])
            self.assertEqual(inp.stem, rr.digest(inp.read_bytes()))
            output.write_text('{"rules":[{"domain":"example.test"}]}', encoding="utf-8")

        blobs = {"sing-box/"+n+".srs": b"shared" for n in rr.EXTRA}
        blobs.update({"split/A.names.srs": b"selected", "network/B.srs": b"other", "notes.json": b"{}"})
        with patch.object(rr.subprocess, "run", side_effect=decompile) as run:
            all_rules = rr.decode(__file__, blobs)
            self.assertEqual(set(all_rules), blobs.keys() - {"notes.json"})
            self.assertEqual(run.call_count, 3)
            run.reset_mock()
            subset = rr.decode(__file__, blobs, [{"file": "split/A.names.srs"}])
            self.assertEqual(set(subset), all_rules.keys() - {"network/B.srs"})
            self.assertEqual(run.call_count, 2)
