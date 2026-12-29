"""Small offline archive fixtures for the opt-in GeoData conversion."""
from hashlib import sha256
from io import BytesIO
import json
import re
from pathlib import Path
import tarfile
from unittest import TestCase
from unittest.mock import patch

from tools.inline_geo import ARCHIVE, to_inline
from tools.project import convert_name


def archive(providers, *, members=None, extra=None, enabled=False, omit=None):
    tag = "rules-202612252203-665b44bf4f3f"
    records = {name: {"providers": {mode: {} for mode in modes}, "members": (members or {}).get(name, 1)}
               for name, modes in providers.items()}
    files = {name + ".srs": b"SRS\x02test" for name in records if name != omit}
    files["NOTICES.txt"] = b"fixture"
    files["index.json"] = json.dumps({"canonical_tag": tag, "enabled": enabled,
                                     "labels": records}).encode()
    if extra:
        files[extra] = b"SRS\x02extra"
    files["SHA256SUMS"] = "".join(
        f"{sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items())
    ).encode()
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as bundle:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            bundle.addfile(entry, BytesIO(data))
    blob = output.getvalue()
    detail = {"asset": ARCHIVE, "canonical_tag": tag, "bytes": len(blob),
              "sha256": sha256(blob).hexdigest(), "files": len(files)}
    native = {"srs": len(records), "archive": {"srs": detail}}
    return {ARCHIVE: blob, "router-manifest.json": json.dumps(
        {"canonical_tag": tag, "native": native}).encode()}


class InlineGeoTests(TestCase):
    def test_split_and_preserve_expressions(self):
        src = {"geosite-demo@!cn": ["domain", "residual"], "geoip-aa": ["ipcidr"],
               "geosite-demo@ads": ["residual"]}
        pattern = r"^[a-z]{1,3}\.example$"
        decoded = {
            "geosite-demo@!cn.srs": [{"domain_regex": [pattern]},
                                     {"domain": ["a.example", "a.example"]},
                                     {"domain_suffix": "a.example"}],
            "geoip-aa.srs": [{"ip_cidr": ["192.0.2.0/24", "2001:db8::/48"]}],
            "geosite-demo@ads.srs": [{"domain_regex": pattern}],
        }
        core = Path("offline-test-core")
        raw = archive(src, members={"geosite-demo@!cn": 3, "geoip-aa": 2})
        with patch("tools.inline_geo.release_rules.decode", return_value=decoded) as decode:
            groups, labels = to_inline(raw, core)
        decode.assert_called_once_with(core, {k: b"SRS\x02test" for k in decoded}, order=None)
        self.assertEqual(set(labels), set(src))
        self.assertEqual(len(groups), 4)
        self.assertEqual(len(labels["geosite-demo@ads"]), 1)
        exact, regex = labels["geosite-demo@!cn"]
        self.assertEqual(groups[exact], {"behavior": "domain", "payload": ["+.a.example", "a.example"]})
        self.assertEqual(groups[regex], {"behavior": "classical",
                                         "payload": [convert_name("domain_regex", pattern)[1]]})
        self.assertNotIn(",", groups[regex]["payload"][0].split(",", 1)[1])
        self.assertEqual(groups[labels["geoip-aa"][0]],
                         {"behavior": "ipcidr", "payload": ["192.0.2.0/24", "2001:db8::/48"]})
        self.assertNotEqual(labels["geosite-demo@ads"][0], regex)

    def test_escaping_is_injective_and_deterministic(self):
        keys = ["geosite-a@cn", "geosite-a_at_cn", "geosite-a@!cn",
                "geosite-a_at__not_cn", "geosite-a!cn", "geosite-a_not_cn"]
        decoded = {key + ".srs": [{"domain": "example.org"}] for key in keys}
        with patch("tools.inline_geo.release_rules.decode", return_value=decoded):
            a = to_inline(archive({key: ["domain"] for key in keys}), Path("."))
            b = to_inline(archive({key: ["domain"] for key in reversed(keys)}), Path("."))
        self.assertEqual(json.dumps(a), json.dumps(b))
        groups, labels = a
        self.assertEqual(len(groups), len(keys))
        self.assertEqual({row[0] for row in labels.values()}, set(groups))
        for name in groups:
            self.assertRegex(name, r"^geo-[a-z0-9_-]+$")

    def test_unsafe_member_or_wrong_inventory_never_reaches_compiler(self):
        records = {"geosite-fixture": ["domain"]}
        bad = [archive(records, extra="../escaped.srs"),
               archive(records, extra="unlisted.srs"),
               archive(records, omit="geosite-fixture"),
               archive(records, enabled=True),
               archive({"geosite-two@@cn": ["domain"]})]
        with patch("tools.inline_geo.release_rules.decode") as decode:
            for raw in bad:
                with self.subTest(size=len(raw[ARCHIVE])), self.assertRaises(ValueError):
                    to_inline(raw, Path("."))
        decode.assert_not_called()

    def test_geosite_keywords_remain_literal_substrings(self):
        label = "geosite-category-ads-all"
        tokens = ["-ad.sm.cn", "-ad.video.yximgs.com", "-ad.wtzw.com",
                  "-be-pack-sign.pglstatp-toutiao.com"]
        data = archive({label: ["domain", "residual"]}, members={label: 5})
        values = [{"domain": "fixture.example"}, {"domain_keyword": tokens}]
        with patch("tools.inline_geo.release_rules.decode", return_value={label + ".srs": values}):
            groups, labels = to_inline(data, Path("."))
        domain, classical = labels[label]
        self.assertEqual(groups[domain]["payload"], ["fixture.example"])
        expressions = groups[classical]["payload"]
        self.assertEqual(len(expressions), len(tokens))
        for token in tokens:
            pattern = token.replace(".", r"\.")
            self.assertIn("DOMAIN-REGEX," + pattern, expressions)
            for name in (token, "cdn" + token, "cdn" + token + ".example",
                         token.lstrip("-"), "cdn" + token.replace(".", "x", 1)):
                self.assertEqual(bool(re.search(pattern, name)), token in name)

    def test_keyword_projection_rejects_unsafe_terms_and_wrong_providers(self):
        for value in ("", ".*", "ad?", "x,y", "upper.CN", "a\nb", "x'other", "a" * 64,
                      "a..b", "中文", "----", [], 1):
            with self.subTest(value=value), patch("tools.inline_geo.release_rules.decode",
                    return_value={"geosite-demo.srs": [{"domain_keyword": value}]}):
                with self.assertRaises(ValueError):
                    to_inline(archive({"geosite-demo": ["residual"]}), Path("."))
        for label in ("geoip-demo", "geosite-demo"):
            with self.subTest(label=label), patch("tools.inline_geo.release_rules.decode",
                    return_value={label + ".srs": [{"domain_keyword": "-ad.sm.cn"}]}):
                with self.assertRaises(ValueError):
                    to_inline(archive({label: ["domain"]}), Path("."))
        with self.assertRaises(ValueError):
            convert_name("domain_keyword", "unapproved")

    def test_lossy_or_malformed_rules_are_rejected(self):
        raw = archive({"geosite-demo": ["domain"]})
        for rows in ([], [{"ip_cidr": "192.0.2.0/24"}], [{"domain": []}],
                     [{"domain": ["a.example", "b.example"]}],
                     [{"domain": "unsafe\n.example"}], [{"domain": "example.org", "port": 80}],
                     [{"domain_regex": "test,invalid"}], [{"domain_regex": "^test$"}]):
            with self.subTest(rows=rows), patch("tools.inline_geo.release_rules.decode",
                                               return_value={"geosite-demo.srs": rows}):
                with self.assertRaises(ValueError):
                    to_inline(raw, Path("."))
        with patch("tools.inline_geo.release_rules.decode", return_value={}):
            with self.assertRaisesRegex(ValueError, "Incomplete GeoData decode"):
                to_inline(raw, Path("."))
