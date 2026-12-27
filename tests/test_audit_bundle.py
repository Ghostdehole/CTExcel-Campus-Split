"""Check the archive as a user will receive it. No release API or disk extraction."""
from hashlib import sha256
from io import BytesIO
from unittest import TestCase
from zipfile import ZipFile, ZipInfo

from tools.audit_bundle import _inventory, _providers, _runtime, _windows
from tools.choices import as_csv


def package(entries, mode=0o100644):
    buf = BytesIO()
    with ZipFile(buf, "w") as z:
        for filename, data in entries.items():
            row = ZipInfo(filename)
            row.external_attr = mode << 16
            z.writestr(row, data)
    return ZipFile(buf, "r")


class ArchiveChecks(TestCase):
    def test_selection_time_limits_must_match_the_archived_source(self):
        start, end = "2031-01-01T00:00:00Z", "2031-01-02T00:00:00Z"
        groups, options = {}, []
        for name in ("phishing-active", "gateway-threat-ipv4", "threat-medium", "threat-mini", "balanced-combined"):
            fallback = ["global-pro", "cn-app-lite"] if name == "balanced-combined" else []
            groups[name] = dict(choices=["reject"], validity=dict(source_utc=start, expires_utc=end, on_expiry=fallback))
            options.append(dict(id="ext:" + name, source_utc=start, expires=end,
                                fallback=["ext:" + key for key in fallback]))
        index = dict(groups=groups)
        _windows(dict(options=options), index)
        for field, value in (("source_utc", end), ("expires", start), ("fallback", [])):
            changed = [*options[:-1], {**options[-1], field: value}]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "protection windows"):
                _windows(dict(options=changed), index)
        for changed in (options[:-1], options + options[:1], options + [dict(id="extra", expires=end)]):
            with self.assertRaisesRegex(ValueError, "protection windows"):
                _windows(dict(options=changed), index)

    def test_allowlist_and_regular_files(self):
        good = {"Generate.ps1": b"content", "data/rules.template": b"payload"}
        with package(good) as z:
            _inventory(z, good)
        for other in ({"Choices.txt": b"personal"}, {"data/rules.template": b""},
                      {"../outside": b"bad"}, {"Generate.PS1": b"alias"}):
            with self.subTest(other=other), package({**good, **other}) as z, self.assertRaises(ValueError):
                _inventory(z, good)
        with package(good, 0o120777) as z, self.assertRaises(ValueError):
            _inventory(z, good)

    def test_windows_script_and_bom(self):
        source = {"file.ps1": b"\xef\xbb\xbf# test\n"}
        with package({"file.ps1": b"\xef\xbb\xbf# test\r\n"}) as z:
            _runtime(z, source)
        for data in (b"# test\r\n", b"\xef\xbb\xbf# test\n", b"\xef\xbb\xbf# changed\r\n"):
            with package({"file.ps1": data}) as z, self.assertRaises(ValueError):
                _runtime(z, source)

    def test_provider_metadata_references_and_csv(self):
        body = b"#" * 1_000_000 + b"\nrule-providers:\n  alpha:\n    type: inline\n"
        selection = dict(ip=[], plan=[{"provider": "alpha"}], options=[
            dict(id="A", title="Alpha", current="campus", via=["campus"], anchor="", parts=["alpha"])])
        meta = dict(selection=selection, template=dict(bytes=len(body), sha256=sha256(body).hexdigest()),
                    counts=dict(providers=1, active_providers=1))
        files = {"data/rules.template": body, "data/catalog.csv": as_csv(selection)}
        with package(files) as z:
            _providers(z, meta)
            selection["ip"] = ["missing"]
            with self.assertRaisesRegex(ValueError, "inventory"):
                _providers(z, meta)
            selection["ip"] = []
            selection["options"][0]["anchor"] = "disabled"
            with self.assertRaisesRegex(ValueError, "anchor"):
                _providers(z, meta)
            selection["options"][0]["anchor"] = ""
        with package({**files, "data/catalog.csv": b"missing"}) as z, self.assertRaisesRegex(ValueError, "Catalog"):
            _providers(z, meta)
        with package({**files, "data/rules.template": body.replace(b"alpha", b"omega")}) as z:
            with self.assertRaisesRegex(ValueError, "metadata"):
                _providers(z, meta)
