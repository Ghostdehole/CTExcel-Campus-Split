"""Offline GitHub state comparisons for the pre-build Actions job."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tools import check_update as check
from tools.fetch_release import API, WEB, _public

REPO = "repos/" + check.REPO
UPSTREAM = "repos/" + check.UPSTREAM
SHA = "a"*40
GUARDS = {"sing-box/ad-guard-cn.json": "a"*64, "sing-box/ad-guard-world.json": "b"*64}


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def digest(blob):
    return sha256(blob).hexdigest()


def upstream():
    groups = {
        "core": ("NOTICES.txt", "SHA256SUMS", "manifest.json", "catalog.json", "policy.json",
                 "tag-index.json", "geosite.dat", "geoip.dat", "platform-coverage.json"),
        "feed": ("NOTICES.txt", "SHA256SUMS", "router.tar.gz", "router-manifest.json", "coverage.json",
                 "cn-bgp-provenance.json", "geodata-mrs.tar.gz", "geodata-srs.tar.gz", "native-coverage.json"),
        "extensions": ("NOTICES.txt", "SHA256SUMS", "index.json", "source.tar.gz", "clients.tar.gz"),
    }
    files = {g: {n: _public(g, n) for n in names} for g, names in groups.items()}
    blobs = {n: n.encode() for names in files.values() for n in names.values()}
    blobs["subscriptions.html"] = b"directory"
    guards = [{"files": {"sing-box": {"path": k, "sha256": v}}} for k, v in GUARDS.items()]
    blobs["extensions-index.json"] = encode({"groups": {"balanced-combined": {"ad_guards": guards}}})
    hashes = {n: digest(v) for n, v in blobs.items()}
    tag = "rules-202612252203-" + hashes["SHA256SUMS"][:12]
    refs = {"canonical": tag, "commit": "b"*40, "feed": "feeds-"+tag[6:]+"-"+"c"*16,
            "extensions": "extensions-"+tag[6:]+"-"+"d"*16, "feed_index_sha256": "e"*64,
            "extensions_index_sha256": hashes["extensions-index.json"]}
    blobs["release.json"] = encode({"schema": 1, "files": files, "refs": refs, "sha256": hashes})
    assets = [{"name": k, "state": "uploaded", "id": i, "size": len(v), "digest": "sha256:"+digest(v),
               "url": API+"/assets/"+str(i), "browser_download_url": f"{WEB}/{tag}/{k}"}
              for i, (k, v) in enumerate(blobs.items(), 1)]
    latest = {"id": 100, "tag_name": tag, "draft": False, "prerelease": False,
              "published_at": "2026-12-26T13:09:34Z", "target_commitish": refs["commit"],
              "url": API+"/100", "assets": assets}
    pin = {"repo": check.UPSTREAM, "tag": tag, "release_id": latest["id"], "commit": refs["commit"],
           "published_at": latest["published_at"], "feed": refs["feed"], "extensions": refs["extensions"],
           "bytes": {k: len(blobs[k]) for k in check.INPUTS},
           "sha256": {k: digest(blobs[k]) for k in check.INPUTS}}
    return latest, pin, {a["id"]: blobs[a["name"]] for a in assets
                         if a["name"] in ("release.json", "extensions-index.json")}


class UpdateTests(TestCase):
    def setUp(self):
        self.output = Path(self.enterContext(TemporaryDirectory())) / "result"
        self.enterContext(patch.dict(os.environ, {"GH_TOKEN": "fake", "GITHUB_OUTPUT": str(self.output),
                                                 "GITHUB_EVENT_NAME": "schedule"}, clear=True))
        self.enterContext(patch.object(check.subprocess, "run", side_effect=self.github))
        self.enterContext(patch("builtins.print"))
        latest, self.pin, documents = upstream()
        self.tag = "split-" + self.pin["tag"][6:] + "-r42"
        self.main = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA}}
        self.row = {"tag_name": self.tag, "draft": False, "prerelease": False, "target_commitish": SHA,
                    "author": {"login": "github-actions[bot]"}}
        self.replies = {REPO: {"full_name": check.REPO, "default_branch": "main"},
                        REPO+"/git/ref/heads/main": self.main, REPO+"/releases/latest": self.row,
                        REPO+"/git/matching-refs/tags/"+self.tag: [
                            {"ref": "refs/tags/"+self.tag, "object": dict(self.main["object"])}],
                        UPSTREAM+"/releases/latest": latest}
        self.replies.update({f"{UPSTREAM}/releases/assets/{i}": raw for i, raw in documents.items()})
        self.seal(self.pin)

    def seal(self, pin, *, bad_checksums=False, **changes):
        source = encode({"release": self.row["tag_name"], "upstream": pin, "schema": 1,
                         "format": "ctexcel-inline-v1", "template": {"bytes": 30, "sha256": "c"*64},
                         "guards": GUARDS, "counts": {"rules": 25}, "selection": {"names": True}, **changes})
        blobs = {"sources.json": source, "source.zip": b"source", "CTExcel-Campus-Split.zip": b"app"}
        sums = "".join(f"{digest(v)}  {k}\n" for k, v in blobs.items()).encode()
        blobs["SHA256SUMS"] = sums*2 if bad_checksums else sums
        self.row["assets"] = []
        for i, (name, raw) in enumerate(blobs.items(), 1):
            self.row["assets"].append({"id": i, "name": name, "state": "uploaded",
                                       "size": len(raw), "digest": "sha256:"+digest(raw)})
            if not name.endswith(".zip"):
                self.replies[f"{REPO}/releases/assets/{i}"] = raw

    def github(self, args, **kwargs):
        self.assertEqual(args[:4], ["gh", "api", "--method", "GET"])
        self.assertEqual(kwargs["env"]["GH_HOST"], "github.com")
        response = self.replies[args[-1]]
        if isinstance(response, int):
            return subprocess.CompletedProcess(args, 1, b"", f"gh: failed (HTTP {response})".encode())
        if isinstance(response, bytes):
            self.assertEqual(args[4:-1], ["-H", "Accept: application/octet-stream"])
        else:
            response = encode(response)
        return subprocess.CompletedProcess(args, 0, response, b"")

    def test_only_matching_schedule_skips_and_output_appends(self):
        for event in ("schedule", "push", "workflow_dispatch", "pull_request"):
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": event}):
                check.main()
        self.assertEqual(self.output.read_text().splitlines(),
                         ["build=false", "build=true", "build=true", "build=true"])

    def test_first_publication_requires_confirmed_absence(self):
        self.replies[REPO+"/releases/latest"] = 404
        self.replies[REPO+"/releases?per_page=100"] = []
        self.assertTrue(check.should_build("schedule"))
        for reply in ([self.row], 403, 503):
            self.replies[REPO+"/releases?per_page=100"] = reply
            with self.subTest(reply=type(reply)), self.assertRaises(SystemExit):
                check.main()
        self.assertFalse(self.output.exists())

    def test_changed_main_incomplete_assets_or_bad_metadata_build_again(self):
        with patch.dict(self.main["object"], {"sha": "f"*40}):
            self.assertTrue(check.should_build("schedule"))
        with patch.dict(self.row, {"assets": self.row["assets"][1:]}):
            self.assertTrue(check.should_build("schedule"))
        for field, value in (("sha256", {}), ("bytes", {}), ("feed", "wrong"), ("release_id", True)):
            self.seal({**self.pin, field: value})
            with self.subTest(field=field):
                self.assertTrue(check.should_build("schedule"))
        self.seal(self.pin, bad_checksums=True)
        self.assertTrue(check.should_build("schedule"))
        for change in ({"guards": {**GUARDS, "sing-box/ad-guard-world.json": "c"*64}},
                       {"schema": True}, {"template": {}}, {"release": "another"}):
            self.seal(self.pin, **change)
            with self.subTest(change=change):
                self.assertTrue(check.should_build("schedule"))
        self.seal(self.pin)
        self.replies[REPO+"/git/matching-refs/tags/"+self.tag] = []
        self.assertTrue(check.should_build("schedule"))

    def test_distinct_release_at_same_minute_and_new_id_trigger_build(self):
        self.seal({**self.pin, "release_id": 99})
        self.assertTrue(check.should_build("schedule"))
        old = self.pin["tag"][:-12]+"f"*12
        self.row["tag_name"] = "split-"+old[6:]+"-r41"
        self.seal({**self.pin, "tag": old, "release_id": 99})
        self.assertTrue(check.should_build("schedule"))

    def test_rollback_or_altered_tag_never_emits_a_build_decision(self):
        for field, value in (("release_id", 101), ("published_at", "2026-12-27T12:00:00Z"),
                             ("commit", "f"*40), ("tag", self.pin["tag"][:-12]+"f"*12)):
            self.seal({**self.pin, field: value})
            with self.subTest(field=field), self.assertRaises(SystemExit):
                check.main()
        previous = deepcopy(self.pin)
        previous["sha256"]["router.tar.gz"] = "f"*64
        self.seal(previous)
        with self.assertRaises(SystemExit):
            check.main()
        self.row["tag_name"] = "split-202612280101-"+"a"*12+"-r42"
        self.row["assets"].clear()
        with self.assertRaises(SystemExit):
            check.main()
        self.assertFalse(self.output.exists())

    def test_remote_asset_integrity_and_upstream_errors_fail_closed(self):
        self.replies[REPO+"/releases/assets/1"] += b" "
        with self.assertRaises(SystemExit):
            check.main()
        self.seal(self.pin)
        self.replies[UPSTREAM+"/releases/latest"] = 404
        with self.assertRaises(SystemExit):
            check.main()
        self.assertFalse(self.output.exists())
