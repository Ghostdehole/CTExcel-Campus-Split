"""Exercise every publishing transition with an in-memory GitHub CLI substitute."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tools import publish as pub
from tools.fetch_release import API, WEB

SHA = "a" * 40
ENV = {"GH_TOKEN": "mock-token", "GITHUB_SHA": SHA, "GITHUB_RUN_NUMBER": "42",
       "GITHUB_REPOSITORY": pub.REPO, "GITHUB_REF": "refs/heads/main"}


def digest(blob):
    return sha256(blob).hexdigest()


def upstream():
    sums = {n: digest(n.encode()) for n in pub.INPUTS}
    tag = "rules-202612252203-" + sums["SHA256SUMS"][:12]
    source = {"repo": pub.UPSTREAM, "tag": tag, "commit": "b"*40, "release_id": 5, "sha256": sums}
    assets = [{"name": n, "state": "uploaded", "id": i, "size": len(n), "digest": "sha256:"+sums[n],
               "url": f"{API}/assets/{i}", "browser_download_url": f"{WEB}/{tag}/{n}"}
              for i, n in enumerate(sorted(sums), 1)]
    latest = {"id": 5, "tag_name": tag, "url": API+"/5", "target_commitish": source["commit"],
              "draft": False, "prerelease": False, "published_at": "2026-12-26T13:00:00Z", "assets": assets}
    return source, latest


class PublishTests(TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, ENV, clear=True))
        self.run = self.enterContext(patch.object(pub.subprocess, "run", side_effect=self.github))
        self.enterContext(patch("builtins.print"))
        source, self.latest = upstream()
        self.tag = "split-" + source["tag"][6:] + "-r42"
        self.sources = {"release": self.tag, "upstream": source}
        for name in ("CTExcel-Campus-Split.zip", "source.zip"):
            (self.folder / name).write_bytes(b"zip-" + name.encode())
        self.seal(self.sources)
        self.reset_github()

    def reset_github(self):
        self.tip, self.refs, self.releases, self.writes = SHA, [], [], []
        self.default = "main"
        self.after_upload = lambda row: None
        self.interrupt = False

    def seal(self, sources):
        (self.folder / "sources.json").write_bytes(json.dumps(sources).encode())
        lines = [f"{digest((self.folder / n).read_bytes())}  {n}\n"
                 for n in sorted(pub.OUTPUTS - {"SHA256SUMS"})]
        (self.folder / "SHA256SUMS").write_bytes("".join(lines).encode())

    def draft(self):
        return {"id": 7, "tag_name": self.tag, "target_commitish": SHA, "draft": True,
                "author": {"login": "github-actions[bot]"}, "published_at": None,
                "prerelease": False, "immutable": False, "assets": []}

    def github(self, cmd, **kwargs):
        self.assertEqual(cmd[0], "gh")
        self.assertNotIn(ENV["GH_TOKEN"], " ".join(cmd))
        self.assertEqual(kwargs["env"]["GH_HOST"], "github.com")
        if cmd[1] == "api":
            main = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.tip}}
            responses = {f"repos/{pub.REPO}": {"full_name": pub.REPO, "default_branch": self.default},
                         f"repos/{pub.REPO}/git/ref/heads/main": main,
                         f"repos/{pub.REPO}/git/matching-refs/tags/{self.tag}": self.refs,
                         f"repos/{pub.UPSTREAM}/releases/latest": self.latest,
                         f"repos/{pub.REPO}/releases?per_page=100": [[], self.releases],
                         f"repos/{pub.REPO}/releases/latest": self.releases[-1] if self.releases else {}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(responses[cmd[-1]]).encode())
        self.assertEqual(cmd[1], "release")
        self.assertEqual(cmd[3:6], [self.tag, "--repo", pub.REPO])
        self.writes.append(cmd[2])
        if cmd[2] == "create":
            self.assertIn("--draft", cmd)
            self.assertEqual(cmd[cmd.index("--target")+1], SHA)
            self.releases.append(self.draft())
        elif cmd[2] == "upload":
            row = self.releases[0]
            self.assertTrue(row["draft"])
            for filename in cmd[6:]:
                path = Path(filename)
                self.assertNotIn(path.name, {a["name"] for a in row["assets"]})
                row["assets"].append({"name": path.name, "state": "uploaded", "size": path.stat().st_size,
                                      "digest": "sha256:"+digest(path.read_bytes())})
                if self.interrupt:
                    return subprocess.CompletedProcess(cmd, 1, b"", b"private error")
            self.after_upload(row)
        elif cmd[2] == "edit":
            self.assertEqual(cmd[6:], ["--draft=false", "--latest"])
            row = self.releases[0]
            self.assertTrue(row["draft"])
            self.assertEqual(len(row["assets"]), 4)
            row.update(draft=False, published_at="2026-12-26T13:05:00Z")
            self.refs = [{"ref": "refs/tags/"+self.tag, "object": {"type": "commit", "sha": SHA}}]
        else:
            self.fail("Unexpected release mutation")
        return subprocess.CompletedProcess(cmd, 0, b"")

    def test_cli_publishes_once_and_retry_only_verifies(self):
        with patch("sys.argv", ["tools.publish", str(self.folder)]):
            pub.main()
            pub.main()
        self.assertEqual(self.writes, ["create", "upload", "edit"])

    def test_retry_does_not_promote_an_old_release_or_replace_a_different_tag(self):
        pub.publish(self.folder)
        self.writes.clear()
        self.releases.append({**self.releases[0], "tag_name": "another-release", "id": 8})
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.releases.pop()
        self.refs.clear()
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.assertEqual(self.writes, [])

    def test_interrupted_upload_resumes_without_replacing_existing_asset(self):
        self.interrupt = True
        with self.assertRaises(RuntimeError) as caught:
            pub.publish(self.folder)
        self.assertNotIn("private error", str(caught.exception))
        self.assertEqual(len(self.releases[0]["assets"]), 1)
        self.interrupt = False
        pub.publish(self.folder)
        self.assertEqual(self.writes, ["create", "upload", "upload", "edit"])
        self.assertEqual(len(self.releases[0]["assets"]), 4)

    def test_local_drift_and_wrong_context_fail_before_cli(self):
        self.assertEqual(len(pub.INPUTS), 21)
        wrong = {**self.sources["upstream"]["sha256"], "extensions-index.json": "g"*64}
        for field, value in (("repo", "another/project"), ("tag", "wrong"), ("commit", "bad"),
                             ("release_id", True), ("sha256", {}), ("sha256", wrong)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.seal({**self.sources, "upstream": {**self.sources["upstream"], field: value}})
                pub.publish(self.folder)
        self.seal({**self.sources, "release": self.tag+"-other"})
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.seal(self.sources)
        for field, value in (("GITHUB_SHA", "wrong"), ("GITHUB_RUN_NUMBER", "042"),
                             ("GITHUB_REF", "refs/heads/dev"), ("GITHUB_REPOSITORY", "another/project")):
            with self.subTest(field=field), patch.dict(os.environ, {field: value}), self.assertRaises(ValueError):
                pub.publish(self.folder)
        sums = self.folder / "SHA256SUMS"
        sums.write_bytes(sums.read_bytes()*2)
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.seal(self.sources)
        (self.folder / "source.zip").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.run.assert_not_called()

    def test_upstream_or_branch_change_prevents_writes(self):
        for change in ({"id": 6, "url": API+"/6"}, {"target_commitish": "c"*40}, {"prerelease": True}):
            with self.subTest(change=change), patch.dict(self.latest, change), self.assertRaises(ValueError):
                pub.publish(self.folder)
        self.default = "another"
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.default = "main"
        self.tip = "d"*40
        with self.assertRaises(ValueError):
            pub.publish(self.folder)
        self.assertEqual(self.writes, [])

    def test_remote_changes_after_upload_prevent_promotion(self):
        for fault in ("tip", "upstream", "tag", "size", "digest", "state", "duplicate", "missing", "id"):
            def drift(row):
                if fault == "tip":
                    self.tip = "d"*40
                elif fault == "upstream":
                    self.latest["assets"][0]["digest"] = "sha256:"+"e"*64
                elif fault == "tag":
                    self.refs = [{"ref": "refs/tags/"+self.tag, "object": {"type": "commit", "sha": "d"*40}}]
                elif fault in ("size", "digest", "state"):
                    row["assets"][0][fault] = 1 if fault == "size" else "wrong"
                elif fault == "duplicate":
                    row["assets"].append(row["assets"][0])
                elif fault == "missing":
                    row["assets"].pop()
                else:
                    row["id"] += 1
            self.reset_github()
            _, self.latest = upstream()
            self.after_upload = drift
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                pub.publish(self.folder)
            self.assertEqual(self.writes, ["create", "upload"])

    def test_conflicting_drafts_and_newer_releases_are_untouched(self):
        newer = {**self.draft(), "tag_name": self.tag[:-2]+"43", "draft": False}
        for rows in ([newer], [self.draft(), self.draft()], [{**self.draft(), "immutable": True}],
                     [{**self.draft(), "author": {"login": "someone"}}],
                     [{**self.draft(), "target_commitish": "c"*40}]):
            self.releases = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                pub.publish(self.folder)
            self.assertEqual(self.writes, [])
