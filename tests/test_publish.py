"""Exercise every publishing transition with in-memory CLI and HTTPS substitutes."""
from collections import Counter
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
    source = {"repo": pub.UPSTREAM, "tag": tag, "commit": "b"*40, "release_id": 5, "sha256": sums,
              "feed": "feeds-" + tag[6:] + "-" + "c"*16,
              "extensions": "extensions-" + tag[6:] + "-" + "d"*16}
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
        self.https = self.enterContext(patch.object(pub, "HTTPSConnection"))
        self.https.return_value.request.side_effect = self.upload
        self.pause = self.enterContext(patch.object(pub.time, "sleep"))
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
        self.delayed = {}
        self.create_response = lambda row: row
        self.upload_status = 201

    def seal(self, sources):
        (self.folder / "sources.json").write_bytes(json.dumps(sources).encode())
        lines = [f"{digest((self.folder / n).read_bytes())}  {n}\n"
                 for n in sorted(pub.OUTPUTS - {"SHA256SUMS"})]
        (self.folder / "SHA256SUMS").write_bytes("".join(lines).encode())

    def draft(self):
        return {"id": 7, "tag_name": self.tag, "target_commitish": SHA, "draft": True,
                "upload_url": f"https://uploads.github.com/repos/{pub.REPO}/releases/7/assets{{?name,label}}",
                "author": {"login": "github-actions[bot]"}, "published_at": None,
                "prerelease": False, "immutable": False, "assets": []}

    def upload(self, method, path, body, headers):
        self.https.assert_called_with("uploads.github.com", timeout=300)
        self.assertEqual(method, "POST")
        name = Path(body.name).name
        self.assertEqual(path, f"/repos/{pub.REPO}/releases/7/assets?name={name}")
        self.assertEqual(headers["Authorization"], "Bearer mock-token")
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        payload = body.read()
        self.assertEqual(headers["Content-Length"], str(len(payload)))
        row = self.releases[0]
        self.assertTrue(row["draft"])
        self.assertNotIn(name, {a["name"] for a in row["assets"]})
        self.writes.append(name)
        asset = {"name": name, "state": "uploaded", "size": len(payload),
                 "digest": "sha256:"+digest(payload)}
        response = self.https.return_value.getresponse.return_value
        response.status = self.upload_status
        response.read.return_value = json.dumps(asset).encode()
        if response.status == 201:
            row["assets"].append(asset)
        if self.interrupt:
            raise OSError("private error")
        if len(row["assets"]) == 4:
            self.after_upload(row)

    def github(self, cmd, **kwargs):
        self.assertEqual(cmd[0], "gh")
        self.assertNotIn(ENV["GH_TOKEN"], " ".join(cmd))
        self.assertEqual(kwargs["env"]["GH_HOST"], "github.com")
        if cmd[1] == "api":
            if cmd[2:4] == ["--method", "POST"]:
                self.assertEqual(cmd[-1], f"repos/{pub.REPO}/releases")
                self.assertIn("tag_name=" + self.tag, cmd)
                self.assertIn("target_commitish=" + SHA, cmd)
                self.assertIn("draft=true", cmd)
                self.writes.append("create")
                self.releases.append(self.draft())
                return subprocess.CompletedProcess(cmd, 0, json.dumps(self.create_response(self.releases[0])).encode())
            if cmd[2:4] == ["--method", "PATCH"]:
                self.assertEqual(cmd[4:], ["-F", "draft=false", "-f", "make_latest=true",
                                          f"repos/{pub.REPO}/releases/7"])
                row = self.releases[0]
                self.assertTrue(row["draft"])
                self.assertEqual(len(row["assets"]), 4)
                self.writes.append("edit")
                row.update(draft=False, published_at="2026-12-26T13:05:00Z")
                self.refs = [{"ref": "refs/tags/"+self.tag, "object": {"type": "commit", "sha": SHA}}]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(row).encode())
            if self.delayed.get(cmd[-1]):
                result = self.delayed[cmd[-1]].pop(0)
                if result is None:
                    return subprocess.CompletedProcess(cmd, 1, b"", b"gh: Not Found (HTTP 404)")
                return subprocess.CompletedProcess(cmd, 0, json.dumps(result).encode())
            main = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.tip}}
            responses = {f"repos/{pub.REPO}": {"full_name": pub.REPO, "default_branch": self.default},
                         f"repos/{pub.REPO}/git/ref/heads/main": main,
                         f"repos/{pub.REPO}/git/matching-refs/tags/{self.tag}": self.refs,
                         f"repos/{pub.UPSTREAM}/releases/latest": self.latest,
                         f"repos/{pub.REPO}/releases?per_page=100": [[], self.releases],
                         f"repos/{pub.REPO}/releases/7": self.releases[0] if self.releases else {},
                         f"repos/{pub.REPO}/releases/latest": self.releases[-1] if self.releases else {}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(responses[cmd[-1]]).encode())
        self.fail("Unexpected release mutation")

    def test_cli_publishes_once_and_retry_only_verifies(self):
        with patch("sys.argv", ["tools.publish", str(self.folder)]):
            pub.main()
            pub.main()
        self.assertEqual(self.writes, ["create", *sorted(pub.OUTPUTS), "edit"])

    def test_coverage_and_release_notes_survive_upstream_retirement(self):
        from tools.build import coverage

        pub.publish(self.folder)
        notes, = [arg[5:] for call in self.run.call_args_list for arg in call.args[0] if arg.startswith("body=")]
        stats = {"rules": 0, "dns_rules": 0, "regional": Counter(), "services": Counter(), "cases": Counter()}
        report = {"availability": {"optional": 0, "equivalents": [], "guards": []},
                  "choice_priority": {"before": 0, "moved": [], "covered": []},
                  "regression": stats, "addresses": {"tested": 0}}
        summary = coverage({**self.sources, "counts": Counter()}, report)
        self.assertIn(self.tag, summary)
        pin = self.sources["upstream"]
        for text in (notes, summary):
            self.assertIn(pin["tag"], text)
            self.assertNotIn("/releases/", text)
            for path in ("commit/" + pin["commit"], "blob/" + pin["feed"] + "/index.json",
                         "blob/" + pin["extensions"] + "/index.json"):
                self.assertIn(f"(https://github.com/{pub.UPSTREAM}/{path})", text)
            for name in ("source.zip", "sources.json", "SHA256SUMS", "source/upstream/", "source/guards/"):
                self.assertIn(name, text)

    def test_unlisted_new_draft_and_lagging_reads_never_repeat_writes(self):
        base = f"repos/{pub.REPO}/releases"
        self.delayed = {
            base+"?per_page=100": [[[]], [[]]],
            base+"/7": [None, self.draft()],
            base+"/latest": [None, {"id": 5, "tag_name": "older"}],
        }
        def hide_tag_once(row):
            self.delayed[f"repos/{pub.REPO}/git/matching-refs/tags/{self.tag}"] = [[], []]
        self.after_upload = hide_tag_once
        pub.publish(self.folder)
        self.assertEqual(self.writes, ["create", *sorted(pub.OUTPUTS), "edit"])
        self.assertEqual(self.pause.call_count, 5)
        self.assertEqual(len(self.delayed[base+"?per_page=100"]), 1)

    def test_wrong_create_response_never_uploads(self):
        for fault in ({"id": False}, {"target_commitish": "1"*40}, {"tag_name": "wrong"},
                      {"upload_url": "https://example.invalid/assets{?name,label}"},
                      {"draft": False}, {"author": {"login": "someone"}}):
            self.reset_github()
            self.create_response = lambda row: {**row, **fault}
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                pub.publish(self.folder)
            self.assertEqual(self.writes, ["create"])
        self.pause.assert_not_called()
        self.https.assert_not_called()

    def test_upload_never_follows_redirect_or_repeats_a_failed_request(self):
        self.upload_status = 307
        with self.assertRaisesRegex(ValueError, "HTTP 307"):
            pub.publish(self.folder)
        self.https.return_value.request.assert_called_once()
        self.https.return_value.close.assert_called_once()
        self.assertEqual(self.releases[0]["assets"], [])
        self.assertTrue(self.releases[0]["draft"])

    def test_incomplete_server_placeholder_never_replaced(self):
        row = self.draft()
        row["assets"].append({"name": "source.zip", "size": 0, "state": "starter"})
        self.releases.append(row)
        with self.assertRaisesRegex(ValueError, "partial upload of source.zip"):
            pub.publish(self.folder)
        self.assertEqual(self.writes, [])
        self.https.assert_not_called()

    def test_unavailable_draft_stays_unpublished_after_bounded_retries(self):
        self.delayed[f"repos/{pub.REPO}/releases/7"] = [None]*10
        with self.assertRaisesRegex(ValueError, "Incomplete release draft"):
            pub.publish(self.folder)
        self.assertEqual(self.writes, ["create", *sorted(pub.OUTPUTS)])
        self.assertTrue(self.releases[0]["draft"])
        self.assertEqual(self.pause.call_count, 5)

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
        self.assertEqual(self.writes, ["create", *sorted(pub.OUTPUTS), "edit"])
        self.assertEqual(len(self.releases[0]["assets"]), 4)

    def test_local_drift_and_wrong_context_fail_before_cli(self):
        self.assertEqual(len(pub.INPUTS), 21)
        wrong = {**self.sources["upstream"]["sha256"], "extensions-index.json": "g"*64}
        older = self.sources["upstream"]["extensions"].replace("202612252203", "202612242203")
        for field, value in (("repo", "another/project"), ("tag", "wrong"), ("commit", "bad"),
                             ("feed", "feeds"), ("extensions", older), ("feed", None),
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
            self.assertEqual(self.writes, ["create", *sorted(pub.OUTPUTS)])

    def test_conflicting_drafts_and_newer_releases_are_untouched(self):
        newer = {**self.draft(), "tag_name": self.tag[:-2]+"43", "draft": False}
        for rows in ([newer], [self.draft(), self.draft()], [{**self.draft(), "immutable": True}],
                     [{**self.draft(), "author": {"login": "someone"}}],
                     [{**self.draft(), "target_commitish": "c"*40}]):
            self.releases = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                pub.publish(self.folder)
            self.assertEqual(self.writes, [])
