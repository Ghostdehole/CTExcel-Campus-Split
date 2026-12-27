"""Offline fixtures for the routing-rules release contract."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from tools import fetch_release as release
from tools import release_rules


WANTED = {"router.tar.gz", "feed-NOTICES.txt", "router-manifest.json"}


def digest(raw):
    return sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def snapshot(fault=None):
    """A small release, including a shared core/feed asset and renamed partition files."""
    def seal(group):
        group["SHA256SUMS"] = "".join(f"{digest(v)}  {n}\n" for n, v in sorted(group.items())).encode()

    passwall = ("geosite.dat", "geoip.dat", "cn-supplement.srs", "education-direct.srs",
                "ads.srs", "policy.json", "catalog.json")
    core = {n: n.encode() for n in ("NOTICES.txt", "platform-coverage.json", *passwall)}
    core["manifest.json"] = encode({
        "schema": 1, "upstream_geosite": "202612252203",
        "build": {"commit": "f"*40 if fault == "core-commit" else "a"*40},
        "assets": {n: {"size": len(v), "sha256": digest(v)} for n, v in core.items()},
    })
    seal(core)
    tag = "rules-202612252203-" + digest(core["SHA256SUMS"])[:12]
    archive = b"archive"
    binding = {"asset": "router.tar.gz", "bytes": len(archive), "sha256": digest(archive)}
    router = {"schema": 2, "canonical_tag": tag if fault != "router" else "old", "router": binding,
              "native": {"selectors": 1, "selectors_sha256": "f"*64},
              "passwall": {n: {"sha256": digest(core[n]), "bytes": len(core[n]),
                               "url": f"{release.WEB}/{tag}/{n}"} for n in passwall}}
    if fault == "router-reference":
        router["passwall"]["policy.json"]["sha256"] = "f"*64
    if fault == "router-incomplete":
        del router["passwall"]["ads.srs"]
    feed = {"NOTICES.txt": b"feed notices", "coverage.json": b"{}", "router.tar.gz": archive,
            "router-manifest.json": encode(router), "platform-coverage.json": core["platform-coverage.json"]}
    seal(feed)
    side = {"NOTICES.txt": b"side notices", "clients.tar.gz": b"clients", "source.tar.gz": b"source"}
    feed_sum = digest(feed["SHA256SUMS"])
    feed_tag = "feeds-"+tag[6:]+"-"+digest(("1"*64 + feed_sum).encode())[:16]
    index = {"scope": "sidecar", "schema": 1, "enabled": False, "source_commit": "a"*40,
             "source": "source.tar.gz", "archive": "clients.tar.gz",
             "core": {"canonical_tag": tag, "feed_tag": "old" if fault == "index-feed" else feed_tag,
                      "client_checksums_sha256": "1"*64, "data_checksums_sha256": feed_sum,
                      "policy_sha256": "2"*64},
             "archives_sha256": {k: digest(v) for k, v in side.items() if k.endswith(".tar.gz")}}
    if fault == "index-archive":
        index["archives_sha256"]["clients.tar.gz"] = "0"*64
    body = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
    ext_tag = "extensions-"+tag[6:]+"-"+digest(body)[:16]
    index["tag"] = ext_tag
    index["pinned"] = f"https://raw.githubusercontent.com/{release.REPO}/{ext_tag}/"
    if fault == "index-pinned":
        index["pinned"] = f"https://raw.githubusercontent.com/{release.REPO}/main/"
    if fault == "index-identity":
        index["changed"] = True
    side["index.json"] = encode(index)
    seal(side)
    if fault == "partition":
        feed["SHA256SUMS"] = b"0" * 64 + feed["SHA256SUMS"][64:]
    if fault == "duplicate":
        side["SHA256SUMS"] *= 2
    files = {"core": {k:k for k in core},
             "feed": {k:"feed-"+k if k in ("NOTICES.txt", "SHA256SUMS") else k for k in feed},
             "extensions": {k:k if k.endswith(".tar.gz") else "extensions-"+k for k in side}}
    blobs = {"subscriptions.html": b"directory"}
    for scope, entries in (("core", core), ("feed", feed), ("extensions", side)):
        blobs.update((files[scope][n], v) for n, v in entries.items())
    refs = {"canonical": tag, "commit": "a"*40, "feed": feed_tag,
            "extensions": ext_tag,
            "feed_index_sha256": "d"*64, "extensions_index_sha256": digest(side["index.json"])}
    if fault in refs:
        refs[fault] = "9"*40
    if fault == "mapping":
        files["feed"]["NOTICES.txt"] = "NOTICES.txt"
    if fault == "moved-archive":
        files["feed"]["clients.tar.gz"] = files["extensions"].pop("clients.tar.gz")
    hashes = {k:digest(v) for k, v in blobs.items()}
    blobs["release.json"] = encode({"schema":1, "refs":refs, "files":files, "sha256":hashes})
    assets = [{"id":i, "name":n, "state":"uploaded", "size":len(v), "digest":"sha256:"+digest(v),
               "url":f"{release.API}/assets/{i}", "browser_download_url":f"{release.WEB}/{tag}/{n}"}
              for i,(n,v) in enumerate(blobs.items(), 1)]
    meta = {"id":456, "url":release.API+"/456", "tag_name":tag, "published_at":"2026-12-26T13:09:34Z",
            "draft":False, "prerelease":False, "target_commitish":"a"*40, "assets":assets}
    if fault in ("draft", "prerelease"):
        meta[fault] = True
    elif fault == "url":
        assets[0]["browser_download_url"] = "https://example.invalid/other"
    elif fault == "digest":
        assets[0]["digest"] = "sha256:" + "0"*64
    elif fault == "asset-id":
        assets.append(assets[0])
    elif fault == "archive":
        blobs["router.tar.gz"] = b"changed"
    elif fault == "receipt":
        blobs["release.json"] += b" "
    content = {a["url"]:blobs[a["name"]] for a in assets}
    content[release.API+"/latest"] = encode(meta)
    return meta, blobs, content


class ReleaseTests(TestCase):
    def test_rechecks_all_pinned_files_and_receipt(self):
        _, _, content = snapshot()
        selected = release_rules.ASSETS | {"catalog.json", "extensions-index.json", "clients.tar.gz"}
        with TemporaryDirectory() as tmp, patch.object(
                release, "_get", side_effect=lambda url, *a, **kw: content[url]):
            folder = Path(tmp) / "batch"
            meta = release.fetch_release(folder, selected)
            files, detail = release_rules.read_pinned(folder, meta)
            self.assertEqual(files.keys(), meta["sha256"].keys())
            self.assertEqual(detail["_policy_sha256"], "2"*64)
            (folder / "clients.tar.gz").write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "Changed release asset"):
                release_rules.read_pinned(folder, meta)
            (folder / "clients.tar.gz").write_bytes(files["clients.tar.gz"])
            for bad in ("../other", "subscriptions.html", "missing.json"):
                tampered = {**meta, "sha256": {**meta["sha256"], bad: "0"*64},
                            "bytes": {**meta["bytes"], bad: 5}}
                with self.subTest(name=bad), self.assertRaisesRegex(ValueError, "Receipt mismatch"):
                    release_rules.read_pinned(folder, tampered)
            invalid = encode({**json.loads(files["release.json"]), "schema": True})
            (folder / "release.json").write_bytes(invalid)
            meta["sha256"]["release.json"] = digest(invalid)
            meta["bytes"]["release.json"] = len(invalid)
            with self.assertRaisesRegex(ValueError, "Receipt does not identify"):
                release_rules.read_pinned(folder, meta)

    def test_rejects_self_consistent_checksums_with_stale_internal_manifests(self):
        for fault in ("core-commit", "index-feed", "index-archive", "index-identity", "index-pinned",
                      "router-reference", "router-incomplete"):
            meta, _, content = snapshot(fault)
            with self.subTest(fault=fault), TemporaryDirectory() as tmp, patch.object(
                    release, "_get", side_effect=lambda url, *a, **kw: content[url]) as get:
                with self.assertRaisesRegex(ValueError, "different release"):
                    release.fetch_release(Path(tmp)/"batch", release_rules.ASSETS | {"extensions-index.json", "clients.tar.gz"})
                archives = {a["url"] for a in meta["assets"] if a["name"].endswith(".tar.gz")}
                self.assertFalse(archives & {call.args[0] for call in get.call_args_list})
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_release_times_match_the_windows_reader_even_when_rebuilding_offline(self):
        meta, _, content = snapshot()
        with TemporaryDirectory() as tmp, patch.object(release, "_get",
                side_effect=lambda url, *a, **kw: content[url]):
            target = Path(tmp) / "batch"
            pin = release.fetch_release(target, release_rules.ASSETS)
            for stamp in ("2026-12-26T3:9:4Z", "2026-14-26T13:09:34Z", "2026-12-26t13:09:34z"):
                with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                    release._assets({**meta, "published_at": stamp})
                with self.subTest(pinned=stamp), self.assertRaises(ValueError):
                    release_rules.read_pinned(target, {**pin, "published_at": stamp})
            invalid = meta["tag_name"].replace("202612252203", "202602302203")
            for row in meta["assets"]:
                row["browser_download_url"] = f"{release.WEB}/{invalid}/{row['name']}"
            with self.assertRaises(ValueError):
                release._assets({**meta, "tag_name": invalid})

    def test_rejects_reassigned_extension_archive_even_with_the_same_public_name(self):
        meta, blobs, _ = snapshot("moved-archive")
        with self.assertRaises(ValueError):
            release._receipt(blobs["release.json"], meta["tag_name"], meta["target_commitish"])

    def test_rejects_oversized_inputs_before_starting_any_download(self):
        meta, _, _ = snapshot()
        row = next(a for a in meta["assets"] if a["name"] == "source.tar.gz")
        row["size"] = (32 << 20) + 1
        with TemporaryDirectory() as tmp, patch.object(release, "_get", return_value=encode(meta)) as get:
            with self.assertRaises(ValueError):
                release.fetch_release(Path(tmp) / "batch", {"source.tar.gz"})
            self.assertEqual(get.call_count, 1)
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_fetches_one_release_and_only_selected_data(self):
        meta, blobs, content = snapshot()
        with TemporaryDirectory() as tmp, patch.object(release, "_get",
                side_effect=lambda url, *a, **kw: content[url]) as get:
            target = Path(tmp) / "batch"
            target.mkdir()
            result = release.fetch_release(target, WANTED)
            expected = WANTED | {"SHA256SUMS", "feed-SHA256SUMS", "extensions-SHA256SUMS", "release.json"}
            self.assertEqual({p.name for p in target.iterdir()}, expected)
            self.assertEqual(result["release_id"], meta["id"])
            self.assertEqual(result["tag"], meta["tag_name"])
            self.assertEqual(result["published_at"], meta["published_at"])
            self.assertEqual(json.loads(json.dumps(result)), result)
            for name in expected:
                self.assertEqual((target/name).read_bytes(), blobs[name])
                self.assertEqual(result["sha256"][name], digest(blobs[name]))
                self.assertEqual(result["bytes"][name], len(blobs[name]))
            self.assertEqual(get.call_count, 1 + len(expected))
            self.assertEqual(sum(c.args[0].endswith("/latest") for c in get.call_args_list), 1)
            for call in get.call_args_list[1:]:
                self.assertTrue(call.args[0].startswith(release.API + "/assets/"))
                self.assertTrue(call.kwargs["mirror"].startswith(release.WEB + "/" + result["tag"] + "/"))

    def test_rejects_mixed_or_damaged_data_without_leaving_partial_outputs(self):
        for fault in ("draft", "prerelease", "url", "digest", "asset-id", "receipt", "canonical", "commit",
                      "feed", "extensions_index_sha256", "partition", "duplicate", "mapping", "router", "archive"):
            _, _, content = snapshot(fault)
            with self.subTest(fault=fault), TemporaryDirectory() as tmp, patch.object(
                    release, "_get", side_effect=lambda url, *a, **kw: content[url]):
                with self.assertRaises(ValueError):
                    release.fetch_release(Path(tmp)/"batch", WANTED)
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_never_merges_into_old_directory_or_uses_paths_from_caller(self):
        with TemporaryDirectory() as tmp, patch.object(release, "_get") as get:
            base = Path(tmp)
            (base/"kept").write_bytes(b"old")
            with self.assertRaises(ValueError):
                release.fetch_release(base, WANTED)
            for bad in ("../secret", "nested/file", r"..\file", "NUL.txt", "bad?url", "file:stream"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    release.fetch_release(base/"new", {bad})
            self.assertEqual((base/"kept").read_bytes(), b"old")
            get.assert_not_called()


def response(raw, length):
    stream = BytesIO(raw)
    stream.headers = {"Content-Length":str(length)}
    stream.status = 200
    return stream


class TransportTests(TestCase):
    @patch.dict("os.environ", {"GITHUB_API_READ_TOKEN":"test-credential"})
    @patch.object(release.time, "sleep")
    @patch.object(release, "build_opener")
    def test_retry_stays_pinned_and_credential_never_reaches_redirect(self, opener, sleep):
        api = release.API + "/assets/123"
        web = release.WEB + "/rules-202612252203-0123456789ab/router.tar.gz"
        request = opener.return_value.open
        request.side_effect = [HTTPError(api, 503, "unavailable", {}, None), response(b"x", 2), response(b"ok", 2)]
        self.assertEqual(release._get(api, 2, size=2, mirror=web), b"ok")
        first, second, last = [call.args[0] for call in request.call_args_list]
        self.assertEqual([r.full_url for r in (first, second, last)], [api, web, api])
        self.assertTrue(first.has_header("Authorization"))
        self.assertFalse(second.has_header("Authorization"))
        redirected = release._AssetRedirect().redirect_request(first, None, 302, "", {},
                        "https://release-assets.githubusercontent.com/github-production-release-asset/test")
        self.assertFalse(redirected.has_header("Authorization"))
        self.assertEqual(sleep.call_count, 2)

    def test_redirects_refuse_lookalikes_and_plaintext(self):
        for url in ("https://release-assets.githubusercontent.com.example.invalid/x",
                    "http://objects.githubusercontent.com/x", "https://example.invalid/x",
                    "https://github.com/user/repo/raw/main/x"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                release._AssetRedirect().redirect_request(Request(release.API+"/assets/1"), None, 302, "", {}, url)

    @patch.object(release.time, "sleep")
    @patch.object(release, "build_opener")
    def test_bounded_failures_do_not_leak_urls_or_tokens(self, opener, sleep):
        request = opener.return_value.open
        request.side_effect = URLError("signed-url-secret")
        with self.assertRaises(RuntimeError) as error:
            release._get(release.API + "/latest", 10)
        self.assertNotIn("signed-url-secret", str(error.exception))
        self.assertEqual(request.call_count, 4)
        request.side_effect = [response(b"abc", 3)]
        with self.assertRaises(ValueError):
            release._get(release.API + "/latest", 2)
        request.side_effect = HTTPError(release.API, 429, "limited", {"Retry-After":"300"}, None)
        with self.assertRaises(RuntimeError):
            release._get(release.API + "/latest", 10)
        self.assertEqual(sleep.call_count, 3)
