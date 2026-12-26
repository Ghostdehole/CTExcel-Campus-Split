"""Exercise the CI installer without downloading or running any executable."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import stat
from subprocess import CompletedProcess, DEVNULL
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request
import warnings
from zipfile import ZipFile, ZipInfo

from tools import install_tools as installer


def response(data, length=None, status=200):
    stream = BytesIO(data)
    stream.read = Mock(wraps=stream.read)
    stream.headers = {} if length is None else {"Content-Length": str(length)}
    stream.status = status
    return stream


def pack(*names, content=b"fixture"):
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        for name in names:
            archive.writestr(name, content)
    return stream.getvalue()


def fixture(tool):
    content = tool.version.encode()
    raw = pack("../unselected.dll", tool.member, content=content)
    return tool._replace(size=len(raw), digest=sha256(raw).hexdigest(), exe_size=len(content)), raw


class InstallToolsTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.output = self.root / "Windows CI tools"
        self.opener = self.enterContext(patch.object(installer, "build_opener"))
        self.request = self.opener.return_value.open
        self.sleep = self.enterContext(patch.object(installer.time, "sleep"))
        self.run_tool = self.enterContext(patch.object(installer.subprocess, "run"))
        # Keep simulated version banners out of the real CI installation log.
        self.enterContext(patch.object(installer, "print", create=True))
        self.enterContext(patch.object(installer.platform, "system", return_value="Windows"))
        self.machine = self.enterContext(patch.object(installer.platform, "machine", return_value="AMD64"))
        self.tools, self.zips = zip(*(fixture(t) for t in installer.TOOLS))
        self.enterContext(patch.object(installer, "TOOLS", self.tools))

    def test_redirects_allow_only_https_release_hosts(self):
        handler = installer.ReleaseRedirect()
        req = Request("https://github.com/MetaCubeX/mihomo/releases/download/v1/tool.zip")
        for host in ("release-assets.githubusercontent.com", "objects.githubusercontent.com",
                     "github-releases.githubusercontent.com"):
            url = f"https://{host}/asset?signature=test"
            redirected = handler.redirect_request(req, None, 302, "", {}, url)
            self.assertEqual(redirected.full_url, url)
        for url in ("http://objects.githubusercontent.com/file", "https://example.invalid/",
                    "https://user@release-assets.githubusercontent.com/file",
                    "https://objects.githubusercontent.com.example.invalid/file",
                    "https://objects.githubusercontent.com:8443/file", "file:///local.zip"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                handler.redirect_request(req, None, 302, "", {}, url)

    def test_bad_response_never_reaches_extraction(self):
        raw = self.zips[0]
        for bad in (response(raw, status=206), response(raw, len(raw) + 1),
                    response(raw + b"x"), response(b"X" + raw[1:])):
            with self.subTest(size=len(bad.getvalue())), patch.object(installer, "extract") as extract:
                self.request.return_value = bad
                with self.assertRaises(ValueError):
                    installer.install(self.output)
                extract.assert_not_called()
                self.assertEqual(list(self.output.iterdir()), [])
        self.sleep.assert_not_called()
        self.run_tool.assert_not_called()

    def test_retries_short_reads_and_transient_errors_only(self):
        tool, raw = self.tools[0], self.zips[0]
        ok = response(raw, len(raw))
        self.request.side_effect = [response(raw[:-1]), HTTPError("signed", 503, "", {}, None), ok]
        self.assertEqual(installer.download(tool), raw)
        ok.read.assert_called_once_with(tool.size + 1)
        self.assertEqual(self.sleep.call_args_list, [call(1), call(2)])
        for error, attempts in ((URLError("private-query"), 3),
                                (HTTPError("private-query", 404, "", {}, None), 1)):
            self.request.reset_mock()
            self.request.side_effect = error
            with self.assertRaises(RuntimeError) as failure:
                installer.download(tool)
            self.assertNotIn("private-query", str(failure.exception))
            self.assertEqual(self.request.call_count, attempts)

    def test_member_name_size_type_and_uniqueness(self):
        tool = self.tools[2]
        link = ZipInfo(tool.member)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:")
            duplicate = pack(tool.member, tool.member)
        dst = self.root / "output.exe"
        for bad in (pack("../" + tool.member), pack("elsewhere/" + tool.member),
                    pack(link), duplicate, pack(tool.member, content=b"oversize")):
            with self.subTest(archive=sha256(bad).hexdigest()[:8]), self.assertRaises(ValueError):
                installer.extract(tool, bad, dst)
            self.assertFalse(dst.exists())

    def test_wrong_version_or_architecture_cannot_publish_a_partial_set(self):
        for wrong in ("Mihomo Meta v1.19.36 windows amd64 with go", "Mihomo Meta v1.19.33 linux amd64 with go",
                      "Mihomo Meta v1.19.330 windows amd64 with go"):
            self.request.side_effect = [response(z) for z in self.zips]
            self.run_tool.side_effect = [CompletedProcess([], 0, line) for line in (
                "sing-box version 1.14.9\n", "Mihomo Meta v1.19.36 windows amd64 with go\n", wrong)]
            with self.subTest(version=wrong), self.assertRaisesRegex(ValueError, "mihomo-compat"):
                installer.install(self.output)
            self.assertEqual(list(self.output.iterdir()), [])
        self.run_tool.return_value = CompletedProcess([], 0, "sing-box version 1.14.90")
        self.run_tool.side_effect = None
        with self.assertRaisesRegex(ValueError, "sing-box"):
            installer.verify_version(self.tools[0], self.root / "sing-box.exe")

    def test_empty_windows_destination_required_before_any_download(self):
        self.machine.return_value = "ARM64"
        with self.assertRaises(RuntimeError):
            installer.install(self.output)
        self.machine.return_value = "AMD64"
        self.output.mkdir()
        with patch.object(Path, "is_junction", return_value=True), self.assertRaises(ValueError):
            installer.install(self.output)
        existing = self.output / "sing-box.exe"
        existing.write_bytes(b"owned")
        with self.assertRaises(ValueError):
            installer.install(self.output)
        self.assertEqual(existing.read_bytes(), b"owned")
        self.opener.assert_not_called()
        self.run_tool.assert_not_called()

    def test_destination_change_during_version_check_preserves_new_file(self):
        existing = self.output / "mihomo.exe"

        def concurrent_write(tool, exe):
            if tool.name == "mihomo-compat":
                existing.write_bytes(b"concurrent")

        self.request.side_effect = [response(z) for z in self.zips]
        with patch.object(installer, "verify_version", side_effect=concurrent_write):
            with self.assertRaisesRegex(RuntimeError, "directory changed"):
                installer.install(self.output)
        self.assertEqual(list(self.output.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b"concurrent")

    def test_only_pinned_assets_and_version_queries(self):
        self.request.side_effect = [response(z) for z in self.zips]
        self.run_tool.side_effect = [CompletedProcess([], 0, line) for line in (
            "sing-box version 1.14.9\n", "Mihomo Meta v1.19.36 windows amd64 with go\n",
            "Mihomo Meta v1.19.33 windows amd64 with go\n")]
        installer.install(self.output)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {"sing-box.exe", "mihomo.exe", "mihomo-compat.exe"})
        expected = [
            "SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip",
            "MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-v2-v1.19.36.zip",
            "MetaCubeX/mihomo/releases/download/v1.19.33/mihomo-windows-amd64-v2-v1.19.33.zip",
        ]
        self.assertEqual([c.args[0].full_url for c in self.request.call_args_list],
                         ["https://github.com/" + path for path in expected])
        self.assertTrue(all(isinstance(c.args[0], installer.ReleaseRedirect)
                            for c in self.opener.call_args_list))
        for tool, invocation in zip(self.tools, self.run_tool.call_args_list, strict=True):
            exe, flag = invocation.args[0]
            self.assertEqual(exe.name, tool.name + ".exe")
            self.assertEqual((self.output / exe.name).read_bytes(), tool.version.encode())
            self.assertEqual(flag, "version" if tool.name == "sing-box" else "-v")
            self.assertEqual(invocation.kwargs["stdin"], DEVNULL)
            self.assertTrue(invocation.kwargs["check"])
            self.assertFalse(invocation.kwargs.get("shell", False))
