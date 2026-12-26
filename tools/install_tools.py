"""Install the three pinned Windows x64 tools into an empty CI directory."""
import argparse
from hashlib import sha256
from http.client import HTTPException, IncompleteRead
from io import BytesIO
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import time
from typing import NamedTuple
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import ZipFile


class Tool(NamedTuple):
    name: str
    version: str
    repo: str
    archive: str
    size: int
    digest: str
    member: str
    exe_size: int


# GitHub releases/assets size and digest refer to the ZIP, not its executable.
TOOLS = (
    Tool("sing-box", "1.14.9", "SagerNet/sing-box", "sing-box-1.14.9-windows-amd64.zip",
         33253213, "51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1",
         "sing-box-1.14.9-windows-amd64/sing-box.exe", 82610688),
    Tool("mihomo", "1.19.36", "MetaCubeX/mihomo", "mihomo-windows-amd64-v2-v1.19.36.zip",
         24845388, "60d89d16f76ab9125f771578b99d3ed227188ef6221f6e4efaeee74a228b902e",
         "mihomo-windows-amd64-v2.exe", 67529216),
    Tool("mihomo-compat", "1.19.33", "MetaCubeX/mihomo", "mihomo-windows-amd64-v2-v1.19.33.zip",
         22532148, "e997417c2d50c45c314448e4749c52b912323f493f2580e475af7f9bda3dbf64",
         "mihomo-windows-amd64-v2.exe", 61271040),
)
CDN = {"release-assets.githubusercontent.com", "objects.githubusercontent.com",
       "github-releases.githubusercontent.com"}


class ReleaseRedirect(HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or target.netloc not in CDN:
            raise ValueError("Refused redirect outside the GitHub release CDN")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(tool: Tool) -> bytes:
    url = f"https://github.com/{tool.repo}/releases/download/v{tool.version}/{tool.archive}"
    opener = build_opener(ReleaseRedirect())
    for attempt in range(3):
        try:
            req = Request(url, headers={"User-Agent": "CTExcel-Campus-Split"})
            with opener.open(req, timeout=60) as response:
                length = response.headers.get("Content-Length")
                if response.status != 200 or (length is not None and length != str(tool.size)):
                    raise ValueError(f"Unexpected release response for {tool.name}")
                data = response.read(tool.size + 1)
                if len(data) < tool.size:
                    raise IncompleteRead(b"")
                if len(data) != tool.size or sha256(data).hexdigest() != tool.digest:
                    raise ValueError(f"Invalid archive size or SHA-256 for {tool.name}")
                return data
        except HTTPError as exc:
            exc.close()
            if exc.code not in (408, 429, 500, 502, 503, 504):
                raise RuntimeError(f"GitHub HTTP {exc.code} for {tool.name}") from None
        except (OSError, HTTPException):
            pass
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise RuntimeError(f"Could not download {tool.name} after three attempts")


def extract(tool: Tool, data: bytes, target: Path) -> None:
    with ZipFile(BytesIO(data)) as archive:
        matches = [m for m in archive.infolist() if m.filename == tool.member]
        if len(matches) != 1:
            raise ValueError(f"Missing or duplicate executable for {tool.name}")
        entry = matches[0]
        if (entry.orig_filename != tool.member or entry.file_size != tool.exe_size
                or entry.flag_bits & 1 or entry.external_attr & 0x10
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)):
            raise ValueError(f"Unexpected ZIP entry for {tool.name}")
        # Only copy this member to our own path. Never extract a ZIP-supplied path.
        with archive.open(entry) as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    if target.stat().st_size != tool.exe_size:
        raise ValueError(f"Truncated executable for {tool.name}")


def verify_version(tool: Tool, exe: Path) -> None:
    sing = tool.name == "sing-box"
    output = subprocess.run([exe, "version" if sing else "-v"], cwd=exe.parent,
                            stdin=subprocess.DEVNULL, capture_output=True, text=True,
                            encoding="utf-8", timeout=20, check=True).stdout
    first = output.partition("\n")[0]
    expected = (first == f"sing-box version {tool.version}" if sing
                else first.startswith(f"Mihomo Meta v{tool.version} windows amd64 "))
    if not expected:
        raise ValueError(f"Unexpected version for {tool.name}")
    print(first, flush=True)


def install(directory: Path) -> None:
    if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("These CI tools require Windows x64")
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or directory.is_junction() or any(directory.iterdir()):
        raise ValueError("Expected an empty directory, not a link or junction")
    directory = directory.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        stage = Path(tmp)
        for tool in TOOLS:
            exe = stage / (tool.name + ".exe")
            extract(tool, download(tool), exe)
            verify_version(tool, exe)
        if list(directory.iterdir()) != [stage]:
            raise RuntimeError("Output directory changed during installation")
        for tool in TOOLS:
            name = tool.name + ".exe"
            (stage / name).rename(directory / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    install(parser.parse_args().directory)
