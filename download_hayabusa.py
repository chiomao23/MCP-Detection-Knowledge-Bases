#!/usr/bin/env python3
"""Download the latest Hayabusa release for this platform and extract it to ./hayabusa/.

Usage:
    py -3.13 download_hayabusa.py

Env vars:
    HAYABUSA_LIBC   "gnu" (default) or "musl" — only used on Linux.
"""
import json
import platform
import sys
import urllib.request
import zipfile
from pathlib import Path

REPO = "Yamato-Security/hayabusa"
# Where the extracted binary and its rules/config end up — a "hayabusa" folder
# right next to this script, regardless of what directory it's run from.
DEST_DIR = Path(__file__).resolve().parent / "hayabusa"


def detect_asset_platform_arch():
    """Map this machine's OS/CPU to the platform/arch tags Hayabusa uses in its
    release asset filenames (e.g. "win"/"x64", "lin"/"aarch64", "mac"/"x64")."""
    system = platform.system()
    machine = platform.machine().lower()

    if system == "Windows":
        plat = "win"
        arch = {"amd64": "x64", "x86_64": "x64", "arm64": "aarch64", "x86": "x86", "i386": "x86"}.get(machine)
    elif system == "Linux":
        plat = "lin"
        arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
    elif system == "Darwin":
        plat = "mac"
        arch = {"x86_64": "x64", "arm64": "aarch64"}.get(machine)
    else:
        raise SystemExit(f"unsupported platform: {system}")

    if arch is None:
        raise SystemExit(f"unsupported architecture: {machine} on {system}")

    return plat, arch


def build_asset_name(version, plat, arch):
    """Build the exact release asset filename to look for, e.g.
    "hayabusa-3.10.0-win-x64.zip" or "hayabusa-3.10.0-lin-x64-gnu.zip".

    Linux builds come in glibc ("gnu") and musl flavors; default to glibc since
    it's the common case (regular distros, not Alpine), but let HAYABUSA_LIBC
    override it for musl-based systems.
    """
    import os

    if plat == "lin":
        libc = os.environ.get("HAYABUSA_LIBC", "gnu")
        if libc not in ("gnu", "musl"):
            raise SystemExit(f"HAYABUSA_LIBC must be 'gnu' or 'musl', got {libc!r}")
        return f"hayabusa-{version}-{plat}-{arch}-{libc}.zip"
    return f"hayabusa-{version}-{plat}-{arch}.zip"


def fetch_latest_release():
    """Call the GitHub API for the latest Hayabusa release metadata (tag name + asset list)."""
    url = f"https://api.github.com/repos/{REPO}/releases/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def find_asset_url(release, asset_name):
    """Find the download URL for a specific asset filename within a release's asset list."""
    for asset in release.get("assets", []):
        if asset.get("name") == asset_name:
            return asset["browser_download_url"]
    # Nothing matched — list what *is* available so the error is actionable
    # (e.g. if Hayabusa renames its asset naming scheme in a future release).
    available = [a.get("name") for a in release.get("assets", [])]
    raise SystemExit(
        f"no asset named {asset_name!r} in release {release.get('tag_name')}.\n"
        f"Available assets:\n  " + "\n  ".join(available)
    )


def download(url, dest_path):
    print(f"Downloading {url}")
    urllib.request.urlretrieve(url, dest_path)


def extract(zip_path, dest_dir):
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest_dir)


def find_binary(dest_dir, plat):
    """Locate the Hayabusa executable inside the extracted release folder.

    Release zips ship a version-suffixed binary name (e.g.
    "hayabusa-3.10.0-win-x64.exe"), not a plain "hayabusa.exe", so we glob for
    it rather than assuming an exact name. Excludes anything under a nested
    .git directory (the rules/ folder is itself a git submodule-style checkout).
    """
    pattern = "hayabusa*.exe" if plat == "win" else "hayabusa-*"
    matches = [p for p in dest_dir.rglob(pattern) if p.is_file() and ".git" not in p.parts]
    return matches[0] if matches else None


def main():
    plat, arch = detect_asset_platform_arch()

    print("Fetching latest Hayabusa release info...")
    release = fetch_latest_release()
    version = release["tag_name"].lstrip("v")  # tag is "v3.10.0", asset names use "3.10.0"
    asset_name = build_asset_name(version, plat, arch)
    print(f"Latest version: {version} -> target asset: {asset_name}")

    download_url = find_asset_url(release, asset_name)

    # Download to a temp filename next to DEST_DIR, then extract and clean up the
    # zip afterward — keeps a failed/partial download from being mistaken for a
    # real asset file on a later run.
    with_tmp = DEST_DIR.parent / f"{asset_name}.download"
    try:
        download(download_url, with_tmp)
        print(f"Extracting to {DEST_DIR}")
        extract(with_tmp, DEST_DIR)
    finally:
        with_tmp.unlink(missing_ok=True)

    binary = find_binary(DEST_DIR, plat)
    if binary is None:
        print(f"Extraction finished but no hayabusa binary was found under {DEST_DIR}", file=sys.stderr)
        sys.exit(1)

    # The zip doesn't preserve the execute bit on Linux/macOS, so set it ourselves.
    if plat != "win":
        binary.chmod(binary.stat().st_mode | 0o111)

    print(f"Done. Hayabusa binary at: {binary}")
    print(f"Set HAYABUSA_PATH={binary} (or add its directory to PATH) before running server.py")


if __name__ == "__main__":
    main()
