from __future__ import annotations

import os
import sys
import sysconfig
from pathlib import Path


def _ensure_android_runtime() -> None:
    """Ensure Android/Termux shared libs are visible before importing C-extension stdlib modules."""
    is_android = (
        "android" in sysconfig.get_platform().lower()
        or bool(os.environ.get("ANDROID_ROOT"))
        or bool(os.environ.get("TERMUX_VERSION"))
    )
    if not is_android:
        return
    lib_dir = Path(sys.executable).resolve().parent.parent / "lib"
    if not lib_dir.is_dir():
        return
    cur = os.environ.get("LD_LIBRARY_PATH", "")
    parts = [p for p in cur.split(":") if p]
    if str(lib_dir) not in parts:
        os.environ["LD_LIBRARY_PATH"] = f"{lib_dir}:{cur}" if cur else str(lib_dir)
        if os.environ.get("WIREVCR_PY_REEXEC") != "1":
            os.environ["WIREVCR_PY_REEXEC"] = "1"
            os.execv(sys.executable, [sys.executable, *sys.argv])


_ensure_android_runtime()

import hashlib
import platform
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile

try:
    from . import __version__
except ImportError:
    __version__ = "0.1.0"


def _detect_target() -> tuple[str, str, str, str]:
    sys_name = platform.system().lower()
    is_android = (
        "android" in sysconfig.get_platform().lower()
        or bool(os.environ.get("ANDROID_ROOT"))
        or bool(os.environ.get("TERMUX_VERSION"))
    )
    if is_android:
        go_os = "android"
    elif sys_name == "linux":
        go_os = "linux"
    elif sys_name == "darwin":
        go_os = "darwin"
    elif sys_name == "windows":
        go_os = "windows"
    else:
        raise RuntimeError(f"Unsupported OS: {sys_name}")

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        go_arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        go_arch = "arm64"
    else:
        raise RuntimeError(f"Unsupported CPU architecture: {machine}")

    if go_os == "windows":
        go_arch = "amd64"
    ext = ".zip" if go_os == "windows" else ".tar.gz"
    exe = "wirevcr.exe" if go_os == "windows" else "wirevcr"
    return go_os, go_arch, ext, exe


def _download_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "wirevcr-py-wrapper"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def _resolve_binary() -> Path:
    override = os.environ.get("WIREVCR_BIN")
    if override:
        return Path(override)

    go_os, go_arch, ext, exe = _detect_target()
    found = shutil.which(exe)
    self_path = Path(sys.argv[0]).resolve() if sys.argv else None
    if found and Path(found).resolve() != self_path and os.environ.get("WIREVCR_FORCE_DOWNLOAD") != "1":
        return Path(found)

    repo = os.environ.get("WIREVCR_REPO", "imadeddinedz/wirevcr")
    version = os.environ.get("WIREVCR_VERSION", f"v{__version__}")
    tag = version if version.startswith("v") else f"v{version}"
    ver_no_v = tag[1:]

    cache_dir = Path.home() / ".cache" / "wirevcr" / "python" / tag / f"{go_os}_{go_arch}"
    bin_path = cache_dir / exe
    if bin_path.is_file():
        return bin_path

    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = f"wirevcr_{ver_no_v}_{go_os}_{go_arch}{ext}"
    base_url = f"https://github.com/{repo}/releases/download/{tag}"

    archive_bytes = _download_bytes(f"{base_url}/{archive}")
    checksums = _download_bytes(f"{base_url}/checksums.txt").decode("utf-8")

    expected = None
    for line in checksums.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == archive:
            expected = parts[0].lower()
            break
    if not expected:
        raise RuntimeError(f"Checksum entry missing for {archive}")

    actual = hashlib.sha256(archive_bytes).hexdigest().lower()
    if actual != expected:
        raise RuntimeError(f"SHA-256 mismatch for {archive}: expected {expected}, got {actual}")

    archive_path = cache_dir / archive
    archive_path.write_bytes(archive_bytes)
    try:
        if go_os == "windows":
            with zipfile.ZipFile(archive_path, "r") as zf:
                bin_path.write_bytes(zf.read(exe))
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                src = tf.extractfile(exe)
                if src is None:
                    raise RuntimeError(f"{exe} missing inside {archive}")
                with src:
                    bin_path.write_bytes(src.read())
            bin_path.chmod(0o755)
    finally:
        archive_path.unlink(missing_ok=True)

    return bin_path


def main() -> None:
    try:
        bin_path = _resolve_binary()
    except Exception as exc:
        print(f"wirevcr wrapper error: {exc}", file=sys.stderr)
        sys.exit(1)

    proc = subprocess.run([str(bin_path), *sys.argv[1:]], check=False)
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
