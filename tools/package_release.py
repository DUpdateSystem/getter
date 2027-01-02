#!/usr/bin/env python3
"""Build getter in release mode and create a .tar.xz distribution archive."""

import argparse
import json
import lzma
import os
import platform
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def source_timestamp() -> int:
    value = os.environ.get("SOURCE_DATE_EPOCH")
    if value is not None:
        return int(value)
    result = subprocess.run(
        ["git", "log", "-1", "--format=%ct"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )
    return int(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip() else 0


def write_archive(output: Path, name: str, files: dict) -> None:
    """Write a deterministic archive. Compression affects download size only."""
    output.parent.mkdir(parents=True, exist_ok=True)
    timestamp = source_timestamp()

    def add(tar: tarfile.TarFile, path: Path, arcname: str) -> None:
        info = tar.gettarinfo(str(path), arcname=arcname)
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = timestamp
        info.pax_headers = {}
        if info.isdir():
            info.mode = 0o755
            tar.addfile(info)
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                add(tar, child, f"{arcname}/{child.name}")
        elif info.issym():
            info.mode = 0o777
            tar.addfile(info)
        elif info.isfile():
            info.mode = 0o755 if info.mode & 0o111 else 0o644
            with path.open("rb") as source:
                tar.addfile(info, source)
        else:
            raise SystemExit(f"Unsupported file type: {path}")

    fd, temporary = tempfile.mkstemp(prefix=f".{name}-", suffix=".tmp", dir=output.parent)
    os.close(fd)
    try:
        with lzma.open(temporary, "wb", format=lzma.FORMAT_XZ, preset=9) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                directory = tarfile.TarInfo(name)
                directory.type = tarfile.DIRTYPE
                directory.mode = 0o755
                directory.mtime = timestamp
                tar.addfile(directory)
                for arcname, path in sorted(files.items()):
                    add(tar, Path(path), f"{name}/{arcname}")
        os.chmod(temporary, 0o644)
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="Optional Rust target triple; defaults to the native host")
    parser.add_argument("--output-dir", type=Path, help="Output directory (default: Cargo target directory/dist)")
    args = parser.parse_args()

    cargo = os.environ.get("CARGO", "cargo")
    rustc = subprocess.check_output([os.environ.get("RUSTC", "rustc"), "-vV"], cwd=ROOT, text=True)
    host = next(line.split(":", 1)[1].strip() for line in rustc.splitlines() if line.startswith("host:"))
    triple = args.target or host
    # Always pass --target so the archive name matches the compiler target.
    build = subprocess.run(
        [
            cargo,
            "build",
            "--release",
            "--locked",
            "-p",
            "getter",
            "--bin",
            "getter",
            "--target",
            triple,
            "--message-format=json-render-diagnostics",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        check=True,
    )
    executable = None
    for line in build.stdout.splitlines():
        if not line:
            continue
        message = json.loads(line)
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("target", {}).get("name") == "getter"
            and message.get("executable")
        ):
            executable = Path(message["executable"])
    if executable is None:
        raise SystemExit("Cargo did not report a getter executable")

    metadata = json.loads(
        subprocess.check_output(
            [cargo, "metadata", "--offline", "--locked", "--no-deps", "--format-version", "1"],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
        )
    )
    if "windows" in triple:
        system = "windows"
    elif "apple-darwin" in triple:
        system = "macos"
    elif "linux" in triple:
        system = "linux"
    elif "freebsd" in triple:
        system = "freebsd"
    else:
        system = platform.system().lower()
    name = f"getter-{system}-{triple.split('-', 1)[0]}"
    output_dir = args.output_dir or Path(metadata["target_directory"]) / "dist"
    output = (output_dir / f"{name}.tar.xz").resolve()
    files = {executable.name: executable, "LICENSE": ROOT / "LICENSE"}
    if system in {"linux", "freebsd", "macos"}:
        helper = Path(metadata["target_directory"]) / triple / "procward"
        subprocess.run(
            [cargo, "install", "--locked", "--root", str(helper), "--target", triple,
             "procward", "--version", "=0.6.1"], cwd=ROOT, check=True,
        )
        files.update({
            "procward": helper / "bin" / "procward",
            "procward-LICENSE.txt": ROOT / "tools/licenses/procward.txt",
            "procward-third-party.md": ROOT / "tools/licenses/procward-third-party.md",
        })
    write_archive(output, name, files)
    print(output)


if __name__ == "__main__":
    main()
