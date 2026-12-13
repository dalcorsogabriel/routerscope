"""Build the standalone desktop app: ``uv run --group packaging python packaging/build.py``.

Runs PyInstaller (one-folder build with ``routerscope-app`` and ``routerscope``), copies the
user README into the folder, smoke-tests the frozen executables and writes the archive:
``routerscope-<version>-<os>-<arch>.zip`` (Windows) or ``.tar.gz`` (macOS, Linux) into
``dist-app/``. ``--installer`` also builds the Inno Setup installer on Windows.
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGING = ROOT / "packaging"
sys.path.insert(0, str(PACKAGING))

from smoke import smoke  # noqa: E402


def target_tag() -> str:
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x64"
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    return f"{system}-{arch}"


def version() -> str:
    namespace: dict[str, str] = {}
    init = ROOT / "packages" / "routerscope" / "src" / "routerscope" / "__init__.py"
    exec(init.read_text(encoding="utf-8"), namespace)
    return namespace["__version__"]


def run_pyinstaller(out: Path) -> Path:
    for sub in ("pyinstaller", "work"):
        shutil.rmtree(out / sub, ignore_errors=True)
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(out / "pyinstaller"),
        "--workpath",
        str(out / "work"),
        str(PACKAGING / "pyinstaller" / "routerscope.spec"),
    ]
    print("$", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)
    return out / "pyinstaller" / "routerscope"


def folder_size(folder: Path) -> int:
    return sum(f.stat().st_size for f in folder.rglob("*") if f.is_file())


def make_archive(folder: Path, out: Path, name: str) -> Path:
    if sys.platform == "win32":
        archive = out / f"{name}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for f in sorted(folder.rglob("*")):
                zf.write(f, Path("routerscope") / f.relative_to(folder))
    else:
        archive = out / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(folder, arcname="routerscope")
    return archive


def find_iscc() -> str | None:
    found = shutil.which("ISCC") or shutil.which("iscc")
    if found:
        return found
    for base in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        import os

        root = os.environ.get(base)
        if not root:
            continue
        for sub in ("Inno Setup 6", "Programs/Inno Setup 6"):
            candidate = Path(root) / sub / "ISCC.exe"
            if candidate.is_file():
                return str(candidate)
    return None


def make_installer(folder: Path, out: Path, ver: str, tag: str) -> Path:
    iscc = find_iscc()
    if iscc is None:
        raise SystemExit("Inno Setup (ISCC.exe) not found; install it or omit --installer")
    name = f"routerscope-{ver}-{tag}-setup"
    subprocess.run(
        [
            iscc,
            f"/DAppVersion={ver}",
            f"/DSourceDir={folder}",
            f"/DOutputDir={out}",
            f"/DOutputName={name}",
            str(PACKAGING / "windows" / "routerscope.iss"),
        ],
        check=True,
    )
    return out / f"{name}.exe"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist-app", help="output folder")
    parser.add_argument("--no-smoke", action="store_true", help="skip the smoke check")
    parser.add_argument("--installer", action="store_true", help="also build the Inno Setup exe")
    args = parser.parse_args(argv)
    out: Path = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    ver, tag = version(), target_tag()
    folder = run_pyinstaller(out)
    shutil.copy(PACKAGING / "README-app.txt", folder / "README.txt")
    shutil.copy(ROOT / "LICENSE", folder / "LICENSE.txt")
    print(f"app folder: {folder} ({folder_size(folder) / 1e6:.1f} MB)")

    if not args.no_smoke:
        smoke(folder)
    name = f"routerscope-{ver}-{tag}"
    archive = make_archive(folder, out, name)
    print(f"archive: {archive} ({archive.stat().st_size / 1e6:.1f} MB)")
    if args.installer:
        installer = make_installer(folder, out, ver, tag)
        print(f"installer: {installer} ({installer.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
