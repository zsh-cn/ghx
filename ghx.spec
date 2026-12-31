from __future__ import annotations
import os
import shutil
import subprocess
from pathlib import Path

ICONS = ("ghx.ico", "ghx-running.ico", "ghx-error.ico")
DLL_NAMES = (
    "libcrypto-3-x64.dll",
    "libssl-3-x64.dll",
    "libcrypto-1_1-x64.dll",
    "libssl-1_1-x64.dll",
)


def _candidate_exes() -> list[Path]:
    found: list[Path] = []
    override = os.environ.get("GHX_OPENSSL")
    if override:
        found.append(Path(override))
    for base in (
        r"C:\Program Files\Git",
        r"C:\Program Files (x86)\Git",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Git"),
    ):
        if base and "%" not in base:
            found += [
                Path(base) / "ucrt64" / "bin" / "openssl.exe",
                Path(base) / "mingw64" / "bin" / "openssl.exe",
                Path(base) / "usr" / "bin" / "openssl.exe",
            ]
    try:
        proc = subprocess.run(
            ["git", "--exec-path"], capture_output=True, text=True, timeout=10
        )
        if proc.returncode == 0 and proc.stdout.strip():
            root = Path(proc.stdout.strip()).parent.parent
            found += [
                root / "ucrt64" / "bin" / "openssl.exe",
                root / "mingw64" / "bin" / "openssl.exe",
                root / "usr" / "bin" / "openssl.exe",
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    which = shutil.which("openssl")
    if which:
        found.append(Path(which))
    unique: list[Path] = []
    for path in found:
        if path.is_file() and path not in unique:
            unique.append(path)
    return unique


def _dlls_for(exe: Path) -> list[Path]:
    dirs = [exe.parent]
    for rel in ("../mingw64/bin", "../ucrt64/bin"):
        sibling = (exe.parent / rel).resolve()
        if sibling.is_dir():
            dirs.append(sibling)
    for directory in dirs:
        crypto = directory / DLL_NAMES[0]
        legacy = directory / DLL_NAMES[2]
        if crypto.is_file() or legacy.is_file():
            return [p for p in (directory / name for name in DLL_NAMES) if p.is_file()]
    return []


def _cnf_for(exe: Path) -> Path | None:
    for path in (
        exe.parent / "openssl.cnf",
        exe.parent.parent / "etc" / "ssl" / "openssl.cnf",
        exe.parent.parent.parent / "etc" / "ssl" / "openssl.cnf",
        exe.parent.parent / "ucrt64" / "etc" / "ssl" / "openssl.cnf",
    ):
        if path.is_file():
            return path
    return None


def _pick_openssl() -> tuple[Path, list[Path], Path | None]:
    candidates = _candidate_exes()
    if not candidates:
        raise SystemExit(
            "找不到 openssl.exe：请安装 Git for Windows，或把 openssl.exe 放到程序目录，"
            "或用环境变量 GHX_OPENSSL 指定它的完整路径。"
        )
    for exe in candidates:
        dlls = _dlls_for(exe)
        if dlls:
            return exe, dlls, _cnf_for(exe)
    raise SystemExit(
        f"找到了 {candidates[0]}，但旁边没有 libcrypto/libssl（{', '.join(DLL_NAMES)}）。"
        "请把完整的 openssl 目录（含 dll）放到程序目录，或用 GHX_OPENSSL 指向它。"
    )


OPENSSL, OPENSSL_DLLS, OPENSSL_CNF = _pick_openssl()

binaries = [(OPENSSL.as_posix(), "openssl")]
binaries += [(dll.as_posix(), "openssl") for dll in OPENSSL_DLLS]

datas = [(icon, ".") for icon in ICONS]
if OPENSSL_CNF is not None:
    datas.append((OPENSSL_CNF.as_posix(), "openssl"))

GDA_HIDDENIMPORTS = [
    "gda",
    "gda.gui",
    "gda.manager",
    "gda.gitclone",
    "gda.downloader",
    "gda.optimizer",
    "gda.api",
    "gda.transport",
    "gda.settings",
    "gda.parser",
]

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=GDA_HIDDENIMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ghx",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="ghx.ico",
    uac_admin=True,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="ghx",
)
