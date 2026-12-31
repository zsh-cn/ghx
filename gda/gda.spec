import os
from pathlib import Path

SPEC_DIR = Path(SPECPATH).resolve() if "SPECPATH" in globals() else Path(os.getcwd()).resolve()
_candidates = [SPEC_DIR, SPEC_DIR.parent, Path.cwd().resolve()]
ROOT = next(
    (c for c in _candidates if (c / "config.py").is_file() and (c / "gda").is_dir()),
    SPEC_DIR.parent,
).resolve()

ENTRY = (ROOT / "gda" / "main.py").as_posix()
ICON = (ROOT / "ghx.ico").as_posix()

datas = [(ICON, ".")]
hiddenimports = [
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
    "config",
    "ui_theme",
    "tray",
    "logfile",
    "dnsclient",
]

a = Analysis(
    [ENTRY],
    pathex=[ROOT.as_posix()],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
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
    name="gda",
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
    icon=ICON,
    uac_admin=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="gda",
)
