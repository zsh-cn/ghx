"""一键打包 GDA 独立程序并生成发行压缩包。

用法（在项目根目录执行，或 `python gda/build.py`）：
    py -3.14 gda/build.py

产物：
    dist/gda/gda.exe（onedir 目录包）
    dist/gda-v<版本>.zip（与 dist/ghx-v<版本>.zip 同风格）
"""
from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def main() -> int:
    sys.path.insert(0, str(ROOT))
    import config

    spec = ROOT / "gda" / "gda.spec"
    dist_dir = ROOT / "dist"
    work_dir = ROOT / "build" / "gda"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        str(spec),
    ]
    print("执行：", " ".join(cmd))
    subprocess.run(cmd, check=True, cwd=str(ROOT))

    bundle_dir = dist_dir / "gda"
    if not (bundle_dir / ("gda.exe" if sys.platform == "win32" else "gda")).exists():
        print("未找到打包产物可执行文件", file=sys.stderr)
        return 1

    zip_path = dist_dir / f"gda-v{config.VERSION}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(bundle_dir.rglob("*")):
            if path.is_file():
                arcname = path.relative_to(bundle_dir).as_posix()
                zf.write(path, arcname)
    print(f"打包完成：{bundle_dir}")
    print(f"压缩包：{zip_path} ({zip_path.stat().st_size // 1024 // 1024} MB)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
