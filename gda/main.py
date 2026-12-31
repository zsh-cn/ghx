"""GDA 独立程序入口。

支持：
  python -m gda                      启动图形界面
  python -m gda --selftest           界面自检（创建主窗口后约 1.5 秒自动关闭）
  python -m gda --version            输出版本号（与 GHX 的 config.VERSION 一致）
  python -m gda --url <链接> [--out 目录] [--threads N]   无界面命令行下载
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

def _run_cli_download(args) -> int:
    from gda import parser
    from gda.downloader import DownloadTask
    from gda.settings import load
    from ui_theme import format_bytes

    try:
        parsed = parser.parse_input(args.url, ref=args.ref)
    except ValueError as exc:
        print(f"参数错误：{exc}", file=sys.stderr)
        return 2

    url = parsed.url
    filename = args.filename or parsed.filename
    if parsed.kind in ("repo", "git"):
        branch = args.ref or parsed.ref or "main"
        url = parser.codeload_zip_url(parsed.owner, parsed.repo, branch)
        filename = args.filename or f"{parsed.repo}-{branch}.zip"

    settings = load()
    if args.threads:
        settings.threads = args.threads
    out_dir = Path(args.out).expanduser().resolve() if args.out else Path(settings.download_dir)

    print(f"GDA v{_version()} 开始下载：{url}")
    print(f"保存到：{out_dir / (filename or '')}")
    task = DownloadTask(url, out_dir, filename=filename, settings=settings)
    task.start()
    last_print = 0.0
    while task.stats.state not in ("completed", "error", "cancelled"):
        now = time.monotonic()
        if now - last_print >= 1.0:
            s = task.stats
            pct = f"{s.percent:.1f}%" if s.percent is not None else "大小未知"
            print(
                f"[{time.strftime('%H:%M:%S')}] {pct}  "
                f"{format_bytes(s.done)} / {format_bytes(s.total) if s.total else '未知'}  "
                f"速度 {format_bytes(int(s.speed))}/s  线路 {s.line_label}  {s.message}"
            )
            last_print = now
        time.sleep(0.2)
    s = task.stats
    task.close()
    if s.state == "completed":
        print(f"下载完成：{s.path}（{format_bytes(s.done)}）")
        return 0
    print(f"下载未成功（{s.state}）：{s.message}", file=sys.stderr)
    return 1

def _version() -> str:
    import config

    return config.VERSION

def main(argv: list[str] | None = None) -> int:
    import argparse

    argv = list(sys.argv[1:] if argv is None else argv)
    parser_cli = argparse.ArgumentParser(prog="gda", description="GDA — GitHub 下载加速工具（与 GHX 共用版本号）")
    parser_cli.add_argument("--selftest", action="store_true", help="界面自检后自动退出")
    parser_cli.add_argument("--version", action="store_true", help="显示版本号并退出")
    parser_cli.add_argument("--url", help="下载地址（Release 资产、Raw、分支 Zip 或仓库简写）")
    parser_cli.add_argument("--out", help="下载保存目录（CLI 模式）")
    parser_cli.add_argument("--filename", help="指定保存文件名（可选）")
    parser_cli.add_argument("--threads", type=int, default=0, help="覆盖默认并发线程数（CLI 模式）")
    parser_cli.add_argument("--ref", help="分支 / 标签 / Commit（下载源码 Zip 时使用）")
    args = parser_cli.parse_args(argv)

    if args.version:
        print(f"GDA v{_version()}")
        return 0
    if args.url and not args.selftest:
        return _run_cli_download(args)

    from gda.gui import run_gui

    return run_gui(selftest=args.selftest)

if __name__ == "__main__":
    raise SystemExit(main())
