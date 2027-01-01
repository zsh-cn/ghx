from __future__ import annotations

import contextlib
import os
import queue
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import config
import logfile
from ui_theme import NATIVE_THEMES, detect_dark, enable_dpi_awareness, font as ui_font, format_bytes, theme_of

from . import REPO_URL, parser
from .api import GitHubApiError, GitHubClient, Release
from .manager import DownloadManager
from .settings import GdaSettings, load as load_settings

SPEED_TEST_SAMPLE_URL = (
    "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/"
    "ripgrep-14.1.1-x86_64-pc-windows-msvc.zip"
)
STATE_LABELS = {
    "pending": "等待中",
    "probing": "优选线路中",
    "running": "下载中",
    "paused": "已暂停",
    "completed": "已完成",
    "error": "失败",
    "cancelled": "已取消",
}
STATE_LABELS_CLONE = {**STATE_LABELS, "running": "克隆中", "probing": "准备克隆"}

def resource_icon() -> str:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    ico = Path(base) / "ghx.ico"
    return str(ico) if ico.is_file() else ""

def ghx_local_proxy(app) -> str | None:
    if app is None:
        return None
    engine = getattr(app, "engine", None)
    try:
        if engine is not None and engine.is_alive():
            port = (getattr(engine, "ports", None) or {}).get("proxy")
            if port:
                return f"http://127.0.0.1:{port}"
    except Exception:
        pass
    return None

class GdaWindow:

    def __init__(
        self,
        master: tk.Misc | None,
        manager: DownloadManager,
        *,
        host_app=None,
        standalone: bool = False,
    ):
        self.host_app = host_app
        self.embedded = host_app is not None and not standalone
        self.manager = manager
        self.settings: GdaSettings = manager.settings
        self._closing = False

        self.win = tk.Tk() if standalone else tk.Toplevel(master)
        self.win.title("GDA")
        self.win.minsize(920, 760)
        with contextlib.suppress(Exception):
            self.win.iconbitmap(resource_icon())
        with contextlib.suppress(Exception):
            from tray import set_window_icon

            set_window_icon(self.win, resource_icon() or None)
        self.win.protocol("WM_DELETE_WINDOW", self._on_close)

        palette = getattr(host_app, "_palette", None) if self.embedded else None
        self.palette = palette or theme_of(detect_dark())
        self._dark = False if palette else detect_dark()
        self._setup_styles()

        self._queue: queue.Queue = queue.Queue()
        self._task_rows: dict[int, str] = {}
        self._row_states: dict[int, tuple] = {}
        self.releases: list[Release] = []
        self.current_release: Release | None = None
        self._rel_tag_to_index: dict[str, int] = {}
        self._selected_task_id: int | None = None

        self.manager.add_listener(self._on_tasks_event)
        self._build_ui()
        self.win.protocol("WM_DELETE_WINDOW", self._on_close)
        with contextlib.suppress(tk.TclError):
            self.win.update_idletasks()
            sw = self.win.winfo_screenwidth() or 1920
            sh = self.win.winfo_screenheight() or 1080
            width = min(max(1040, self.win.winfo_reqwidth()), max(960, sw - 60))
            height = min(max(880, self.win.winfo_reqheight()), max(760, sh - 90))
            self.win.geometry(f"{width}x{height}+30+20")
        self._refresh_task_tree(force=True)
        self.win.after(200, self._poll_queue)
        self.win.after(300, self._tick)
        self.win.bind("<Destroy>", self._on_destroy_event, add="+")

    def _setup_styles(self) -> None:
        style = ttk.Style(self.win)
        try:
            available = style.theme_names()
            for theme_name in NATIVE_THEMES if not self.embedded else ():
                if theme_name in available:
                    style.theme_use(theme_name)
                    break
        except tk.TclError:
            pass
        pal = self.palette
        family, size = ui_font()
        self.win.option_add("*Font", (family, size))
        with contextlib.suppress(tk.TclError):
            self.win.configure(background=pal["bg"])
        style.configure("GdaTitle.TLabel", font=(family, 13, "bold"), foreground=pal["fg"])
        style.configure("GdaSub.TLabel", font=(family, 9), foreground=pal["muted"])
        style.configure("GdaLink.TLabel", font=(family, 9), foreground=pal["link"])
        style.configure("Treeview", rowheight=24)
        style.configure("GdaStatus.Horizontal.TProgressbar", troughcolor=pal["field"])

    def _lbl(self, parent, text: str, muted: bool = False) -> ttk.Label:
        style = "GdaSub.TLabel" if muted else "TLabel"
        return ttk.Label(parent, text=text, style=style)

    def _build_ui(self) -> None:
        win = self.win
        top = ttk.Frame(win, padding=(14, 10, 14, 6))
        top.pack(fill="x")
        self._title_label = ttk.Label(
            top, text="GitHub 下载加速工具", style="GdaTitle.TLabel"
        )
        self._title_label.pack(side="left")
        ttk.Button(top, text="设置", command=self._open_settings).pack(side="right", padx=(6, 0))
        ttk.Button(top, text="线路测速", command=self._open_speedtest).pack(side="right", padx=(6, 0))

        self.ghx_bar = ttk.Frame(win, padding=(14, 0, 14, 4))
        self.ghx_proxy_var = tk.BooleanVar(value=False)
        self.ghx_check = ttk.Checkbutton(
            self.ghx_bar,
            text="使用 GHX 本机代理线路（当前 GHX 加速未运行）",
            variable=self.ghx_proxy_var,
            state="disabled",
        )
        self.ghx_check.pack(side="left")
        if self.embedded:
            self.ghx_bar.pack(fill="x")
            self._refresh_ghx_bar()

        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=False, padx=14, pady=(2, 6))
        self.nb = nb

        self._build_release_tab(nb)
        self._build_single_tab(nb)
        self._build_clone_tab(nb)

        dir_bar = ttk.Frame(win, padding=(14, 0, 14, 4))
        dir_bar.pack(fill="x")
        self._lbl(dir_bar, "下载目录：").pack(side="left")
        self.dir_var = tk.StringVar(value=self.settings.download_dir)
        ttk.Entry(dir_bar, textvariable=self.dir_var).pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(dir_bar, text="浏览…", command=self._choose_download_dir).pack(side="left", padx=(0, 6))
        ttk.Button(dir_bar, text="打开目录", command=lambda: self._open_path(self.dir_var.get())).pack(side="left")

        box = ttk.LabelFrame(win, text="任务列表（多线程分片 / 镜像优选 / 断点续传）", padding=(10, 6))
        box.pack(fill="both", expand=True, padx=14, pady=(0, 6))

        cols = ("name", "kind", "progress", "size", "speed", "line", "state")
        tree = ttk.Treeview(box, columns=cols, show="headings", selectmode="browse", height=8)
        specs = {
            "name": ("文件名 / 仓库", 290, "w"),
            "kind": ("类型", 52, "center"),
            "progress": ("进度", 110, "w"),
            "size": ("已下载 / 总大小", 165, "e"),
            "speed": ("速度", 95, "e"),
            "line": ("当前线路", 155, "w"),
            "state": ("状态", 88, "w"),
        }
        for col, (text, width, anchor) in specs.items():
            tree.heading(col, text=text)
            tree.column(col, width=width, minwidth=40, anchor=anchor, stretch=(col in ("name", "line")))
        sb = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.task_tree = tree
        tree.bind("<<TreeviewSelect>>", self._on_task_select)
        tree.bind("<Button-3>", self._on_task_right_click)

        progress_row = ttk.Frame(win, padding=(14, 0, 14, 4))
        progress_row.pack(fill="x")
        self.detail_progress = ttk.Progressbar(progress_row, mode="determinate", maximum=100.0)
        self.detail_progress.pack(side="left", fill="x", expand=True)
        self.detail_var = tk.StringVar(value="选择任务可查看详情；关闭本窗口时任务继续在后台运行。")
        ttk.Label(win, textvariable=self.detail_var, style="GdaSub.TLabel", padding=(14, 0, 14, 4)).pack(anchor="w")

        btns = ttk.Frame(win, padding=(14, 0, 14, 8))
        btns.pack(fill="x")
        for text, cmd in (
            ("暂停", self._task_pause),
            ("继续", self._task_resume),
            ("重试", self._task_retry),
            ("取消", self._task_cancel),
            ("打开目录", self._task_open_dir),
            ("清除已完成", self._clear_finished),
        ):
            ttk.Button(btns, text=text, command=cmd).pack(side="left", padx=(0, 6))

        self.ctx_menu = tk.Menu(win, tearoff=0)
        for label, cmd in (
            ("暂停 / 继续", self._task_toggle_pause),
            ("重试任务", self._task_retry),
            ("取消任务", self._task_cancel),
            ("打开所在目录", self._task_open_dir),
        ):
            self.ctx_menu.add_command(label=label, command=cmd)

        foot = ttk.Frame(win, padding=(14, 0, 14, 8))
        foot.pack(fill="x")
        self.global_var = tk.StringVar(value="就绪")
        ttk.Label(foot, textvariable=self.global_var, style="GdaSub.TLabel").pack(side="left")
        link = ttk.Label(foot, text=f"仓库：{REPO_URL}  ·  {config.VERSION}", style="GdaLink.TLabel", cursor="hand2")
        link.pack(side="right")
        link.bind("<Button-1>", lambda _e: webbrowser.open(REPO_URL))

    def _refresh_ghx_bar(self) -> None:
        proxy = ghx_local_proxy(self.host_app)
        if proxy:
            self.ghx_check.configure(
                state="normal", text=f"使用 GHX 本机加速代理（{proxy}，线路已随 GHX 优选）"
            )
            self.ghx_bar.configure(style="TFrame")
        else:
            text = "提示：当前未检测到运行中的 GHX 加速。开启 GHX 加速后此处可勾选借用 GHX 线路。"
            self.ghx_check.configure(state="disabled", text=text)
        if not self._closing:
            with contextlib.suppress(tk.TclError):
                self.win.after(3000, self._refresh_ghx_bar)

    def _build_release_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=(10, 8))
        nb.add(tab, text="Releases 资产下载")

        row1 = ttk.Frame(tab)
        row1.pack(fill="x")
        self._lbl(row1, "仓库或 Release 链接：").pack(side="left")
        self.rel_var = tk.StringVar()
        entry = ttk.Entry(row1, textvariable=self.rel_var)
        entry.pack(side="left", fill="x", expand=True, padx=(4, 6))
        entry.bind("<Return>", lambda _e: self._parse_release())
        ttk.Button(row1, text="解析 Release", command=self._parse_release).pack(side="left")
        self.rel_status_var = tk.StringVar(value="支持 owner/repo、releases 页面链接或直接粘贴资产下载地址")
        ttk.Label(tab, textvariable=self.rel_status_var, style="GdaSub.TLabel").pack(anchor="w", pady=(4, 4))

        row2 = ttk.Frame(tab)
        row2.pack(fill="x", pady=(0, 6))
        self._lbl(row2, "版本：").pack(side="left")
        self.rel_combo_var = tk.StringVar()
        self.rel_combo = ttk.Combobox(row2, textvariable=self.rel_combo_var, state="readonly", width=62)
        self.rel_combo.pack(side="left", fill="x", expand=True, padx=(4, 6))
        self.rel_combo.bind("<<ComboboxSelected>>", self._on_release_combo)
        ttk.Button(row2, text="下载源码 Zip", command=self._download_release_zip).pack(side="left", padx=(0, 6))
        ttk.Button(row2, text="克隆此版本", command=self._clone_selected_release).pack(side="left")

        area = ttk.Frame(tab)
        area.pack(fill="both", expand=True)
        cols = ("name", "size", "type", "count", "hash")
        tree = ttk.Treeview(area, columns=cols, show="headings", selectmode="extended", height=6)
        for col, text, width, anchor in (
            ("name", "资产文件名（双击可直接下载）", 360, "w"),
            ("size", "大小", 100, "e"),
            ("type", "类型", 120, "w"),
            ("count", "下载量", 80, "e"),
            ("hash", "SHA-256", 70, "center"),
        ):
            tree.heading(col, text=text)
            tree.column(col, width=width, anchor=anchor, stretch=(col == "name"))
        sb = ttk.Scrollbar(area, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.asset_tree = tree
        tree.bind("<Double-1>", lambda _e: self._download_selected_assets(single_only=True))

        btn_row = ttk.Frame(tab)
        btn_row.pack(fill="x", pady=(8, 0))
        ttk.Button(btn_row, text="下载选中资产", command=self._download_selected_assets).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text="全部下载", command=self._download_all_assets).pack(side="left", padx=(0, 6))
        ttk.Button(btn_row, text="全选", command=lambda: self.asset_tree.selection_set(self.asset_tree.get_children())).pack(side="left")

    def _build_single_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=(10, 10))
        nb.add(tab, text="Raw / 源码 Zip 下载")

        ttk.Label(
            tab,
            text="支持 Raw 原始文件链接、github.com 的 /blob/ 链接、Release 资产直链，或输入 owner/repo 配合下方分支下载源码 Zip。",
            style="GdaSub.TLabel",
            wraplength=920,
        ).pack(anchor="w", pady=(0, 8))

        row1 = ttk.Frame(tab)
        row1.pack(fill="x", pady=(0, 8))
        self._lbl(row1, "链接 / 仓库：").pack(side="left")
        self.single_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.single_var).pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(row1, text="粘贴", command=self._paste_single).pack(side="left", padx=(0, 6))
        ttk.Button(row1, text="优选下载文件", command=lambda: self._start_single_download(False)).pack(side="left")

        row2 = ttk.Frame(tab)
        row2.pack(fill="x")
        self._lbl(row2, "分支 / 标签 / Commit：").pack(side="left")
        self.ref_combo_var = tk.StringVar(value="main")
        self.ref_combo = ttk.Combobox(row2, textvariable=self.ref_combo_var, values=["main", "master"], width=30)
        self.ref_combo.pack(side="left", padx=(4, 6))
        ttk.Button(row2, text="拉取分支列表", command=self._load_branches).pack(side="left", padx=(0, 6))
        ttk.Button(row2, text="下载分支源码 Zip", command=lambda: self._start_single_download(True)).pack(side="left")
        self.single_status_var = tk.StringVar(value="分支 Zip 使用 codeload 原始地址，并自动经过镜像优选与多线程分片下载。")
        ttk.Label(tab, textvariable=self.single_status_var, style="GdaSub.TLabel", wraplength=920).pack(anchor="w", pady=(10, 0))

    def _build_clone_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=(10, 10))
        nb.add(tab, text="Git 仓库克隆")

        ttk.Label(
            tab,
            text="使用系统 git 命令克隆，自动在多镜像与 GitHub 直连间测速优选并依次回退。支持浅克隆与子模块镜像重写。",
            style="GdaSub.TLabel",
            wraplength=920,
        ).pack(anchor="w", pady=(0, 10))

        row1 = ttk.Frame(tab)
        row1.pack(fill="x", pady=(0, 8))
        self._lbl(row1, "仓库地址：").pack(side="left")
        self.clone_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.clone_var).pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(row1, text="优选克隆", command=self._start_clone).pack(side="left")

        row2 = ttk.Frame(tab)
        row2.pack(fill="x", pady=(0, 8))
        self._lbl(row2, "分支/标签：").pack(side="left")
        self.clone_branch_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.clone_branch_var, width=22).pack(side="left", padx=(4, 14))
        self.clone_depth_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="浅克隆（--depth 1）", variable=self.clone_depth_var).pack(side="left", padx=(0, 14))
        self.clone_submodules_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="拉取子模块", variable=self.clone_submodules_var).pack(side="left")

        row3 = ttk.Frame(tab)
        row3.pack(fill="x")
        self._lbl(row3, "保存到目录：").pack(side="left")
        self.clone_dir_var = tk.StringVar(value=self.settings.download_dir)
        ttk.Entry(row3, textvariable=self.clone_dir_var).pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(row3, text="浏览…", command=self._choose_clone_dir).pack(side="left")

    def _apply_current_dir(self) -> str:
        old_target = self.settings.download_dir
        target = self.dir_var.get().strip() or old_target
        self.settings.download_dir = target
        self.manager.settings.download_dir = target
        if self.clone_dir_var.get() == old_target:
            self.clone_dir_var.set(target)
        return target

    def _effective_proxy_override(self) -> str | None:
        if self.ghx_proxy_var.get():
            return ghx_local_proxy(self.host_app)
        return self.settings.effective_proxy()

    def _api_client(self) -> GitHubClient:
        proxy = self._effective_proxy_override()
        return GitHubClient(
            token=self.settings.github_token,
            proxy=proxy,
            timeout=self.settings.timeout,
        )

    def _post(self, fn) -> None:
        self._queue.put(fn)

    def _on_tasks_event(self) -> None:
        self._queue.put(("refresh_tasks", None))

    def _poll_queue(self) -> None:
        if self._closing:
            return
        try:
            dirty = False
            for _ in range(200):
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if isinstance(item, tuple) and len(item) == 2 and item[0] == "refresh_tasks":
                    dirty = True
                    continue
                elif callable(item):
                    item()
                    dirty = True
            if dirty:
                self._tick_tasks()
            if not self._closing and self.win.winfo_exists():
                self.win.after(200, self._poll_queue)
        except tk.TclError:
            self._closing = True

    def _tick(self) -> None:
        if self._closing:
            return
        try:
            self._tick_tasks()
            if not self._closing and self.win.winfo_exists():
                self.win.after(400, self._tick)
        except tk.TclError:
            self._closing = True

    def _choose_download_dir(self) -> None:
        chosen = filedialog.askdirectory(parent=self.win, initialdir=self.dir_var.get() or str(Path.home()))
        if chosen:
            self.dir_var.set(chosen)
            self.settings.download_dir = chosen
            self.manager.settings.download_dir = chosen

    def _choose_clone_dir(self) -> None:
        chosen = filedialog.askdirectory(parent=self.win, initialdir=self.clone_dir_var.get() or str(Path.home()))
        if chosen:
            self.clone_dir_var.set(chosen)

    @staticmethod
    def _open_path(path: str) -> None:
        if not path:
            return
        target = Path(path)
        try:
            if target.is_file() and sys.platform == "win32":
                import subprocess

                subprocess.Popen(["explorer", "/select,", str(target)])
            elif sys.platform == "win32" and hasattr(os, "startfile"):
                os.startfile(str(target))
            elif target.is_dir():
                webbrowser.open(target.as_uri())
        except Exception:
            pass

    def _paste_single(self) -> None:
        with contextlib.suppress(tk.TclError):
            self.single_var.set(self.win.clipboard_get().strip())

    def _parse_release(self) -> None:
        raw = self.rel_var.get().strip()
        try:
            parsed = parser.parse_input(raw)
        except ValueError as exc:
            messagebox.showwarning("地址无法识别", str(exc), parent=self.win)
            return

        if parsed.kind == "release_asset":
            self._start_file_task(
                parsed.url, filename=parsed.filename, dest_dir=self._apply_current_dir()
            )
            owner, repo, tag = parsed.owner, parsed.repo, parsed.tag
        elif parsed.kind in ("release_page", "repo", "git", "source_zip"):
            owner, repo, tag = parsed.owner, parsed.repo, parsed.tag
            if parsed.kind == "source_zip" and parsed.ref and not tag:
                pass
        elif parsed.kind == "raw":
            self.nb.select(1)
            self.single_var.set(parsed.url)
            self.single_status_var.set(f"已识别为 Raw 文件（{parsed.ref}），点击「优选下载文件」开始下载。")
            return
        else:
            self._start_file_task(parsed.url, filename=parsed.filename, dest_dir=self._apply_current_dir())
            return

        self.rel_status_var.set(f"正在从 GitHub 获取 {owner}/{repo} 的 Releases…")
        proxy = self._effective_proxy_override()
        token = self.settings.github_token
        timeout = self.settings.timeout

        def worker():
            client = GitHubClient(token=token, proxy=proxy, timeout=timeout)
            try:
                releases = client.list_releases(owner, repo, per_page=30, max_pages=2)
                error = ""
            except GitHubApiError as exc:
                releases, error = [], str(exc)
            except Exception as exc:
                releases, error = [], f"获取 Releases 失败：{exc}"
            selected_tag = tag
            if tag == "latest" and not error:
                try:
                    latest = client.latest_release(owner, repo)
                    if all(r.tag_name != latest.tag_name for r in releases):
                        releases.insert(0, latest)
                    selected_tag = latest.tag_name
                except Exception:
                    selected_tag = ""

            def apply():
                self.releases = releases
                self._rel_tag_to_index = {r.tag_name: idx for idx, r in enumerate(releases)}
                titles = [r.display_title() for r in releases]
                self.rel_combo.configure(values=titles)
                if error:
                    self.rel_status_var.set(error)
                    return
                if not releases:
                    self.rel_status_var.set(f"{owner}/{repo} 暂无 Release。可使用「下载源码 Zip」下载分支源码。")
                    self.current_release = None
                    self._fill_assets(None)
                    return
                chosen_idx = 0
                if selected_tag and selected_tag in self._rel_tag_to_index:
                    chosen_idx = self._rel_tag_to_index[selected_tag]
                else:
                    for idx, r in enumerate(releases):
                        if not r.draft and not r.prerelease:
                            chosen_idx = idx
                            break
                self.rel_combo.current(chosen_idx)
                self._select_release_at(chosen_idx)
                self.rel_status_var.set(
                    f"已加载 {owner}/{repo} 共 {len(releases)} 个版本；当前 "
                    f"{self.current_release.tag_name} 含 {len(self.current_release.assets)} 个资产。"
                )

            self._post(apply)

        threading.Thread(target=worker, daemon=True).start()

    def _on_release_combo(self, _event=None) -> None:
        idx = self.rel_combo.current()
        if 0 <= idx < len(self.releases):
            self._select_release_at(idx)

    def _select_release_at(self, idx: int) -> None:
        rel = self.releases[idx]
        self.current_release = rel
        self._fill_assets(rel)

    @staticmethod
    def _asset_kind_label(asset) -> str:
        name = (asset.name or "").lower()
        for ext, label in (
            (".tar.gz", "tar.gz"),
            (".tar.xz", "tar.xz"),
            (".tar.bz2", "tar.bz2"),
            (".zip", "ZIP"),
            (".7z", "7z"),
            (".dmg", "DMG"),
            (".msi", "安装包"),
            (".exe", "EXE"),
            (".deb", "DEB"),
            (".rpm", "RPM"),
            (".apk", "APK"),
            (".sha256", "校验值"),
        ):
            if name.endswith(ext):
                return label
        ctype = (asset.content_type or "").split(";")[0].strip()
        if ctype and "/" in ctype:
            sub = ctype.split("/")[-1]
            if sub.startswith("x-"):
                sub = sub[2:]
            return sub[:14] or "文件"
        return "文件"

    def _fill_assets(self, rel: Release | None) -> None:
        tree = self.asset_tree
        for item in tree.get_children():
            tree.delete(item)
        if rel is None:
            return
        for asset in rel.assets:
            kind = self._asset_kind_label(asset)
            tree.insert(
                "",
                "end",
                iid=f"a{asset.id}",
                values=(asset.name, format_bytes(asset.size), kind[:14], asset.download_count, "有" if asset.sha256 else "—"),
            )
        if not rel.assets:
            self.rel_status_var.set(f"{rel.tag_name} 没有上传额外资产；可下载自动打包的源码 Zip。")

    def _selected_assets(self):
        if self.current_release is None:
            return []
        chosen = set(self.asset_tree.selection())
        if not chosen:
            return list(self.current_release.assets)
        return [
            a for a in self.current_release.assets
            if f"a{a.id}" in chosen
        ]

    def _download_selected_assets(self, single_only: bool = False) -> None:
        if self.current_release is None:
            messagebox.showinfo("请先解析 Release", "请先输入仓库或 Release 链接并点击「解析 Release」。", parent=self.win)
            return
        assets = self._selected_assets()
        if single_only and len(assets) > 1:
            sel = self.asset_tree.selection()
            assets = [a for a in self.current_release.assets if f"a{a.id}" == sel[0]] if sel else assets[:1]
        dest_dir = self._apply_current_dir()
        for asset in assets:
            self._start_file_task(
                asset.browser_download_url,
                filename=asset.name,
                dest_dir=dest_dir,
                sha256=asset.sha256,
                size=asset.size,
            )
        self.rel_status_var.set(f"已添加 {len(assets)} 个资产下载任务，自动优选线路并多线程分片。")

    def _download_all_assets(self) -> None:
        if self.current_release is None or not self.current_release.assets:
            messagebox.showinfo("没有资产", "当前版本没有可下载的资产文件。", parent=self.win)
            return
        dest_dir = self._apply_current_dir()
        for asset in self.current_release.assets:
            self._start_file_task(
                asset.browser_download_url,
                filename=asset.name,
                dest_dir=dest_dir,
                sha256=asset.sha256,
                size=asset.size,
            )

    def _download_release_zip(self) -> None:
        if self.current_release is None:
            messagebox.showinfo("请先解析 Release", "请先解析 Release 后再下载对应标签的源码 Zip。", parent=self.win)
            return
        rel = self.current_release
        owner, repo = self._current_owner_repo()
        if not owner:
            return
        url = parser.codeload_zip_url(owner, repo, rel.tag_name)
        filename = f"{repo}-{rel.tag_name}.zip"
        self._start_file_task(url, filename=filename, dest_dir=self._apply_current_dir())

    def _clone_selected_release(self) -> None:
        if self.current_release is None:
            return
        owner, repo = self._current_owner_repo()
        if not owner:
            return
        self.clone_var.set(f"{owner}/{repo}")
        self.clone_branch_var.set(self.current_release.tag_name)
        self.nb.select(2)

    def _current_owner_repo(self) -> tuple[str, str]:
        raw = self.rel_var.get().strip()
        try:
            p = parser.parse_input(raw)
            return p.owner, p.repo
        except ValueError:
            messagebox.showwarning("仓库地址无效", "无法从当前输入中解析 owner/repo。", parent=self.win)
            return "", ""

    def _start_single_download(self, force_zip: bool) -> None:
        raw = self.single_var.get().strip()
        ref = self.ref_combo_var.get().strip() or "main"
        try:
            if force_zip:
                p = parser.parse_input(raw, ref=ref, kind_hint="source_zip")
                url = parser.codeload_zip_url(p.owner, p.repo, p.ref or ref)
                filename = f"{p.repo}-{p.ref or ref}.zip"
            else:
                p = parser.parse_input(raw, ref=ref)
                if p.kind == "raw" and ref and raw and parser.parse_input(raw).kind in ("repo", "git"):
                    url = parser.raw_url(p.owner, p.repo, ref, parser.parse_input(raw).path or "")
                    filename = parser.sanitize_filename(url.rsplit("/", 1)[-1])
                elif p.kind in ("repo", "git", "release_page"):
                    branch = ref
                    url = parser.codeload_zip_url(p.owner, p.repo, branch)
                    filename = f"{p.repo}-{branch}.zip"
                else:
                    url = p.url
                    filename = p.filename
        except ValueError as exc:
            messagebox.showwarning("地址无效", str(exc), parent=self.win)
            return
        self._start_file_task(url, filename=filename, dest_dir=self._apply_current_dir())
        self.single_status_var.set(f"已添加任务：{filename}（原始地址 {url}）")

    def _load_branches(self) -> None:
        raw = self.single_var.get().strip()
        try:
            p = parser.parse_input(raw)
        except ValueError as exc:
            messagebox.showwarning("地址无效", str(exc), parent=self.win)
            return
        if not p.owner or not p.repo:
            messagebox.showinfo("提示", "请先输入 owner/repo 或 GitHub 链接。", parent=self.win)
            return
        self.single_status_var.set(f"正在拉取 {p.owner}/{p.repo} 的分支列表…")
        proxy = self._effective_proxy_override()
        token = self.settings.github_token
        timeout = self.settings.timeout

        def worker():
            client = GitHubClient(token=token, proxy=proxy, timeout=timeout)
            try:
                branches = client.list_branches(p.owner, p.repo, max_count=200)
                tags = client.list_tags(p.owner, p.repo, max_count=100)
                default_b = client.default_branch(p.owner, p.repo)
                values = branches + tags

                def apply():
                    self.ref_combo.configure(values=values)
                    if default_b in branches:
                        self.ref_combo_var.set(default_b)
                    self.single_status_var.set(f"已加载 {len(branches)} 个分支、{len(tags)} 个标签。")

                self._post(apply)
            except Exception as exc:
                err_msg = str(exc)
                self._post(lambda msg=err_msg: self.single_status_var.set(f"拉取分支失败：{msg}"))

        threading.Thread(target=worker, daemon=True).start()

    def _start_file_task(
        self,
        url: str,
        *,
        filename: str | None,
        dest_dir: str,
        sha256: str | None = None,
        size: int | None = None,
    ):
        proxy_override = self._effective_proxy_override()
        task = self.manager.add_file_task(
            url,
            dest_dir=dest_dir,
            filename=filename,
            expected_sha256=sha256,
            expected_size=size,
        )
        if self.ghx_proxy_var.get() and proxy_override:
            task.proxy = proxy_override
        return task

    def _start_clone(self) -> None:
        raw = self.clone_var.get().strip()
        try:
            p = parser.parse_input(raw, ref=self.clone_branch_var.get().strip() or None, kind_hint="git")
        except ValueError as exc:
            messagebox.showwarning("仓库地址无效", str(exc), parent=self.win)
            return
        dest = self.clone_dir_var.get().strip() or self.settings.download_dir
        self.manager.settings = self.settings
        task = self.manager.add_git_task(
            p.url,
            dest_dir=dest,
            branch=self.clone_branch_var.get().strip() or None,
            depth=1 if self.clone_depth_var.get() else self.settings.clone_depth,
            submodules=self.clone_submodules_var.get(),
        )
        task.progress_cb = lambda _t: self.manager._notify_listeners()

    def _tick_tasks(self) -> None:
        if not self._closing:
            self._refresh_task_tree()

    def _refresh_task_tree(self, force: bool = False) -> None:
        if self._closing:
            return
        tree = self.task_tree
        prev_selection = tuple(tree.selection())
        prev_focus = tree.focus()
        tasks = self.manager.tasks()
        alive_ids = {t.id for t in tasks}
        for iid in list(tree.get_children()):
            try:
                tid = int(iid[1:])
            except (ValueError, IndexError):
                tid = -1
            if tid not in alive_ids:
                tree.delete(iid)
                self._task_rows.pop(tid, None)
                self._row_states.pop(tid, None)

        running_count = 0
        total_speed = 0.0
        for task in tasks:
            snap = task.snapshot()
            is_clone = task.kind == "clone"
            if snap.state in ("probing", "running"):
                running_count += 1
                total_speed += snap.speed
            pct = snap.percent
            if is_clone and snap.total > 0:
                progress_text = f"{pct:.1f}% 克隆"
            elif pct is not None:
                progress_text = f"{pct:.1f}%"
            else:
                progress_text = "—"
            done_text = format_bytes(snap.done) if snap.done else "0 B"
            if snap.total > 0 and not (is_clone and snap.total == 1000000):
                size_text = f"{done_text} / {format_bytes(snap.total)}"
            else:
                size_text = done_text
            speed_text = f"{format_bytes(int(snap.speed))}/s" if snap.speed > 0 else "—"
            labels = STATE_LABELS_CLONE if is_clone else STATE_LABELS
            state_text = labels.get(snap.state, snap.state)
            if snap.state == "running" and snap.threads_active > 0 and not is_clone:
                state_text = f"{snap.threads_active} 线程"
            values = (
                snap.filename or task.title,
                "克隆" if is_clone else "文件",
                progress_text,
                size_text,
                speed_text,
                snap.line_label or "—",
                state_text,
            )
            key = values
            iid = f"t{task.id}"
            if iid not in self._task_rows or force:
                if tree.exists(iid):
                    tree.item(iid, values=values)
                else:
                    tree.insert("", "end", iid=iid, values=values)
                self._task_rows[task.id] = iid
                self._row_states[task.id] = key
            elif self._row_states.get(task.id) != key:
                tree.item(iid, values=values)
                self._row_states[task.id] = key

        keep_selection = tuple(iid for iid in prev_selection if tree.exists(iid))
        if keep_selection and tuple(tree.selection()) != keep_selection:
            tree.selection_set(keep_selection)
        if prev_focus and tree.exists(prev_focus) and tree.focus() != prev_focus:
            tree.focus(prev_focus)

        selected = self._find_selected_task()
        if selected is not None:
            snap = selected.snapshot()
            pct = snap.percent
            self.detail_progress["value"] = pct if pct is not None else 0.0
            eta_text = f" · 剩余约 {int(snap.eta)} 秒" if snap.eta and snap.eta > 1 else ""
            self.detail_var.set(f"{snap.filename or selected.title}：{snap.message}{eta_text}（线路：{snap.line_label or '—'}）")

        self.global_var.set(
            f"活动任务 {running_count} 个 · 合计速度 {format_bytes(int(total_speed))}/s"
        )

    def _find_selected_task(self):
        tasks = self.manager.tasks()
        try:
            selection = self.task_tree.selection()
        except tk.TclError:
            selection = ()
        if selection:
            iid = selection[0]
            for task in tasks:
                if f"t{task.id}" == iid:
                    self._selected_task_id = task.id
                    return task
        if self._selected_task_id is not None:
            for task in tasks:
                if task.id == self._selected_task_id:
                    iid = f"t{task.id}"
                    with contextlib.suppress(tk.TclError):
                        if self.task_tree.exists(iid) and tuple(self.task_tree.selection()) != (iid,):
                            self.task_tree.selection_set(iid)
                    return task
        return None

    def _on_task_select(self, _event=None) -> None:
        selected_id = None
        with contextlib.suppress(tk.TclError):
            selection = self.task_tree.selection()
            if selection:
                for task in self.manager.tasks():
                    if f"t{task.id}" == selection[0]:
                        selected_id = task.id
                        break
        self._selected_task_id = selected_id

    def _on_task_right_click(self, event) -> None:
        iid = self.task_tree.identify_row(event.y)
        if iid:
            self.task_tree.selection_set(iid)
            self.task_tree.focus(iid)
            self._on_task_select()
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _task_pause(self):
        task = self._find_selected_task()
        if task is not None:
            if task.kind == "clone":
                self.detail_var.set("Git 克隆任务不支持暂停，可使用「取消」停止后重新克隆。")
            else:
                task.pause()
            self._refresh_task_tree()

    def _task_resume(self):
        task = self._find_selected_task()
        if task is not None:
            if task.kind == "clone":
                self.detail_var.set("Git 克隆任务不支持继续，失败或取消后请点击「重试」。")
            else:
                task.resume()
            self._refresh_task_tree()

    def _task_toggle_pause(self):
        task = self._find_selected_task()
        if task is None:
            return
        if task.stats.state == "paused":
            self._task_resume()
        else:
            self._task_pause()

    def _task_retry(self):
        task = self._find_selected_task()
        if task is not None:
            task.retry()
            self._refresh_task_tree()

    def _task_cancel(self):
        task = self._find_selected_task()
        if task and messagebox.askokcancel("取消任务", "确定取消选中的任务？已下载的分片会保留用于断点续传。", parent=self.win):
            task.cancel()
            self._refresh_task_tree()

    def _task_open_dir(self):
        task = self._find_selected_task()
        if task is None:
            self._open_path(self.dir_var.get())
            return
        if task.kind == "clone":
            self._open_path(str(task.target_dir if task.target_dir.exists() else task.dest_dir))
        else:
            self._open_path(str(task.dest_path if task.dest_path.exists() else task.dest_dir))

    def _clear_finished(self) -> None:
        self.manager.clear_finished()

    def _open_settings(self) -> None:
        dlg = tk.Toplevel(self.win)
        dlg.title("设置")
        dlg.transient(self.win)
        dlg.grab_set()
        dlg.resizable(True, True)
        body = ttk.Frame(dlg, padding=14)
        body.pack(fill="both", expand=True)

        vars_map: dict[str, tk.Variable] = {}
        num_fields = [
            ("threads", "并发线程数（1-64）"),
            ("chunk_mb", "分片大小 MB（1-32）"),
            ("timeout", "连接/读取超时秒数（3-120）"),
            ("retries", "单线路失败重试次数"),
        ]
        for row, (key, label) in enumerate(num_fields):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", pady=4)
            var = tk.StringVar(value=str(getattr(self.settings, key)))
            ttk.Entry(body, textvariable=var, width=12).grid(row=row, column=1, sticky="w", pady=4)
            vars_map[key] = var

        r = len(num_fields)
        ttk.Label(body, text="GitHub Token（可选，提升 API 额度）").grid(row=r, column=0, sticky="w", pady=4)
        token_var = tk.StringVar(value=self.settings.github_token)
        ttk.Entry(body, textvariable=token_var, show="•", width=32).grid(row=r, column=1, sticky="ew", pady=4)
        r += 1
        ttk.Label(body, text="HTTP 代理（留空按系统代理）").grid(row=r, column=0, sticky="w", pady=4)
        proxy_var = tk.StringVar(value=self.settings.proxy)
        ttk.Entry(body, textvariable=proxy_var, width=32).grid(row=r, column=1, sticky="ew", pady=4)

        bool_vars: dict[str, tk.BooleanVar] = {}
        bool_fields = [
            ("use_direct", "启用 GitHub 直连"),
            ("use_ip_opt", "启用 DoH / 内置 IP 优选直连"),
            ("use_mirrors", "启用公共 GitHub 加速镜像"),
            ("use_system_proxy", "未填写代理时自动使用系统代理"),
            ("verify_sha256", "校验 Release 资产官方 SHA-256（推荐）"),
        ]
        for key, label in bool_fields:
            r += 1
            var = tk.BooleanVar(value=bool(getattr(self.settings, key)))
            ttk.Checkbutton(body, text=label, variable=var).grid(row=r, column=0, columnspan=2, sticky="w", pady=2)
            bool_vars[key] = var

        r += 1
        ttk.Label(body, text="加速镜像（每行一个前缀，支持 {url} 占位符）：").grid(row=r, column=0, columnspan=2, sticky="w", pady=(6, 2))
        r += 1
        mirrors_text = tk.Text(body, width=72, height=8, wrap="none")
        mirrors_text.grid(row=r, column=0, columnspan=3, sticky="nsew", pady=(0, 8))
        mirrors_text.insert("1.0", "\n".join(self.settings.mirrors))
        body.columnconfigure(1, weight=1)
        body.rowconfigure(r, weight=1)

        def save_settings():
            updates = {
                key: var.get() for key, var in vars_map.items()
            }
            updates.update({key: var.get() for key, var in bool_vars.items()})
            updates["github_token"] = token_var.get().strip()
            updates["proxy"] = proxy_var.get().strip()
            updates["mirrors"] = mirrors_text.get("1.0", "end").strip()
            for k, v in updates.items():
                setattr(self.settings, k, v)
            self.settings.clean()
            try:
                self.settings.save()
            except OSError as exc:
                messagebox.showerror("保存失败", str(exc), parent=dlg)
                return
            self.manager.settings = self.settings
            self.dir_var.set(self.settings.download_dir)
            logfile.info("GDA 下载加速设置已保存", category="GDA")
            dlg.destroy()

        btns = ttk.Frame(body)
        btns.grid(row=r + 1, column=0, columnspan=3, sticky="e", pady=(4, 0))
        ttk.Button(btns, text="保存", command=save_settings).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="取消", command=dlg.destroy).pack(side="left")
        with contextlib.suppress(Exception):
            dlg.iconbitmap(resource_icon())

    def _open_speedtest(self) -> None:
        dlg = tk.Toplevel(self.win)
        dlg.title("线路优选与测速")
        dlg.transient(self.win)
        dlg.geometry("820x480")
        with contextlib.suppress(Exception):
            dlg.iconbitmap(resource_icon())
        body = ttk.Frame(dlg, padding=12)
        body.pack(fill="both", expand=True)

        row = ttk.Frame(body)
        row.pack(fill="x", pady=(0, 8))
        ttk.Label(row, text="测试地址：").pack(side="left")
        url_var = tk.StringVar(value=SPEED_TEST_SAMPLE_URL)
        ttk.Entry(row, textvariable=url_var).pack(side="left", fill="x", expand=True, padx=(4, 6))

        cols = ("rank", "label", "ttfb", "bps", "range", "status")
        tree = ttk.Treeview(body, columns=cols, show="headings", height=13)
        for col, text, width in (
            ("rank", "排名", 50),
            ("label", "线路", 210),
            ("ttfb", "首字节延迟", 110),
            ("bps", "实测吞吐", 130),
            ("range", "分片", 70),
            ("status", "状态 / 预计20MB耗时", 200),
        ):
            tree.heading(col, text=text)
            tree.column(col, width=width, anchor="w" if col in ("label", "status") else "center")
        tree.pack(fill="both", expand=True)
        status_var = tk.StringVar(value="点击「开始测速」并发测试直连、优选 IP、镜像与代理线路。")
        ttk.Label(body, textvariable=status_var, style="GdaSub.TLabel").pack(anchor="w", pady=(8, 0))

        running = {"flag": False}

        def run_test():
            if running["flag"]:
                return
            running["flag"] = True
            url = url_var.get().strip()
            status_var.set("正在并发实测吞吐，请稍候（通常 5–20 秒）…")
            for item in tree.get_children():
                tree.delete(item)
            opt = self.manager.optimizer
            settings_snapshot = GdaSettings(**{**self.settings.__dict__}).clean()
            proxy = self._effective_proxy_override()

            def worker():
                try:
                    results = opt.rank(url, settings_snapshot, proxy=proxy, force_probe=True)
                    err = ""
                except Exception as exc:
                    results, err = [], str(exc)

                def apply():
                    running["flag"] = False
                    try:
                        if not dlg.winfo_exists():
                            return
                    except Exception:
                        return
                    for idx, r in enumerate(results, 1):
                        status = f"可用（预计 {r.score:.1f}s）" if r.ok else f"不可用：{r.error[:50]}"
                        tree.insert(
                            "",
                            "end",
                            values=(
                                idx if r.ok else "—",
                                f"{r.candidate.label} ({r.candidate.kind})",
                                f"{r.ttfb * 1000:.0f} ms" if r.ttfb else "—",
                                f"{format_bytes(int(r.bps))}/s" if r.bps else "—",
                                "支持" if r.supports_range else "否/未知",
                                status,
                            ),
                        )
                    ok_n = sum(1 for r in results if r.ok)
                    cache_note = (
                        "已按综合速度排序，下载将优先采用"
                        if ok_n > 0
                        else "未缓存全灭结果，可稍后重试"
                    )
                    status_var.set(
                        f"测速完成：{ok_n}/{len(results)} 条线路可用，{cache_note}。" if not err else err
                    )

                self._post(apply)

            threading.Thread(target=worker, daemon=True).start()

        btn_frame = ttk.Frame(dlg, padding=(12, 0, 12, 10))
        btn_frame.pack(fill="x")
        ttk.Button(btn_frame, text="开始测速", command=run_test).pack(side="left", padx=(0, 8))
        ttk.Button(btn_frame, text="关闭", command=dlg.destroy).pack(side="right")

    def _on_close(self) -> None:
        if self.embedded:
            self.win.withdraw()
            if self.manager.has_running() and self.host_app is not None:
                with contextlib.suppress(Exception):
                    self.host_app._show_notice(
                        "info",
                        "下载加速仍在后台运行",
                        "任务将继续下载；再次点击「工具 → 下载加速…」可回到窗口查看进度。",
                    )
            return
        if self.manager.has_running():
            if not messagebox.askyesno(
                "退出 GDA",
                "还有正在进行的下载/克隆任务，退出会停止它们（已下载分片保留断点）。确定退出？",
                parent=self.win,
            ):
                return
        self.shutdown()
        self.win.destroy()

    def shutdown(self) -> None:
        if self._closing:
            return
        self._closing = True
        self.manager.remove_listener(self._on_tasks_event)
        for task in self.manager.tasks():
            if task.stats.state in ("probing", "running"):
                with contextlib.suppress(Exception):
                    task.cancel()

    def _on_destroy_event(self, event) -> None:
        if event.widget is self.win and not self._closing:
            self.manager.remove_listener(self._on_tasks_event)
            self._closing = True

    def show(self) -> None:
        self.win.deiconify()
        self.win.lift()
        with contextlib.suppress(Exception):
            self.win.focus_force()

def open_download_accelerator(app) -> GdaWindow:
    existing = getattr(app, "_gda_window", None)
    if existing is not None and not existing._closing:
        with contextlib.suppress(tk.TclError):
            if existing.win.winfo_exists():
                existing.show()
                return existing
    from gda.settings import load as _load

    settings = _load()
    manager = getattr(app, "_gda_manager", None)
    if manager is None:
        manager = DownloadManager(settings)
        app._gda_manager = manager
    else:
        manager.settings = settings
    win = GdaWindow(app, manager, host_app=app)
    app._gda_window = win
    return win

def close_embedded(app) -> None:
    win = getattr(app, "_gda_window", None)
    app._gda_window = None
    if win is not None and not win._closing:
        with contextlib.suppress(Exception):
            win.shutdown()
            win.win.destroy()
    manager = getattr(app, "_gda_manager", None)
    if manager is not None:
        with contextlib.suppress(Exception):
            manager.cancel_all()

def run_gui(selftest: bool = False) -> int:
    enable_dpi_awareness()
    settings = load_settings()
    manager = DownloadManager(settings)
    ui = GdaWindow(None, manager, host_app=None, standalone=True)
    win = ui.win
    if selftest:
        def _selftest_close():
            ui.shutdown()
            with contextlib.suppress(tk.TclError):
                win.destroy()

        win.after(1500, _selftest_close)
    win.mainloop()
    if not ui._closing:
        ui.shutdown()
    if selftest:
        print("GDA GUI SELFTEST OK")
    return 0
