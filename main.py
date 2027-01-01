from __future__ import annotations
import contextlib
import ctypes
import os
import queue
import sys
import time
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk
import config
import dialogs
import logfile
import settings as settings_mod
import syscfg
from engine import Engine, recover_from_state
from projects import Projects
from store import Usage
from tray import Tray, icon_file, lock_window, raise_window, set_window_icon
from ui_theme import (
    BOOST_HOVER,
    BOOST_STYLE,
    LIGHT_THEME,
    LOCKED_STATES,
    MODE_TEXT,
    NATIVE_THEMES,
    TRAY_TIPS,
    TRAY_TOGGLE,
    detect_dark,
    enable_dpi_awareness,
    format_bytes,
    format_duration,
    font as _font,
    headline as _headline,
    num_font as _num_font,
    theme_of,
)
APP_TITLE = "GHX"
APP_VERSION = f"v{config.VERSION.lstrip('v')}"
REPO_URL = "https://github.com/zsh-cn/ghx"
REPO_PREFIX = "GitHub:"
STOP_WATCHDOG_MS = 12000
class GhxApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self._ui_scale = self._apply_scaling()
        self.resizable(False, False)
        self.settings = settings_mod.load().apply()
        self.projects = Projects()
        self.bus: queue.Queue = queue.Queue()
        self.engine: Engine | None = None
        self._boost_state = "idle"
        self._boost_pending = False
        self._boost_hover = False
        self._restart_wanted = False
        self._sub_text: str | None = None
        self._started_at: float | None = None
        self._uptime = 0.0
        self._duration_mark = 0.0
        self._mode = ""
        self._warmup_done = 0
        self._warmup_total = 0
        self._session_requests = 0
        self._session_bytes = 0
        self._autostart = syscfg.autostart_enabled()
        self._dark = detect_dark()
        self._palette = theme_of(self._dark)
        self._theme = "clam"
        self._native = False
        self._theme_beats = 0
        self._notice_args: tuple[str, str, str, str] | None = None
        self._has_focus = False
        self._spin_job: str | None = None
        self._spin_angle = 90.0
        self.usage = Usage()
        self.usage_vars: dict[str, tk.StringVar] = {}
        self._total_vars: dict[str, tk.StringVar] = {}
        self._usage_mark: tuple[int, int, int] = (0, 0, 0)
        self._usage_server: object | None = None
        self._tray: Tray | None = None
        self._tray_hidden = False
        self._tray_hint = self.settings.tray_hint_shown
        self._setup_style()
        self._build_menubar()
        self._build_header()
        self._build_banner()
        self._build_body()
        self.after(80, self._drain)
        if self.settings.auto_accelerate:
            self.after(900, self._auto_accelerate)
        self.after(1000, self._tick)
        self.after(300, self._check_stale)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._setup_tray()
        self._lock_geometry()
    def _apply_scaling(self) -> float:
        try:
            dpi = float(self.winfo_fpixels("1i"))
        except (tk.TclError, ValueError):
            dpi = 96.0
        if dpi <= 0:
            dpi = 96.0
        with contextlib.suppress(tk.TclError):
            self.tk.call("tk", "scaling", dpi / 72.0)
        return max(1.0, min(dpi / 96.0, 3.0))
    def _lock_geometry(self) -> None:
        with contextlib.suppress(tk.TclError):
            self.resizable(False, False)
        self._fit_window()
        lock_window(self)
        self._apply_dark_titlebar(self._dark)
        if self._dark:
            self.after(180, self._remap_titlebar)
    def _fit_window(self) -> None:
        self.update_idletasks()
        width = max(int(round(480 * self._ui_scale)), self.winfo_reqwidth())
        height = max(int(round(600 * self._ui_scale)), self.winfo_reqheight())
        with contextlib.suppress(tk.TclError):
            self.maxsize(width, height)
            self.minsize(width, height)
            self.geometry(f"{width}x{height}")
    def _apply_dark_titlebar(self, dark: bool, remap: bool = False) -> None:
        if sys.platform != "win32":
            return
        try:
            hwnd = int(self.wm_frame(), 16)
            if not hwnd:
                return
            value = ctypes.c_int(1 if dark else 0)
            applied = False
            for attribute in (20, 19):
                result = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    ctypes.c_void_p(hwnd), attribute, ctypes.byref(value),
                    ctypes.sizeof(value),
                )
                if result == 0:
                    applied = True
                    break
            if not applied:
                return
            user32 = ctypes.windll.user32
            if remap and not self._tray_hidden:
                user32.ShowWindow(ctypes.c_void_p(hwnd), 0)
                user32.ShowWindow(ctypes.c_void_p(hwnd), 1)
                user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
            else:
                user32.SetWindowPos(
                    ctypes.c_void_p(hwnd), None, 0, 0, 0, 0,
                    0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020,
                )
        except Exception:
            pass
    def _remap_titlebar(self) -> None:
        self._apply_dark_titlebar(self._dark, remap=True)
    def _watch_theme(self) -> None:
        if self._native:
            return
        try:
            dark = detect_dark()
        except Exception:
            return
        if dark == self._dark:
            return
        self._dark = dark
        self._palette = theme_of(dark)
        self._setup_style()
        self._repaint_theme()
        self._apply_dark_titlebar(dark, remap=True)
    def _repaint_theme(self) -> None:
        with contextlib.suppress(tk.TclError):
            self.configure(background=self._palette["bg"])
        canvas = getattr(self, "boost_canvas", None)
        if canvas is not None:
            with contextlib.suppress(tk.TclError):
                canvas.configure(bg=self._palette["bg"])
        self._set_boost_state(self._boost_state)
        if self._notice_args is not None and self._banner_visible:
            self._show_notice(*self._notice_args)
    def _system_bg(self) -> str:
        try:
            value = str(self.cget("background"))
        except tk.TclError:
            return LIGHT_THEME["bg"]
        return value or LIGHT_THEME["bg"]
    def _pick_theme(self, style: ttk.Style) -> tuple[str, bool]:
        try:
            available = set(style.theme_names())
        except tk.TclError:
            return "", False
        for name in NATIVE_THEMES:
            if name in available:
                return name, True
        return ("clam" if "clam" in available else "", False)
    def _native_palette(self) -> dict:
        palette = dict(theme_of(False))
        bg = self._system_bg()
        palette["bg"] = bg
        palette["card"] = bg
        palette["border"] = "#b3b8bf"
        return palette
    def _setup_style(self) -> None:
        style = ttk.Style(self)
        theme, native = self._pick_theme(style)
        if theme:
            with contextlib.suppress(tk.TclError):
                style.theme_use(theme)
        self._theme = theme
        self._native = native
        if native:
            self._dark = False
            self._palette = self._native_palette()
        palette = self._palette
        family, size = _font()
        self.option_add("*Font", (family, size))
        self.configure(background=palette["bg"])
        style.configure("TFrame", background=palette["bg"])
        style.configure("TLabel", background=palette["bg"], foreground=palette["fg"])
        if native:
            style.configure("Card.TLabelframe", padding=12)
            style.configure(
                "Card.TLabelframe.Label", foreground=palette["fg"], font=(family, 9)
            )
        else:
            style.configure(
                "Card.TLabelframe",
                background=palette["card"],
                bordercolor=palette["border"],
                relief="solid",
                borderwidth=1,
                padding=12,
            )
            style.configure(
                "Card.TLabelframe.Label",
                background=palette["card"],
                foreground=palette["fg"],
                font=(family, 9),
            )
        style.configure("CardBody.TFrame", background=palette["card"])
        style.configure(
            "Title.TLabel",
            background=palette["bg"],
            foreground=palette["fg"],
            font=(family, 16, "bold"),
        )
        style.configure(
            "Sub.TLabel",
            background=palette["card"],
            foreground=palette["muted"],
            font=(family, 9),
        )
        style.configure(
            "Figure.TLabel",
            background=palette["card"],
            foreground=palette["fg"],
            font=_num_font(18, "bold"),
        )
        style.configure(
            "Total.TLabel",
            background=palette["card"],
            foreground=palette["muted"],
            font=_num_font(9),
        )
        style.configure(
            "Footer.TLabel",
            background=palette["bg"],
            foreground=palette["fg"],
            font=(family, 10),
        )
        style.configure(
            "Version.TLabel",
            background=palette["bg"],
            foreground=palette["muted"],
            font=(family, 9),
        )
        style.configure(
            "Link.TLabel",
            background=palette["bg"],
            foreground=palette["link"],
            font=(family, 10, "underline"),
        )
        style.configure(
            "LinkHover.TLabel",
            background=palette["bg"],
            foreground=palette["link_hover"],
            font=(family, 10, "underline"),
        )
        style.configure("TSeparator", background=palette["border"])
    def _setup_tray(self) -> None:
        tray = Tray(
            post=self._post_tray_action,
            on_show=self._restore_window,
            on_toggle=self._toggle_boost,
            on_quit=self._quit_from_tray,
        )
        self._tray = tray
        self._apply_window_icon()
        if not tray.available:
            return
        self._sync_tray()
    def _toggle_autostart(self) -> None:
        target = not self._autostart
        if not syscfg.autostart_supported():
            self._autostart = False
            self._sync_autostart_var()
            self._alert(messagebox.showwarning, "暂不支持", "开机自启目前只支持 Windows。")
            return
        if not syscfg.set_autostart(target):
            self._sync_autostart_var()
            self._alert(
                messagebox.showwarning,
                "设置失败",
                "写不进开机启动项，可能被安全软件拦住了。",
            )
            return
        self._autostart = syscfg.autostart_enabled()
        self._sync_autostart_var()
    def _sync_autostart_var(self) -> None:
        var = getattr(self, "_autostart_var", None)
        if var is not None:
            var.set(self._autostart)
    def _apply_window_icon(self) -> None:
        if sys.platform != "win32":
            return
        path = icon_file("idle")
        with contextlib.suppress(tk.TclError):
            self.iconbitmap(path)
        set_window_icon(self, path)
    def _post_tray_action(self, action) -> None:
        self.bus.put(("tray", action))
    def _sync_tray(self) -> None:
        tray = getattr(self, "_tray", None)
        if tray is None or not tray.available:
            return
        state = self._boost_state
        label, enabled = TRAY_TOGGLE[state]
        icon = "running" if state == "running" else ("error" if state == "error" else "idle")
        status = TRAY_TIPS[state]
        mode = MODE_TEXT.get(self._mode)
        if mode and state in ("starting", "running", "stopping"):
            status = f"{status} · {mode}"
        tray.update(
            tooltip=f"{APP_TITLE} · {status}",
            toggle_label=label,
            toggle_enabled=enabled,
            icon=icon,
        )
    def _on_close(self) -> None:
        tray = self._tray
        if tray is None or not tray.available:
            self._shutdown_app()
            return
        self._hide_to_tray()
    def _hide_to_tray(self) -> None:
        if self._tray_hidden:
            return
        self._tray_hidden = True
        with contextlib.suppress(tk.TclError):
            self.withdraw()
        self._sync_tray()
        tray = self._tray
        if tray is not None and not self._tray_hint:
            self._tray_hint = True
            self.settings.tray_hint_shown = True
            settings_mod.save(self.settings)
            tray.notify(
                "GHX 已收进托盘",
                "加速仍在后台运行，单击托盘图标可重新打开；要退出请用托盘菜单里的「退出」。",
            )
    def _restore_window(self) -> None:
        self._tray_hidden = False
        with contextlib.suppress(tk.TclError):
            if self.wm_state() == "iconic":
                self.wm_state("normal")
            self.deiconify()
        self.update_idletasks()
        if not raise_window(self):
            self.lift()
            self.focus_force()
    def _quit_from_tray(self) -> None:
        if self._tray_hidden:
            self._restore_window()
        self.after(60, self._shutdown_app)
    def _shutdown_app(self) -> None:
        if self.engine and self.engine.is_alive():
            if not messagebox.askokcancel("退出", "加速仍在运行，退出会停止加速。继续？"):
                return
            self.engine.stop()
            self.engine.join(timeout=4)
        self._settle_usage()
        self.shutdown()
        self.destroy()
    def shutdown(self) -> None:
        with contextlib.suppress(Exception):
            from gda.gui import close_embedded

            close_embedded(self)
        tray = self._tray
        if tray is not None:
            tray.close()
    def _build_menubar(self) -> None:
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="打开日志", command=self._open_log)
        file_menu.add_command(label="打开配置目录", command=self._open_config_dir)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self._shutdown_app)
        menubar.add_cascade(label="文件", menu=file_menu)
        advanced = tk.Menu(menubar, tearoff=0)
        advanced.add_command(label="加速项目…", command=self._open_projects)
        advanced.add_command(label="加速设置…", command=self._open_settings)
        advanced.add_command(label="运行状态…", command=self._open_status)
        advanced.add_separator()
        advanced.add_command(label="证书与 Hosts 工具…", command=self._open_tools)
        self._autostart_var = tk.BooleanVar(value=self._autostart)
        advanced.add_checkbutton(
            label="开机自启",
            variable=self._autostart_var,
            command=self._toggle_autostart,
        )
        advanced.add_separator()
        advanced.add_command(label="恢复默认设置", command=self._reset_settings)
        menubar.add_cascade(label="高级", menu=advanced)
        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="下载加速…", command=self._open_download_accelerator)
        menubar.add_cascade(label="工具", menu=tools_menu)
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="关于", command=self._show_about)
        menubar.add_cascade(label="帮助", menu=help_menu)
        self.configure(menu=menubar)
        self._menubar = menubar
        self._advanced_menu = advanced
        self._tools_menu = tools_menu
    def _build_header(self) -> None:
        bar = ttk.Frame(self, padding=(16, 12, 16, 8))
        bar.pack(fill="x")
        ttk.Label(bar, text="GitHub 加速工具", style="Title.TLabel").pack(side="left")
    def _build_banner(self) -> None:
        bg, fg, border = self._palette["notice"]["warn"]
        self._banner = tk.Frame(
            self, bg=bg, highlightthickness=1, highlightbackground=border
        )
        self._banner_inner = tk.Frame(self._banner, bg=bg)
        self._banner_inner.pack(fill="both", expand=True, padx=(10, 6), pady=8)
        self._banner_label = tk.Label(
            self._banner_inner,
            text="",
            bg=bg,
            fg=fg,
            justify="left",
            anchor="w",
            wraplength=int(300 * self._ui_scale),
            font=(_font()[0], 9),
        )
        self._banner_label.pack(side="left", fill="x", expand=True)
        self._banner_close = tk.Label(
            self._banner_inner, text="×", bg=bg, fg=fg, cursor="hand2",
            font=(_font()[0], 11), takefocus=1,
            highlightthickness=1, highlightbackground=bg, highlightcolor=fg,
        )
        self._banner_close.pack(side="right", padx=(6, 0))
        self._banner_close.bind("<Button-1>", lambda _event: self._hide_banner())
        self._banner_close.bind("<Return>", lambda _event: self._hide_banner())
        self._banner_close.bind("<space>", lambda _event: self._hide_banner())
        self._banner_copy = tk.Label(
            self._banner_inner, text="复制详情", bg=bg, fg=fg, cursor="hand2",
            font=(_font()[0], 9, "underline"), takefocus=1,
            highlightthickness=1, highlightbackground=bg, highlightcolor=fg,
        )
        self._banner_copy.bind("<Button-1>", self._copy_notice)
        self._banner_copy.bind("<Return>", self._copy_notice)
        self._banner_copy.bind("<space>", self._copy_notice)
        self._notice_detail = ""
        self._banner_visible = False
    def _show_notice(
        self, kind: str, title: str, text: str = "", detail: str = ""
    ) -> None:
        styles = self._palette["notice"]
        bg, fg, border = styles.get(kind, styles["warn"])
        self._notice_args = (kind, title, text, detail)
        self._banner.configure(bg=bg, highlightbackground=border)
        self._banner_inner.configure(bg=bg)
        body = f"{title}：{text}" if text else title
        self._banner_label.configure(bg=bg, fg=fg, text=body)
        self._banner_close.configure(bg=bg, fg=fg, highlightbackground=bg, highlightcolor=fg)
        self._banner_copy.configure(bg=bg, fg=fg, highlightbackground=bg, highlightcolor=fg, text="复制详情")
        self._notice_detail = detail or text or title
        if detail:
            self._banner_copy.pack(
                side="right", padx=(8, 0), after=self._banner_close
            )
        else:
            self._banner_copy.pack_forget()
        if not self._banner_visible:
            self._banner_visible = True
            self._banner.pack(fill="x", padx=16, pady=(0, 8), before=self._body)
            self._fit_window()
        else:
            self._fit_window()
    def _copy_notice(self, _event: tk.Event | None = None) -> None:
        text = self._notice_detail.strip()
        if not text:
            return
        with contextlib.suppress(tk.TclError):
            self.clipboard_clear()
            self.clipboard_append(f"{APP_TITLE} {APP_VERSION}\n{text}")
            self.update_idletasks()
        self._banner_copy.configure(text="已复制")
        self.after(1200, lambda: self._banner_copy.configure(text="复制详情"))
    def _hide_banner(self) -> None:
        if not self._banner_visible:
            return
        self._banner_visible = False
        self._banner.pack_forget()
        self._fit_window()
    def _build_body(self) -> None:
        body = ttk.Frame(self, padding=(16, 0, 16, 14))
        body.pack(fill="both", expand=True)
        self._body = body
        self._build_footer(body)
        self._build_usage(body)
        self._build_boost(body)
    def _build_footer(self, parent: ttk.Frame) -> None:
        footer = ttk.Frame(parent)
        footer.pack(side="bottom", fill="x", pady=(8, 0))
        row = ttk.Frame(footer)
        row.pack(side="top", fill="x")
        ttk.Label(row, text=REPO_PREFIX, style="Footer.TLabel").pack(
            side="left", padx=(0, 4)
        )
        link = ttk.Label(
            row, text=REPO_URL, style="Link.TLabel", cursor="hand2", takefocus=1
        )
        link.pack(side="left")
        link.bind("<Button-1>", self._open_repo)
        link.bind("<Return>", self._open_repo)
        link.bind("<space>", self._open_repo)
        link.bind("<Enter>", lambda _event: link.configure(style="LinkHover.TLabel"))
        link.bind("<Leave>", lambda _event: link.configure(style="Link.TLabel"))
        link.bind("<FocusIn>", lambda _event: link.configure(style="LinkHover.TLabel"))
        link.bind("<FocusOut>", lambda _event: link.configure(style="Link.TLabel"))
        self._repo_link = link
        self._version_label = ttk.Label(footer, text=APP_VERSION, style="Version.TLabel")
        self._version_label.pack(side="top", anchor="w", pady=(2, 0))
        self._refresh_mode_label()
    def _refresh_mode_label(self) -> None:
        label = getattr(self, "_version_label", None)
        if label is None:
            return
        mode = MODE_TEXT.get(self._mode, "")
        label.configure(text=f"{APP_VERSION} · {mode}" if mode else APP_VERSION)
    def _open_repo(self, _event: tk.Event | None = None) -> None:
        with contextlib.suppress(Exception):
            webbrowser.open(REPO_URL)
    def _open_log(self) -> None:
        if logfile.open_in_shell():
            return
        self._alert(
            messagebox.showwarning,
            "打不开日志",
            f"可以手动打开这个文件：\n{logfile.LOG_PATH}",
        )
    def _open_config_dir(self) -> None:
        target = config.HOME_DIR
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(target))
            else:
                webbrowser.open(target.as_uri())
        except OSError:
            self._alert(
                messagebox.showwarning, "打不开目录", f"配置目录：\n{target}"
            )
    def _open_projects(self) -> None:
        dialogs.open_projects(self)
    def _open_tools(self) -> None:
        dialogs.open_tools(self)
    def _open_download_accelerator(self) -> None:
        try:
            from gda.gui import open_download_accelerator

            open_download_accelerator(self)
        except Exception as exc:
            logfile.exception("打开下载加速失败", exc, category="GDA")
            self._alert(
                messagebox.showerror,
                "下载加速",
                f"打开 GDA 下载加速失败：{exc}",
            )
    def _open_settings(self) -> None:
        dialogs.open_settings(self)
    def _open_status(self) -> None:
        dialogs.open_status(self)
    def _save_settings(self) -> None:
        if not settings_mod.save(self.settings):
            logfile.warn("设置没能写入 settings.json", category="Settings")
        self.settings.apply()
        self._sync_tray()
    def _after_mode_change(self, old_mode: str) -> None:
        if old_mode == self.settings.mode:
            return
        label = settings_mod.MODE_LABELS[self.settings.mode]
        engine_alive = self.engine is not None and self.engine.is_alive()
        if not engine_alive:
            self._show_notice(
                "info", f"加速模式已设为{label}", "下次启动加速时生效。"
            )
            return
        state = self._boost_state
        if state == "running":
            if self._tray_hidden or self.wm_state() == "iconic":
                self._restart_wanted = True
                self._stop_boost()
                self._notify_tray("加速模式已更改", f"正在按“{label}”重启加速。")
                return
            if messagebox.askyesno(
                "加速模式已更改",
                f"已切换为“{label}”。新模式需要重启加速才会生效，现在重启吗？",
                parent=self,
            ):
                self._restart_wanted = True
                self._stop_boost()
            else:
                self._show_notice(
                    "info", f"加速模式已保存为{label}", "下次启动加速时按新模式运行。"
                )
        elif state in ("starting", "stopping"):
            self._restart_wanted = True
            self._set_sub_text("本轮结束后切换模式")
        else:
            self._show_notice(
                "info", f"加速模式已设为{label}", "下次启动加速时生效。"
            )
    def _reset_settings(self) -> None:
        if not messagebox.askokcancel(
            "恢复默认设置",
            "会把“高级 → 加速设置”里的全部选项恢复为默认值，然后写入 settings.json。继续？",
            parent=self,
        ):
            return
        self.settings = settings_mod.reset()
        self._save_settings()
        logfile.info("加速设置已恢复默认", category="Settings")
        self._show_notice(
            "info", "加速设置已恢复默认", "正在运行的加速会在下次启动时按默认设置运行。"
        )
    def _show_about(self) -> None:
        messagebox.showinfo(
            "关于",
            f"{APP_TITLE} {APP_VERSION}\n"
            "GitHub 访问加速工具，完全在本机工作。\n"
            "内置 GDA 下载加速：菜单「工具 → 下载加速…」。\n\n"
            f"{REPO_URL}",
            parent=self,
        )
    def _auto_accelerate(self) -> None:
        if self.engine is None or not self.engine.is_alive():
            self._start_boost()
    def _dialog(self, title: str, width: int, height: int) -> tk.Toplevel:
        dialog = tk.Toplevel(self)
        dialog.title(title)
        dialog.configure(background=self._palette["bg"])
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()
        path = icon_file("idle")
        with contextlib.suppress(tk.TclError):
            dialog.iconbitmap(path)
        set_window_icon(dialog, path)
        return dialog
    def _place_dialog(
        self, dialog: tk.Toplevel, width: int, height: int,
        *, max_height: int | None = None,
    ) -> None:
        dialog.update_idletasks()
        w = max(int(width * self._ui_scale), dialog.winfo_reqwidth())
        h = max(int(height * self._ui_scale), dialog.winfo_reqheight())
        if max_height is not None:
            h = min(h, max(max_height, 320))
        x = self.winfo_rootx() + max(0, (self.winfo_width() - w) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - h) // 2)
        with contextlib.suppress(tk.TclError):
            dialog.geometry(f"{w}x{h}+{x}+{y}")
    def _build_boost(self, parent: ttk.Frame) -> None:
        bg = self._palette["bg"]
        scale = self._ui_scale
        size = int(round(320 * scale))
        self.boost_canvas = tk.Canvas(
            parent, width=size, height=size, highlightthickness=0, bg=bg,
            cursor="hand2", takefocus=1,
        )
        self.boost_canvas.pack(expand=True)
        canvas = self.boost_canvas
        cx = cy = size / 2
        self._cx = self._cy = float(cx)
        self._disc_r = 108 * scale
        self._halo_id = canvas.create_oval(
            cx - 152 * scale, cy - 152 * scale, cx + 152 * scale, cy + 152 * scale,
            outline="", fill=self._palette["boost"]["idle"]["halo"],
        )
        self._ring_id = canvas.create_oval(
            cx - 128 * scale, cy - 128 * scale, cx + 128 * scale, cy + 128 * scale,
            outline="", fill=self._palette["boost"]["idle"]["ring"],
        )
        self._disc_id = canvas.create_oval(
            cx - 108 * scale, cy - 108 * scale, cx + 108 * scale, cy + 108 * scale,
            outline="", fill="#2563eb",
        )
        self._arc_id = canvas.create_arc(
            cx - 118 * scale, cy - 118 * scale, cx + 118 * scale, cy + 118 * scale,
            start=90, extent=0, style="arc",
            width=max(2, int(round(4 * scale))), outline="#2563eb", state="hidden",
        )
        self._focus_id = canvas.create_oval(
            cx - 124 * scale, cy - 124 * scale, cx + 124 * scale, cy + 124 * scale,
            outline=self._palette["focus"], width=max(2, int(round(2 * scale))),
            state="hidden",
        )
        self._title_id = canvas.create_text(
            cx, cy - 10 * scale, text="一键加速", fill="white",
            font=(_font()[0], 22, "bold"),
        )
        self._sub_id = canvas.create_text(
            cx, cy + 26 * scale, text="点击启动", fill=BOOST_STYLE["idle"]["sub_fg"],
            font=(_font()[0], 9),
        )
        canvas.bind("<Button-1>", self._on_boost_click)
        canvas.bind("<Motion>", self._on_boost_motion)
        canvas.bind("<Leave>", self._on_boost_leave)
        for sequence in ("<Return>", "<KP_Enter>", "<space>"):
            canvas.bind(sequence, self._on_boost_key)
        canvas.bind("<FocusIn>", lambda _event: self._set_boost_focus(True))
        canvas.bind("<FocusOut>", lambda _event: self._set_boost_focus(False))
        self._set_boost_state("idle")
    def _set_boost_state(self, state: str) -> None:
        changed = state != self._boost_state
        if changed:
            self._sub_text = None
        self._boost_state = state
        style = BOOST_STYLE[state]
        skin = self._palette["boost"][state]
        canvas = getattr(self, "boost_canvas", None)
        if canvas is not None:
            disc = BOOST_HOVER.get(state, style["disc"]) if self._boost_hover else style["disc"]
            canvas.itemconfigure(self._halo_id, fill=skin["halo"])
            canvas.itemconfigure(self._ring_id, fill=skin["ring"])
            canvas.itemconfigure(self._disc_id, fill=disc)
            canvas.itemconfigure(self._title_id, text=style["title"])
            canvas.itemconfigure(
                self._sub_id, text=self._sub_text or style["sub"], fill=style["sub_fg"]
            )
            canvas.itemconfigure(self._focus_id, outline=self._palette["focus"])
            canvas.configure(cursor="arrow" if state in LOCKED_STATES else "hand2")
            self._update_progress_arc()
            if state == "stopping":
                self._start_spin()
            else:
                self._stop_spin()
        if changed:
            self._sync_tray()
    def _update_focus_ring(self) -> None:
        canvas = getattr(self, "boost_canvas", None)
        ring = getattr(self, "_focus_id", None)
        if canvas is None or ring is None:
            return
        canvas.itemconfigure(
            ring, state="normal" if self._has_focus else "hidden",
            outline=self._palette["focus"],
        )
    def _set_boost_focus(self, focused: bool) -> None:
        self._has_focus = focused
        self._update_focus_ring()
    def _on_boost_key(self, _event: tk.Event) -> str:
        self._toggle_boost()
        return "break"
    def _update_progress_arc(self) -> None:
        canvas = getattr(self, "boost_canvas", None)
        arc = getattr(self, "_arc_id", None)
        if canvas is None or arc is None:
            return
        if self._boost_state == "starting" and self._warmup_total > 0:
            ratio = min(1.0, max(0.0, self._warmup_done / self._warmup_total))
            canvas.itemconfigure(
                arc,
                state="normal",
                start=90,
                extent=-360.0 * ratio,
                outline=BOOST_STYLE["starting"]["disc"],
            )
            return
        if self._boost_state == "stopping":
            self._draw_spin_frame()
            return
        canvas.itemconfigure(arc, state="hidden", extent=0)
    def _draw_spin_frame(self) -> None:
        canvas = getattr(self, "boost_canvas", None)
        arc = getattr(self, "_arc_id", None)
        if canvas is None or arc is None:
            return
        canvas.itemconfigure(
            arc,
            state="normal",
            start=self._spin_angle,
            extent=-96,
            outline=self._palette["spinner"],
        )
    def _start_spin(self) -> None:
        if self._spin_job is not None:
            return
        self._spin_angle = 90.0
        self._spin_tick()
    def _spin_tick(self) -> None:
        self._spin_job = None
        if self._boost_state != "stopping":
            return
        self._draw_spin_frame()
        self._spin_angle = (self._spin_angle + 26) % 360
        with contextlib.suppress(tk.TclError):
            self._spin_job = self.after(60, self._spin_tick)
    def _stop_spin(self) -> None:
        if self._spin_job is not None:
            with contextlib.suppress(tk.TclError):
                self.after_cancel(self._spin_job)
            self._spin_job = None
    def _set_sub_text(self, text: str) -> None:
        self._sub_text = text
        canvas = getattr(self, "boost_canvas", None)
        if canvas is not None:
            canvas.itemconfigure(self._sub_id, text=text)
    def _toggle_boost(self) -> None:
        if self._boost_state in LOCKED_STATES:
            return
        if self._boost_state == "running":
            self._stop_boost()
        else:
            self._start_boost()
    def _on_boost_click(self, event: tk.Event) -> None:
        if (event.x - self._cx) ** 2 + (event.y - self._cy) ** 2 > self._disc_r ** 2:
            return
        with contextlib.suppress(tk.TclError):
            self.boost_canvas.focus_set()
        self._toggle_boost()
    def _on_boost_motion(self, event: tk.Event) -> None:
        inside = (event.x - self._cx) ** 2 + (event.y - self._cy) ** 2 <= self._disc_r ** 2
        if inside != self._boost_hover:
            self._boost_hover = inside
            self._set_boost_state(self._boost_state)
    def _on_boost_leave(self, _event: tk.Event) -> None:
        if self._boost_hover:
            self._boost_hover = False
            self._set_boost_state(self._boost_state)
    def _start_boost(self) -> None:
        if not syscfg.supported():
            self._alert(
                messagebox.showwarning,
                "暂不支持",
                "自动接管系统设置目前只支持 Windows。",
            )
            return
        if self.engine and self.engine.is_alive():
            return
        self._set_boost_state("starting")
        self._boost_pending = True
        self._usage_mark = (0, 0, 0)
        self._usage_server = None
        self._session_requests = 0
        self._session_bytes = 0
        self._uptime = 0.0
        self._duration_mark = 0.0
        self._started_at = None
        self._warmup_done = self._warmup_total = 0
        self._hide_banner()
        self._refresh_usage()
        self.engine = Engine(self.bus)
        self.engine.start()
    def _stop_boost(self) -> None:
        self._set_boost_state("stopping")
        engine = self.engine
        if engine is not None and engine.is_alive():
            engine.stop()
            self.after(STOP_WATCHDOG_MS, self._stop_watchdog)
        else:
            self.engine = None
            self._set_boost_state("idle")
    def _stop_watchdog(self) -> None:
        if self._boost_state != "stopping":
            return
        self._settle_usage()
        engine, self.engine = self.engine, None
        self._set_boost_state("idle")
        if engine is not None and engine.is_alive():
            self._alert(
                messagebox.showwarning,
                "停止超时",
                "后台线程没有在预期时间内退出，界面已复位。\n"
                "如果仍然无法上网，请重新点一次「一键加速」再停止。",
            )
        if self._restart_wanted:
            self._restart_wanted = False
            self.after(400, self._start_boost)
    def _alert(self, show, title: str, message: str) -> None:
        tray = self._tray
        hidden = self._tray_hidden or self.wm_state() == "iconic"
        if hidden and tray is not None and tray.available:
            tray.notify(title, message)
            return
        show(title, message)
    def _check_stale(self) -> None:
        if not syscfg.supported():
            return
        try:
            repaired = recover_from_state()
        except Exception:
            repaired = False
        if repaired:
            self._show_notice(
                "info",
                "上次异常退出，系统设置已自动还原",
                "之前停在加速状态，可能导致浏览器打不开网页。",
            )
    def _build_usage(self, parent: ttk.Frame) -> None:
        box = ttk.LabelFrame(parent, text="用量信息", style="Card.TLabelframe")
        box.pack(side="bottom", fill="x")
        figures = ttk.Frame(box, style="CardBody.TFrame")
        figures.pack(fill="x")
        columns = (
            ("requests", "本次请求"),
            ("traffic", "本次流量"),
            ("uptime", "加速时长"),
        )
        for index, (key, label) in enumerate(columns):
            figures.columnconfigure(index, weight=1, uniform="usage")
            cell = ttk.Frame(figures, style="CardBody.TFrame")
            cell.grid(row=0, column=index, sticky="nsew")
            var = tk.StringVar(value="0")
            ttk.Label(
                cell, textvariable=var, style="Figure.TLabel", anchor="center", width=9
            ).pack(fill="x")
            ttk.Label(cell, text=label, style="Sub.TLabel", anchor="center").pack(fill="x")
            self.usage_vars[key] = var
        ttk.Separator(box, orient="horizontal").pack(fill="x", pady=(8, 6))
        totals = ttk.Frame(box, style="CardBody.TFrame")
        totals.pack(fill="x")
        total_columns = (
            ("requests", "累计请求"),
            ("traffic", "累计流量"),
            ("duration", "累计时长"),
        )
        for index, (key, caption) in enumerate(total_columns):
            totals.columnconfigure(index, weight=1, uniform="total")
            cell = ttk.Frame(totals, style="CardBody.TFrame")
            cell.grid(row=0, column=index, sticky="nsew")
            ttk.Label(cell, text=caption, style="Sub.TLabel").pack(
                side="left", padx=(0, 4)
            )
            var = tk.StringVar(value="0")
            ttk.Label(cell, textvariable=var, style="Total.TLabel", anchor="w").pack(
                side="left"
            )
            self._total_vars[key] = var
        self._refresh_usage()
    def _on_notice(self, payload) -> None:
        kind, detail, uid = payload
        if self.engine is not None and uid != self.engine.uid:
            return
        if kind == "hosts_fallback":
            reason = (detail or "").strip()
            self._show_notice(
                "warn",
                "hosts 写入失败，已自动切换为 PAC 模式",
                "浏览器和 git 仍然走加速，命令行工具（ping、curl 等）不受影响。",
                detail=f"hosts 写入失败，已自动切换为 PAC 模式\n原因：{reason}",
            )
        elif kind == "https_busy":
            reason = (detail or "").strip()
            self._show_notice(
                "warn",
                "443 端口被占用，已自动切换为 PAC 模式",
                "浏览器和 git 仍然走加速，只是不再由本机在 443 上接管证书。",
                detail=f"443 端口被占用，已自动切换为 PAC 模式\n原因：{reason}",
            )
        elif kind == "ssh_skipped":
            port = (detail or "").strip() or "22"
            self._show_notice(
                "warn",
                f"{port} 端口被占用，SSH 访问不再经本工具",
                "改用 https，或把 SSH 指向 ssh.github.com:443。",
                detail=(
                    f"{port} 端口被占用，SSH 访问不再经本工具\n"
                    f"原因：github.com 仍被指向本机，但本机没有在 {port} 上接住连接，"
                    f"于是 git@github.com 会落到占用 {port} 的那个程序上。\n"
                    "改用 https，或在 ~/.ssh/config 里写 Host github.com / HostName ssh.github.com /"
                    " Port 443 / User git。"
                ),
            )
        elif kind == "mode_fallback":
            reason = (detail or "").strip()
            self._show_notice(
                "warn",
                "无法使用所选加速模式，已降级为 PAC 模式",
                "浏览器和 git 仍然走加速；要恢复原模式，请以管理员身份运行。",
                detail=f"原因：{reason}" if reason else "",
            )
        elif kind == "dns_fallback":
            reason = (detail or "").strip() or "本机 53 端口不可用"
            self._show_notice(
                "warn",
                "DNS 拦截未生效，已自动切换为 PAC 模式",
                "浏览器和 git 仍然走加速，只是不再通过系统 DNS 接管。",
                detail=(
                    "DNS 拦截未生效，已自动切换为 PAC 模式\n"
                    f"原因：{reason}\n"
                    "常见原因：当前账号没有修改网卡 DNS 的权限，或 53 端口被其它服务占用。"
                ),
            )
        elif kind == "dns_restore_failed":
            self._show_notice(
                "warn",
                "系统 DNS 未能还原",
                "已保留记录，下次启动会自动再还原一次；也可在网卡属性里把 DNS 改回「自动获取」。",
                detail="还原网卡 DNS 失败：可能是权限不足，或被安全软件拦截。",
            )
        elif kind == "system_proxy_failed":
            self._show_notice(
                "warn",
                "系统代理写入失败",
                "可改用 PAC 模式，或手动把代理指向本机。",
                detail="写不进系统代理设置（ProxyEnable / ProxyServer），请检查当前账号权限或安全软件拦截。",
            )
        elif kind == "dns_warning":
            self._show_notice(
                "warn",
                "DNS 可用性检查未通过，已按候选地址兜底",
                "加密 DNS 可能被拦截；工具会继续用内置地址和本地缓存尝试。",
                detail="DNS 可用性检查未通过：所有 DNS 来源在 6 秒内都没有返回 github.com 的地址。",
            )
        elif kind == "proxy_hint":
            port = (detail or "").strip() or str(config.PROXY_PORT_BASE)
            self._show_notice(
                "info",
                f"仅正向代理模式：127.0.0.1:{port}",
                "未修改系统设置；请在需要的地方手动填写这个 HTTP 代理。",
                detail=(
                    f"仅正向代理模式\nHTTP 代理：127.0.0.1:{port}\n"
                    "支持 CONNECT 隧道；PAC：http://127.0.0.1:{port}/proxy.pac"
                ).replace("{port}", port),
            )
        elif kind == "hosts_gap":
            host = (detail or "").strip()
            self._show_notice(
                "info",
                f"{host} 不在 hosts 名单里，已按原样直连",
                "hosts 模式覆盖不了通配域名；需要加速它时切换到 DNS 拦截或 PAC 模式。",
                detail=(
                    f"{host} 属于加速范围，但 hosts 模式只能逐条写域名，\n"
                    "像 *.github.io、*.app.github.dev 这类通配域名没法预先枚举，\n"
                    "所以这个名字没有写进 hosts，本次按原样直连。\n"
                    "需要完整覆盖时：高级 → 加速模式 → DNS 拦截（或 PAC 模式）。"
                ),
            )
    def _on_mode(self, payload) -> None:
        mode, uid = payload
        if self.engine is not None and uid != self.engine.uid:
            return
        self._mode = mode if mode in MODE_TEXT else ""
        self._refresh_mode_label()
        self._sync_tray()
    def _on_proxy_state(self, payload) -> None:
        state, detail, uid = payload
        if self.engine is not None and uid != self.engine.uid:
            return
        if state == "listening":
            self._boost_pending = False
        elif state == "running":
            self._boost_pending = False
            if self._boost_state == "starting":
                self._started_at = time.monotonic()
                self._uptime = 0.0
                self._duration_mark = 0.0
                self._set_boost_state("running")
                self._refresh_usage()
            if self._restart_wanted:
                self._restart_wanted = False
                self.after(60, self._stop_boost)
        elif state == "error":
            self._boost_pending = False
            self._restart_wanted = False
            self._set_boost_state("error")
            logfile.write(f"启动失败：{detail}", level="Error", category="GHX")
            self._show_notice(
                "error", "启动失败", _headline(detail), detail=detail or ""
            )
            if self._tray_hidden or self.wm_state() == "iconic":
                self._notify_tray("启动失败", _headline(detail))
        elif state == "stopped":
            self._settle_usage()
            self.engine = None
            self._boost_pending = False
            self._started_at = None
            self._mode = ""
            self._refresh_mode_label()
            self._set_boost_state("idle")
            if self._restart_wanted:
                self._restart_wanted = False
                self.after(220, self._start_boost)
    def _on_warmup(self, payload) -> None:
        done, total, uid = payload
        if self.engine is None or uid != self.engine.uid:
            return
        if self._boost_state != "starting":
            return
        self._warmup_done, self._warmup_total = done, total
        self._set_sub_text(f"优选 {done}/{total}")
        self._update_progress_arc()
    def _refresh_usage(self) -> None:
        if not self.usage_vars:
            return
        self.usage_vars["requests"].set(f"{self._session_requests:,}")
        self.usage_vars["traffic"].set(format_bytes(self._session_bytes))
        self.usage_vars["uptime"].set(format_duration(self._uptime))
        if self._total_vars:
            self._total_vars["requests"].set(f"{self.usage.requests:,}")
            self._total_vars["traffic"].set(format_bytes(self.usage.total_bytes))
            self._total_vars["duration"].set(format_duration(self.usage.seconds))
    def _track_usage(self, server) -> None:
        stats = server.stats
        if server is not self._usage_server:
            self._usage_server = server
            self._usage_mark = (0, 0, 0)
        current = (stats.requests, stats.bytes_up, stats.bytes_down)
        mark = self._usage_mark
        if any(cur < old for cur, old in zip(current, mark)):
            self._usage_mark = current
            return
        delta = tuple(cur - old for cur, old in zip(current, mark))
        if not any(delta):
            return
        self._usage_mark = current
        self.usage.add(delta[0], delta[1], delta[2])
        self._session_requests += delta[0]
        self._session_bytes += delta[1] + delta[2]
        self._refresh_usage()
    def _settle_usage(self) -> None:
        server = self.engine.server if self.engine is not None else None
        if server is not None:
            self._track_usage(server)
        self._credit_duration()
        self.usage.save(force=True)
    def _credit_duration(self) -> None:
        delta = self._uptime - self._duration_mark
        if delta < 1.0:
            return
        self._duration_mark = self._uptime
        self.usage.add_duration(delta)
        self._refresh_usage()
    def _notify_tray(self, title: str, message: str) -> None:
        tray = self._tray
        if tray is not None and tray.available:
            tray.notify(title, message)
    def _drain(self) -> None:
        busy = False
        try:
            for _ in range(200):
                kind, payload = self.bus.get_nowait()
                busy = True
                if kind == "proxy_state":
                    self._on_proxy_state(payload)
                elif kind == "warmup":
                    self._on_warmup(payload)
                elif kind == "notice":
                    self._on_notice(payload)
                elif kind == "mode":
                    self._on_mode(payload)
                elif kind == "tray":
                    try:
                        payload()
                    except Exception as exc:
                        logfile.debug(f"托盘动作执行失败：{exc!r}", category="GHX")
        except queue.Empty:
            pass
        self.after(80 if busy else 250, self._drain)
    def _tick(self) -> None:
        server = self.engine.server if self.engine else None
        if server is not None:
            self._track_usage(server)
        self._tick_uptime()
        self._theme_beats += 1
        if self._theme_beats >= 5:
            self._theme_beats = 0
            self._watch_theme()
        self.after(1000, self._tick)
    def _tick_uptime(self) -> None:
        if self._boost_state == "running" and self._started_at is not None:
            self._uptime = time.monotonic() - self._started_at
            self._credit_duration()
        var = self.usage_vars.get("uptime")
        if var is not None:
            var.set(format_duration(self._uptime))
def main() -> int:
    enable_dpi_awareness()
    selftest = "--selftest" in sys.argv
    if not selftest and not syscfg.acquire_single_instance():
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo(APP_TITLE, "GHX 已经在运行，可以从右下角的托盘图标打开主界面。")
        root.destroy()
        return 0
    app = GhxApp()
    if selftest:
        app.after(1500, app.destroy)
    app.mainloop()
    with contextlib.suppress(Exception):
        app.shutdown()
    if selftest:
        print("GUI SELFTEST OK")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
