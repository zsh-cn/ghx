from __future__ import annotations
import asyncio
import contextlib
import ctypes
import itertools
import queue
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk
import config
import logfile
import syscfg
from certs import CertService
from resolver import DomainResolver
from server import GhxServer, PortBusy
from store import Endpoints, Usage
from tray import Tray, icon_file, lock_window, set_window_icon
APP_TITLE = "GHX"
APP_VERSION = "v4"
REPO_URL = "https://github.com/zsh-cn/ghx"
REPO_PREFIX = "GitHub:"
CORE_WARMUP_TIMEOUT = 12.0
STOP_WATCHDOG_MS = 12000
PERSONALIZE_KEY = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
LIGHT_THEME: dict = {
    "bg": "#f4f5f7",
    "card": "#ffffff",
    "fg": "#111827",
    "muted": "#6b7280",
    "border": "#d7dce4",
    "link": "#2563eb",
    "link_hover": "#1d4ed8",
    "focus": "#2563eb",
    "spinner": "#4b5563",
    "boost": {
        "idle": {"halo": "#eff6ff", "ring": "#dbeafe"},
        "starting": {"halo": "#fffbeb", "ring": "#fde68a"},
        "running": {"halo": "#ecfdf5", "ring": "#a7f3d0"},
        "stopping": {"halo": "#f9fafb", "ring": "#e5e7eb"},
        "error": {"halo": "#fef2f2", "ring": "#fecaca"},
    },
    "notice": {
        "warn": ("#fef3c7", "#92400e", "#f59e0b"),
        "error": ("#fef2f2", "#991b1b", "#f87171"),
        "info": ("#eff6ff", "#1e40af", "#93c5fd"),
    },
}
DARK_THEME: dict = {
    "bg": "#1b1d21",
    "card": "#24272c",
    "fg": "#e6e8eb",
    "muted": "#9aa3ad",
    "border": "#3a3f46",
    "link": "#60a5fa",
    "link_hover": "#93c5fd",
    "focus": "#60a5fa",
    "spinner": "#9aa3ad",
    "boost": {
        "idle": {"halo": "#182338", "ring": "#1d3a5c"},
        "starting": {"halo": "#2a2110", "ring": "#4a3512"},
        "running": {"halo": "#10241c", "ring": "#123b2c"},
        "stopping": {"halo": "#202329", "ring": "#343841"},
        "error": {"halo": "#2a1618", "ring": "#4a1f22"},
    },
    "notice": {
        "warn": ("#2b2113", "#fbbf24", "#a16207"),
        "error": ("#2b1618", "#fca5a5", "#b91c1c"),
        "info": ("#152238", "#93c5fd", "#2563eb"),
    },
}
BOOST_STYLE: dict[str, dict[str, str]] = {
    "idle": {
        "disc": "#2563eb", "sub_fg": "#eff6ff",
        "title": "一键加速", "sub": "点击启动",
    },
    "starting": {
        "disc": "#b45309", "sub_fg": "#ffffff",
        "title": "启动中", "sub": "正在优选 IP",
    },
    "running": {
        "disc": "#047857", "sub_fg": "#d1fae5",
        "title": "停止加速", "sub": "启动成功",
    },
    "stopping": {
        "disc": "#6b7280", "sub_fg": "#ffffff",
        "title": "停止中", "sub": "正在恢复设置",
    },
    "error": {
        "disc": "#dc2626", "sub_fg": "#ffffff",
        "title": "重试", "sub": "启动失败",
    },
}
BOOST_HOVER = {"idle": "#1d4ed8", "running": "#065f46", "error": "#b91c1c"}
TRAY_TIPS = {
    "idle": "未加速",
    "starting": "正在启动",
    "running": "加速中",
    "stopping": "正在停止",
    "error": "启动失败",
}
TRAY_TOGGLE = {
    "idle": ("启动加速", True),
    "starting": ("正在启动…", False),
    "running": ("停止加速", True),
    "stopping": ("正在停止…", False),
    "error": ("重新启动", True),
}
MODE_TEXT = {"hosts": "hosts 模式", "pac": "PAC 模式"}
LOCKED_STATES = ("starting", "stopping")
_RUNNER_UID = itertools.count(1)


def detect_dark() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PERSONALIZE_KEY) as key:
            return int(winreg.QueryValueEx(key, "AppsUseLightTheme")[0] or 1) == 0
    except (OSError, ValueError):
        return False


def theme_of(dark: bool) -> dict:
    return DARK_THEME if dark else LIGHT_THEME


def _font() -> tuple[str, int]:
    return ("Microsoft YaHei UI", 10) if sys.platform == "win32" else ("Helvetica", 10)


def _num_font(size: int, weight: str = "normal") -> tuple[str, int, str]:
    return ("Consolas", size, weight) if sys.platform == "win32" else ("Courier New", size, weight)


def _headline(text: str) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line
    return "未知错误"


def format_bytes(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.0f} B"


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def _enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    with contextlib.suppress(Exception):
        ctypes.windll.user32.SetProcessDPIAware()


class Engine(threading.Thread):

    def __init__(self, bus: queue.Queue) -> None:
        super().__init__(daemon=True, name="ghx-engine")
        self.bus = bus
        self.uid = next(_RUNNER_UID)
        self.loop: asyncio.AbstractEventLoop | None = None
        self.server: GhxServer | None = None
        self.resolver: DomainResolver | None = None
        self.certs: CertService | None = None
        self.domain_set = config.DomainSet()
        self.ports: dict[str, int] = {}
        self._stop_event: asyncio.Event | None = None
        self._stop_requested = False
        self._stopped = False
        self.mode = ""
        self._override: str | None = None
        self._sslverify: str | None = None
        self._sslverify_changed = False
        self._pac_snapshot: dict | None = None
        self._git_proxy: dict | None = None

    def run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._main())
        except Exception as exc:
            if not self._stopped:
                self.bus.put(("proxy_state", ("error", str(exc), self.uid)))
        finally:
            self._drain_tasks()
            self.loop.close()

    def _drain_tasks(self) -> None:
        pending = [task for task in asyncio.all_tasks(self.loop) if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        with contextlib.suppress(Exception):
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())

    async def _main(self) -> None:
        config.HOME_DIR.mkdir(parents=True, exist_ok=True)
        logfile.write(f"=== 开始加速（{APP_TITLE} {APP_VERSION}）===")
        self.certs = CertService(self.domain_set)
        await asyncio.to_thread(self.certs.ensure_ca)
        await asyncio.to_thread(self.certs.prewarm)
        await asyncio.to_thread(self.certs.server_context)
        await asyncio.to_thread(self.certs.install_trust)
        if self._stop_requested:
            await self._cleanup()
            return
        self.mode = "hosts" if syscfg.can_write_hosts() else "pac"
        logfile.write(f"接管模式：{self.mode}")
        self.resolver = DomainResolver(
            Endpoints(), domain_set=self.domain_set, log=self._log, on_update=self._on_update
        )
        self.server = GhxServer(
            self.resolver, self.certs, self.domain_set, log=self._log
        )
        self.ports = await self._start_server()
        logfile.write(f"监听端口：{self.ports}")
        self._stop_event = asyncio.Event()
        if self._stop_requested:
            self._stop_event.set()
        self.bus.put(("proxy_state", ("listening", self.ports, self.uid)))
        await asyncio.to_thread(self._take_over)
        if self.mode == "pac":
            await self.server.drop_hosts_ports()
            self.ports = dict(self.server.ports)
            with contextlib.suppress(Exception):
                syscfg.save_state(self._state_payload())
        with contextlib.suppress(Exception):
            await asyncio.wait_for(
                self.resolver.test_speed(
                    list(config.CORE_DOMAINS), progress=self._progress
                ),
                timeout=CORE_WARMUP_TIMEOUT,
            )
        self.bus.put(("proxy_state", ("running", self.ports, self.uid)))
        if not self._stop_requested:
            self.resolver.start_auto_refresh()
            self._spawn(self._warm_rest())
        await self._stop_event.wait()
        await self._cleanup()

    async def _start_server(self) -> dict[str, int]:
        if self.mode != "hosts":
            return await self.server.start(proxy_only=True)
        try:
            ports = await self.server.start(strict=True)
        except PortBusy as exc:
            logfile.write(f"{exc}；改用 PAC 模式")
            self.mode = "pac"
            ports = await self.server.start(proxy_only=True)
            self.bus.put(("notice", ("https_busy", str(exc), self.uid)))
            return ports
        if "ssh" in self.server.skipped:
            self.bus.put(("notice", ("ssh_skipped", str(config.SSH_PORT_BASE), self.uid)))
        return ports

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        task.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)

    async def _warm_rest(self) -> None:
        if self.resolver is None:
            return
        rest = [host for host in config.HOSTS_DOMAINS if host not in config.CORE_DOMAINS]
        with contextlib.suppress(Exception):
            await self.resolver.test_speed(rest)

    def _progress(self, done: int, total: int) -> None:
        self.bus.put(("warmup", (done, total, self.uid)))

    def _log(self, message: str) -> None:
        logfile.write(message)
        self.bus.put(("log", message))

    def _on_update(self, host: str, ips: list[str]) -> None:
        self.bus.put(("resolved", (host, len(ips))))

    def _state_payload(self) -> dict:
        return {
            "mode": self.mode,
            "ports": dict(self.ports),
            "override": self._override,
            "pac": self._pac_snapshot,
            "git_proxy": self._git_proxy,
            "sslverify": self._sslverify,
            "sslverify_changed": self._sslverify_changed,
        }

    def _take_over(self) -> None:
        self._override = None
        self._pac_snapshot = None
        self._git_proxy = None
        if self.mode == "hosts":
            self._override = syscfg.proxy_override_get()
            syscfg.save_state(self._state_payload())
            if not syscfg.proxy_override_add(list(self.domain_set.patterns)):
                logfile.write("写进系统代理例外失败，hosts 模式继续")
            try:
                syscfg.apply_hosts(config.HOSTS_DOMAINS, self.domain_set)
            except syscfg.HostsError as exc:
                logfile.write(f"hosts 写入失败，改用 PAC：{exc}")
                self.mode = "pac"
                self.bus.put(("notice", ("hosts_fallback", str(exc), self.uid)))
            else:
                if syscfg.git_available():
                    self._sslverify = syscfg.git_sslverify()
                    self._sslverify_changed = True
                    syscfg.save_state(self._state_payload())
                    syscfg.set_git_sslverify("false")
        if self.mode == "pac":
            self._pac_snapshot = syscfg.proxy_snapshot()
            if self._override is not None:
                syscfg.proxy_override_set(self._override)
                self._override = None
            if syscfg.git_available():
                self._git_proxy = syscfg.git_proxy_snapshot()
            syscfg.save_state(self._state_payload())
            pac_url = f"http://127.0.0.1:{self.ports['proxy']}{config.PAC_PATH}"
            if not syscfg.enable_pac(pac_url):
                logfile.write("系统代理写入失败，PAC 未生效")
            if self._git_proxy is not None:
                syscfg.git_proxy_apply(self.ports["proxy"])
        self.bus.put(("mode", (self.mode, self.uid)))

    def _restore(self) -> None:
        with contextlib.suppress(Exception):
            syscfg.restore_hosts()
        if self._override is not None:
            with contextlib.suppress(Exception):
                syscfg.proxy_override_set(self._override)
            self._override = None
        if self._pac_snapshot:
            with contextlib.suppress(Exception):
                syscfg.restore_auto_config(self._pac_snapshot)
            self._pac_snapshot = None
        if self._git_proxy:
            with contextlib.suppress(Exception):
                syscfg.git_proxy_restore(self._git_proxy)
            self._git_proxy = None
        if self._sslverify_changed and syscfg.git_available():
            with contextlib.suppress(Exception):
                syscfg.set_git_sslverify(self._sslverify)
            self._sslverify_changed = False
        with contextlib.suppress(Exception):
            syscfg.clear_state()
        logfile.write("已还原系统设置")

    async def _cleanup(self) -> None:
        logfile.write("=== 停止加速 ===")
        if self.resolver is not None:
            with contextlib.suppress(Exception):
                self.resolver.shutdown()
        if self.server is not None:
            with contextlib.suppress(Exception):
                await self.server.stop()
        with contextlib.suppress(Exception):
            await asyncio.to_thread(self._restore)
        self._stopped = True
        self.bus.put(("proxy_state", ("stopped", "", self.uid)))

    def stop(self) -> None:
        self._stop_requested = True
        loop = self.loop
        if loop is None or loop.is_closed():
            return
        event = self._stop_event
        if event is None or not event.is_set():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._wake)

    def _wake(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()


def recover_from_state() -> bool:
    state = syscfg.load_state()
    if state is None:
        return syscfg.restore_hosts()
    if syscfg.pid_alive(int(state.get("pid") or 0)):
        return False
    override = state.get("override")
    if override is not None:
        syscfg.proxy_override_set(str(override))
    pac = state.get("pac")
    if isinstance(pac, dict) and pac:
        syscfg.restore_auto_config(pac)
    git_proxy = state.get("git_proxy")
    if isinstance(git_proxy, dict) and git_proxy:
        syscfg.git_proxy_restore(git_proxy)
    if state.get("sslverify_changed") and syscfg.git_available():
        syscfg.set_git_sslverify(state.get("sslverify"))
    syscfg.restore_hosts()
    syscfg.clear_state()
    return True


class GhxApp(tk.Tk):

    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self._ui_scale = self._apply_scaling()
        self.resizable(False, False)
        self.bus: queue.Queue = queue.Queue()
        self.engine: Engine | None = None
        self._boost_state = "idle"
        self._boost_pending = False
        self._boost_hover = False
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
        self._tray_hint = False
        self._setup_style()
        self._build_header()
        self._build_banner()
        self._build_body()
        self.after(80, self._drain)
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
        height = max(int(round(580 * self._ui_scale)), self.winfo_reqheight())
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

    def _setup_style(self) -> None:
        style = ttk.Style(self)
        with contextlib.suppress(tk.TclError):
            style.theme_use("clam")
        family, size = _font()
        self.option_add("*Font", (family, size))
        self.configure(background=self._palette["bg"])
        style.configure("TFrame", background=self._palette["bg"])
        style.configure(
            "TLabel", background=self._palette["bg"], foreground=self._palette["fg"]
        )
        style.configure(
            "Card.TLabelframe",
            background=self._palette["card"],
            bordercolor=self._palette["border"],
            relief="solid",
            borderwidth=1,
            padding=12,
        )
        style.configure(
            "Card.TLabelframe.Label",
            background=self._palette["card"],
            foreground=self._palette["fg"],
            font=(family, 9),
        )
        style.configure("CardBody.TFrame", background=self._palette["card"])
        style.configure(
            "Title.TLabel",
            background=self._palette["bg"],
            foreground=self._palette["fg"],
            font=(family, 16, "bold"),
        )
        style.configure(
            "Sub.TLabel",
            background=self._palette["card"],
            foreground=self._palette["muted"],
            font=(family, 9),
        )
        style.configure(
            "Figure.TLabel",
            background=self._palette["card"],
            foreground=self._palette["fg"],
            font=_num_font(18, "bold"),
        )
        style.configure(
            "Total.TLabel",
            background=self._palette["card"],
            foreground=self._palette["muted"],
            font=_num_font(9),
        )
        style.configure(
            "Footer.TLabel",
            background=self._palette["bg"],
            foreground=self._palette["fg"],
            font=(family, 10),
        )
        style.configure(
            "Version.TLabel",
            background=self._palette["bg"],
            foreground=self._palette["muted"],
            font=(family, 9),
        )
        style.configure(
            "Link.TLabel",
            background=self._palette["bg"],
            foreground=self._palette["link"],
            font=(family, 10, "underline"),
        )
        style.configure(
            "LinkHover.TLabel",
            background=self._palette["bg"],
            foreground=self._palette["link_hover"],
            font=(family, 10, "underline"),
        )
        style.configure("TSeparator", background=self._palette["border"])

    def _setup_tray(self) -> None:
        tray = Tray(
            post=self._post_tray_action,
            on_show=self._restore_window,
            on_toggle=self._toggle_boost,
            on_quit=self._quit_from_tray,
            on_autostart=self._toggle_autostart,
            on_open_log=self._open_log,
        )
        self._tray = tray
        self._apply_window_icon()
        if not tray.available:
            return
        self._sync_tray()

    def _toggle_autostart(self) -> None:
        target = not self._autostart
        if not syscfg.autostart_supported():
            self._alert(messagebox.showwarning, "暂不支持", "开机自启目前只支持 Windows。")
            return
        if not syscfg.set_autostart(target):
            self._alert(
                messagebox.showwarning,
                "设置失败",
                "写不进开机启动项，可能被安全软件拦住了。",
            )
            self._sync_tray()
            return
        self._autostart = syscfg.autostart_enabled()
        self._sync_tray()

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
            status=status,
            autostart=self._autostart,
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
            tray.notify(
                "GHX 已收进托盘",
                "加速仍在后台运行，单击托盘图标可重新打开；要退出请用托盘菜单里的「退出」。",
            )

    def _restore_window(self) -> None:
        if not self._tray_hidden and self.state() != "iconic":
            self.lift()
            self.focus_force()
            return
        self._tray_hidden = False
        self.deiconify()
        with contextlib.suppress(tk.TclError):
            self.state("normal")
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
        tray = self._tray
        if tray is not None:
            tray.close()

    def _build_header(self) -> None:
        bar = ttk.Frame(self, padding=(16, 12, 16, 8))
        bar.pack(fill="x")
        ttk.Label(bar, text="GitHub 加速器", style="Title.TLabel").pack(side="left")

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

    def _alert(self, show, title: str, message: str) -> None:
        tray = self._tray
        hidden = self._tray_hidden or self.state() == "iconic"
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

    def _on_mode(self, payload) -> None:
        mode, uid = payload
        if self.engine is not None and uid != self.engine.uid:
            return
        self._mode = mode if mode in MODE_TEXT else ""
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
        elif state == "error":
            self._boost_pending = False
            self._set_boost_state("error")
            logfile.write(f"启动失败：{detail}")
            self._show_notice(
                "error", "启动失败", _headline(detail), detail=detail or ""
            )
            if self._tray_hidden or self.state() == "iconic":
                self._notify_tray("启动失败", _headline(detail))
        elif state == "stopped":
            self._settle_usage()
            self.engine = None
            self._boost_pending = False
            self._started_at = None
            self._mode = ""
            self._set_boost_state("idle")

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
                    with contextlib.suppress(Exception):
                        payload()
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
    _enable_dpi_awareness()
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
