from __future__ import annotations
import asyncio
import contextlib
import ctypes
import itertools
import queue
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import config
import syscfg
from certs import CertService
from resolver import DomainResolver
from server import GhxServer
from store import Endpoints, Usage
APP_TITLE = "GHX"
MUTED = "#6b7280"
CORE_WARMUP_TIMEOUT = 12.0
STOP_WATCHDOG_MS = 12000
BOOST_STYLE: dict[str, dict[str, str]] = {
    "idle": {
        "disc": "#2563eb", "ring": "#dbeafe", "halo": "#eff6ff",
        "title": "一键加速", "sub": "点击启动",
    },
    "starting": {
        "disc": "#d97706", "ring": "#fde68a", "halo": "#fffbeb",
        "title": "启动中", "sub": "正在优选 IP",
    },
    "running": {
        "disc": "#059669", "ring": "#a7f3d0", "halo": "#ecfdf5",
        "title": "停止加速", "sub": "启动成功",
    },
    "stopping": {
        "disc": "#6b7280", "ring": "#e5e7eb", "halo": "#f9fafb",
        "title": "停止中", "sub": "正在恢复设置",
    },
    "error": {
        "disc": "#dc2626", "ring": "#fecaca", "halo": "#fef2f2",
        "title": "重试", "sub": "启动失败",
    },
}
BOOST_HOVER = {"idle": "#1d4ed8", "running": "#047857", "error": "#b91c1c"}
_RUNNER_UID = itertools.count(1)
def _font() -> tuple[str, int]:
    return ("Microsoft YaHei UI", 10) if sys.platform == "win32" else ("Helvetica", 10)
def format_bytes(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.0f} B"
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
        self.certs = CertService(self.domain_set)
        await asyncio.to_thread(self.certs.ensure_ca)
        await asyncio.to_thread(self.certs.prewarm)
        await asyncio.to_thread(self.certs.install_trust)
        if self._stop_requested:
            await self._cleanup()
            return
        self.mode = "hosts" if syscfg.can_write_hosts() else "pac"
        self.resolver = DomainResolver(
            Endpoints(), domain_set=self.domain_set, log=self._log, on_update=self._on_update
        )
        self.server = GhxServer(
            self.resolver, self.certs, self.domain_set, log=self._log
        )
        self.ports = await self.server.start(strict=self.mode == "hosts")
        self._stop_event = asyncio.Event()
        if self._stop_requested:
            self._stop_event.set()
        self.bus.put(("proxy_state", ("listening", self.ports, self.uid)))
        await asyncio.to_thread(self._take_over)
        self.bus.put(("takeover", (self.mode, len(config.HOSTS_DOMAINS))))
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
        self.bus.put(("warmup", (done, total)))
    def _log(self, message: str) -> None:
        self.bus.put(("log", message))
    def _on_update(self, host: str, ips: list[str]) -> None:
        self.bus.put(("resolved", (host, len(ips))))
    def _take_over(self) -> None:
        if self.mode == "hosts":
            self._override = syscfg.proxy_override_add(list(self.domain_set.patterns))
            try:
                syscfg.apply_hosts(config.HOSTS_DOMAINS, self.domain_set)
            except syscfg.HostsError as exc:
                self._log(str(exc))
                self.mode = "pac"
            else:
                if syscfg.git_available():
                    self._sslverify = syscfg.git_sslverify()
                    self._sslverify_changed = True
                    syscfg.set_git_sslverify("false")
        if self.mode == "pac":
            pac_url = f"http://127.0.0.1:{self.ports['proxy']}{config.PAC_PATH}"
            self._pac_snapshot = syscfg.enable_pac(pac_url)
            if syscfg.git_available():
                self._git_proxy = syscfg.git_proxy_snapshot()
                syscfg.git_proxy_apply(self.ports["proxy"])
        syscfg.save_state(
            {
                "ports": self.ports,
                "mode": self.mode,
                "override": self._override,
                "pac": self._pac_snapshot,
                "git_proxy": self._git_proxy,
                "sslverify": self._sslverify,
                "sslverify_changed": self._sslverify_changed,
            }
        )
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
    async def _cleanup(self) -> None:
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
        self.geometry("480x580")
        self.minsize(400, 520)
        self.bus: queue.Queue = queue.Queue()
        self.engine: Engine | None = None
        self._boost_state = "idle"
        self._boost_pending = False
        self._boost_hover = False
        self.usage = Usage()
        self.usage_vars: dict[str, tk.StringVar] = {}
        self._usage_mark: tuple[int, int, int] = (0, 0, 0)
        self._usage_server: object | None = None
        self._setup_style()
        self._build_header()
        self._build_body()
        self.after(80, self._drain)
        self.after(1000, self._tick)
        self.after(300, self._check_stale)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
    def _setup_style(self) -> None:
        style = ttk.Style(self)
        try:
            if sys.platform == "win32" and "vista" in style.theme_names():
                style.theme_use("vista")
        except tk.TclError:
            pass
        family, size = _font()
        self.option_add("*Font", (family, size))
        style.configure("Treeview", rowheight=26, font=(family, size))
        style.configure("Title.TLabel", font=(family, 16, "bold"))
        style.configure("Sub.TLabel", foreground=MUTED, font=(family, 9))
        style.configure("Strong.TLabel", font=(family, 10, "bold"))
        style.configure("Card.TLabelframe", padding=12)
    def _build_header(self) -> None:
        bar = ttk.Frame(self, padding=(16, 12, 16, 8))
        bar.pack(fill="x")
        ttk.Label(bar, text="GitHub 加速器", style="Title.TLabel").pack(side="left")
        self._mode_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self._mode_var, style="Sub.TLabel").pack(
            side="right", anchor="s", pady=(0, 4)
        )
    def _build_body(self) -> None:
        body = ttk.Frame(self, padding=(16, 0, 16, 14))
        body.pack(fill="both", expand=True)
        self._build_usage(body)
        self._build_boost(body)
    def _build_boost(self, parent: ttk.Frame) -> None:
        bg = ttk.Style(self).lookup("TFrame", "background") or "#f0f0f0"
        self.boost_canvas = tk.Canvas(
            parent, width=320, height=320, highlightthickness=0, bg=bg, cursor="hand2"
        )
        self.boost_canvas.pack(expand=True)
        canvas = self.boost_canvas
        cx = cy = 160
        self._halo_id = canvas.create_oval(cx - 152, cy - 152, cx + 152, cy + 152,
                                           outline="", fill="#eff6ff")
        self._ring_id = canvas.create_oval(cx - 128, cy - 128, cx + 128, cy + 128,
                                           outline="", fill="#dbeafe")
        self._disc_id = canvas.create_oval(cx - 108, cy - 108, cx + 108, cy + 108,
                                           outline="", fill="#2563eb")
        self._title_id = canvas.create_text(cx, cy - 10, text="一键加速", fill="white",
                                            font=(_font()[0], 22, "bold"))
        self._sub_id = canvas.create_text(cx, cy + 26, text="点击启动", fill="#dbeafe",
                                          font=(_font()[0], 9))
        canvas.bind("<Button-1>", self._on_boost_click)
        canvas.bind("<Motion>", self._on_boost_motion)
        canvas.bind("<Leave>", self._on_boost_leave)
        self._set_boost_state("idle")
    def _set_boost_state(self, state: str) -> None:
        self._boost_state = state
        style = BOOST_STYLE[state]
        canvas = getattr(self, "boost_canvas", None)
        if canvas is not None:
            disc = BOOST_HOVER.get(state, style["disc"]) if self._boost_hover else style["disc"]
            canvas.itemconfigure(self._halo_id, fill=style["halo"])
            canvas.itemconfigure(self._ring_id, fill=style["ring"])
            canvas.itemconfigure(self._disc_id, fill=disc)
            canvas.itemconfigure(self._title_id, text=style["title"])
            canvas.itemconfigure(self._sub_id, text=style["sub"])
    def _on_boost_click(self, event: tk.Event) -> None:
        if (event.x - 160) ** 2 + (event.y - 160) ** 2 > 108 ** 2:
            return
        if self._boost_state in ("starting", "stopping"):
            return
        if self._boost_state == "running":
            self._stop_boost()
        else:
            self._start_boost()
    def _on_boost_motion(self, event: tk.Event) -> None:
        inside = (event.x - 160) ** 2 + (event.y - 160) ** 2 <= 108 ** 2
        if inside != self._boost_hover:
            self._boost_hover = inside
            self._set_boost_state(self._boost_state)
    def _on_boost_leave(self, _event: tk.Event) -> None:
        if self._boost_hover:
            self._boost_hover = False
            self._set_boost_state(self._boost_state)
    def _start_boost(self) -> None:
        if not syscfg.supported():
            messagebox.showwarning(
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
        self._mode_var.set("")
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
            messagebox.showwarning(
                "停止超时",
                "后台线程没有在预期时间内退出，界面已复位。\n"
                "如果仍然无法上网，请重新点一次「一键加速」再停止。",
            )
    def _check_stale(self) -> None:
        if not syscfg.supported():
            return
        try:
            repaired = recover_from_state()
        except Exception:
            repaired = False
        if repaired:
            messagebox.showinfo(
                "已自动修复",
                "上次程序异常退出，系统设置还停在加速状态。\n"
                "这会让浏览器无法正常访问，已为你还原。",
            )
    def _build_usage(self, parent: ttk.Frame) -> None:
        box = ttk.LabelFrame(parent, text="用量信息", style="Card.TLabelframe")
        box.pack(side="bottom", fill="x")
        figures = ttk.Frame(box)
        figures.pack(fill="x")
        for index, (key, label) in enumerate((("requests", "请求数"), ("traffic", "流量"))):
            figures.columnconfigure(index, weight=1)
            cell = ttk.Frame(figures)
            cell.grid(row=0, column=index, sticky="nsew")
            var = tk.StringVar(value="0")
            ttk.Label(
                cell, textvariable=var, font=(_font()[0], 18, "bold"), anchor="center"
            ).pack(fill="x")
            ttk.Label(cell, text=label, style="Sub.TLabel", anchor="center").pack(fill="x")
            self.usage_vars[key] = var
        self._refresh_usage()
    def _on_proxy_state(self, payload) -> None:
        state, detail, uid = payload
        if self.engine is not None and uid != self.engine.uid:
            return
        if state == "listening":
            self._boost_pending = False
        elif state == "running":
            self._boost_pending = False
            if self._boost_state == "starting":
                self._set_boost_state("running")
        elif state == "error":
            self._boost_pending = False
            self._set_boost_state("error")
            messagebox.showerror("启动失败", detail)
        elif state == "stopped":
            self._settle_usage()
            self.engine = None
            self._boost_pending = False
            self._mode_var.set("")
            self._set_boost_state("idle")
    def _on_warmup(self, payload) -> None:
        done, total = payload
        if self._boost_state != "starting":
            return
        canvas = getattr(self, "boost_canvas", None)
        if canvas is not None:
            canvas.itemconfigure(self._sub_id, text=f"优选 {done}/{total}")
    def _on_takeover(self, payload) -> None:
        mode, count = payload
        if mode == "hosts":
            self._mode_var.set(f"{count} 个域名已接管")
        else:
            self._mode_var.set("系统代理已接管")
    def _refresh_usage(self) -> None:
        if not self.usage_vars:
            return
        self.usage_vars["requests"].set(f"{self.usage.requests:,}")
        self.usage_vars["traffic"].set(format_bytes(self.usage.total_bytes))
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
        self._refresh_usage()
    def _settle_usage(self) -> None:
        server = self.engine.server if self.engine is not None else None
        if server is not None:
            self._track_usage(server)
        self.usage.save(force=True)
    def _drain(self) -> None:
        try:
            for _ in range(200):
                kind, payload = self.bus.get_nowait()
                if kind == "proxy_state":
                    self._on_proxy_state(payload)
                elif kind == "warmup":
                    self._on_warmup(payload)
                elif kind == "takeover":
                    self._on_takeover(payload)
        except queue.Empty:
            pass
        self.after(80, self._drain)
    def _tick(self) -> None:
        server = self.engine.server if self.engine else None
        if server is not None:
            self._track_usage(server)
        self.after(1000, self._tick)
    def _on_close(self) -> None:
        if self.engine and self.engine.is_alive():
            if not messagebox.askokcancel("退出", "加速仍在运行，退出会停止加速。继续？"):
                return
            self.engine.stop()
            self.engine.join(timeout=4)
        self._settle_usage()
        self.destroy()
def main() -> int:
    if sys.platform == "win32":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    selftest = "--selftest" in sys.argv
    app = GhxApp()
    if selftest:
        app.after(1500, app.destroy)
    app.mainloop()
    if selftest:
        print("GUI SELFTEST OK")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
