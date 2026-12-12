import asyncio
import contextlib
import itertools
import queue
import threading
import config
import dnsserver
import logfile
import syscfg
from certs import CertService
from projects import Projects
from resolver import DomainResolver
from server import GhxServer, PortBusy, upstream_proxy
from store import Endpoints
APP_TITLE = "GHX"
CORE_WARMUP_TIMEOUT = 12.0
_RUNNER_UID = itertools.count(1)
def quietly(what: str, fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        logfile.debug(f"{what}：{exc.__class__.__name__}: {exc}", category="GHX")
        return None
async def aquietly(what: str, fn_or_coro, *args, **kwargs) -> None:
    try:
        coro = fn_or_coro(*args, **kwargs) if (args or kwargs) else fn_or_coro
        await coro
    except Exception as exc:
        logfile.debug(f"{what}：{exc.__class__.__name__}: {exc}", category="GHX")
class Engine(threading.Thread):
    def __init__(self, bus: queue.Queue) -> None:
        super().__init__(daemon=True, name="ghx-engine")
        self.bus = bus
        self.uid = next(_RUNNER_UID)
        self.loop: asyncio.AbstractEventLoop | None = None
        self.server: GhxServer | None = None
        self.resolver: DomainResolver | None = None
        self.certs: CertService | None = None
        self.projects = Projects()
        self.domain_set = self.projects.domain_set()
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
        self.dns_server: dnsserver.DnsInterceptor | None = None
        self._dns_snapshot: list[dict] | None = None
    def run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._main())
        except Exception as exc:
            logfile.error("启动失败", exc=exc, category="GHX")
            quietly("还原系统设置", self._restore)
            if self.dns_server is not None and self.loop is not None:
                quietly("停止 DNS 拦截", self.loop.run_until_complete, self.dns_server.stop())
                self.dns_server = None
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
        quietly("关闭异步生成器", self.loop.run_until_complete, self.loop.shutdown_asyncgens())
    async def _main(self) -> None:
        config.HOME_DIR.mkdir(parents=True, exist_ok=True)
        logfile.write(f"开始加速（{APP_TITLE} {config.VERSION}）", category="GHX")
        self.certs = CertService(self.domain_set)
        await asyncio.to_thread(self.certs.ensure_ca)
        await asyncio.to_thread(self.certs.prewarm)
        await asyncio.to_thread(self.certs.server_context)
        await asyncio.to_thread(self.certs.install_trust)
        if self._stop_requested:
            await self._cleanup()
            return
        self.mode = self._resolve_mode()
        logfile.write(f"接管模式：{self.mode}", category="GHX")
        self.resolver = DomainResolver(
            Endpoints(),
            domain_set=self.domain_set,
            log=lambda message, level="Info", **_: self._log(message, level, "Resolver"),
            tls_context=self.certs.client_context(),
            port_map=self.projects.port_map(),
        )
        if upstream_proxy() is not None:
            self._log(
                f"已启用二级代理：{config.UPSTREAM_PROXY}（不再自行测速选路）",
                level="Warn",
            )
        self.server = GhxServer(
            self.resolver,
            self.certs,
            self.domain_set,
            host="127.0.0.1",
            proxy_host=str(config.PROXY_HOST or "127.0.0.1"),
            log=lambda message, level="Info", **_: self._log(message, level, "Server"),
        )
        self.ports = await self._start_server()
        logfile.write(f"监听端口：{self.ports}", category="GHX")
        self.server.allow_passthrough = self.mode == "system"
        if self.mode == "hosts":
            self.server.gap_watch = True
            self.server.known_hosts = frozenset(self.projects.hosts())
            self.server.on_hosts_gap = lambda host: self.bus.put(
                ("notice", ("hosts_gap", host, self.uid))
            )
        if self.mode == "dns":
            await self._start_dns_intercept()
        self._stop_event = asyncio.Event()
        if self._stop_requested:
            self._stop_event.set()
        self.bus.put(("proxy_state", ("listening", self.ports, self.uid)))
        if config.DNS_CHECK:
            self._spawn(self._check_dns())
        await asyncio.to_thread(self._take_over)
        if self.mode not in ("hosts", "dns"):
            await self.server.proxy_only()
            self.ports = dict(self.server.ports)
        quietly("保存状态文件", syscfg.save_state, self._state_payload())
        if upstream_proxy() is None:
            await aquietly(
                "预热常用线路",
                asyncio.wait_for(
                    self.resolver.test_speed(
                        list(config.CORE_DOMAINS), progress=self._progress
                    ),
                    timeout=CORE_WARMUP_TIMEOUT,
                ),
            )
        self.bus.put(("proxy_state", ("running", self.ports, self.uid)))
        if not self._stop_requested:
            self.resolver.start_auto_refresh()
            self._spawn(self._warm_rest())
        await self._stop_event.wait()
        await self._cleanup()
    async def _check_dns(self) -> None:
        if self.resolver is None:
            return
        try:
            results: list[tuple[str, bool]] = []
            check = getattr(self.resolver.dns, "check_servers", None)
            if check is not None:
                try:
                    results = await asyncio.wait_for(check(), timeout=14.0)
                except Exception:
                    results = []
            if results:
                failed = [name for name, ok in results if not ok]
                if any(ok for _name, ok in results):
                    if failed:
                        self._log(
                            f"DNS 可用性检查通过；不可用来源：{', '.join(failed)}",
                            level="Warn",
                        )
                    else:
                        self._log("DNS 可用性检查全部通过", level="Debug")
                else:
                    self._log(
                        "全部 DNS 来源检查未通过，仍继续启动并按候选地址兜底",
                        level="Warn",
                    )
                    self.bus.put(("notice", ("dns_warning", "", self.uid)))
                return
            try:
                ok = await asyncio.wait_for(self.resolver.check("github.com"), 6.0)
            except Exception:
                ok = False
            if ok:
                self._log("DNS 可用性检查通过", level="Debug")
            else:
                self._log(
                    "DNS 可用性检查未通过，仍继续启动并按候选地址兜底", level="Warn"
                )
                self.bus.put(("notice", ("dns_warning", "", self.uid)))
        except Exception as exc:
            logfile.debug(f"DNS 可用性检查出错：{exc!r}", category="GHX")
    def _resolve_mode(self) -> str:
        preference = str(config.MODE or "auto").lower()
        can_hosts = syscfg.can_write_hosts()
        if preference == "hosts":
            if can_hosts:
                return "hosts"
            self.bus.put(("notice", ("mode_fallback", "当前账号没有写入 hosts 的权限", self.uid)))
            return "pac"
        if preference == "dns":
            if can_hosts:
                return "dns"
            self.bus.put(
                ("notice", ("mode_fallback", "当前账号没有修改系统 DNS 的权限", self.uid))
            )
            return "pac"
        if preference in ("pac", "proxy", "system"):
            return preference
        return "hosts" if can_hosts else "pac"
    async def _start_dns_intercept(self) -> None:
        snapshot = await asyncio.to_thread(syscfg.dns_snapshot)
        if not snapshot:
            self._log("读不到网卡 DNS，DNS 拦截不可用，改用 PAC", level="Warn")
            self.bus.put(
                ("notice", ("dns_fallback", "读取当前网卡 DNS 失败（需要管理员权限）", self.uid))
            )
            self.mode = "pac"
            await self.server.proxy_only()
            self.ports = dict(self.server.ports)
            return
        upstreams = [ip for item in snapshot for ip in item.get("servers") or []]
        self.dns_server = dnsserver.DnsInterceptor(
            self.domain_set,
            upstreams=upstreams,
            log=lambda message, level="Info", **_: self._log(message, level, "DNS"),
        )
        if not await self.dns_server.start():
            reason = self.dns_server.last_error or "53 端口不可用"
            await self.dns_server.stop()
            self.dns_server = None
            self.bus.put(("notice", ("dns_fallback", reason, self.uid)))
            self.mode = "pac"
            await self.server.proxy_only()
            self.ports = dict(self.server.ports)
            return
        self._dns_snapshot = snapshot
        quietly("保存状态文件", syscfg.save_state, self._state_payload())
        if not await asyncio.to_thread(syscfg.dns_apply, snapshot):
            await self.dns_server.stop()
            self.dns_server = None
            self._dns_snapshot = None
            self.bus.put(("notice", ("dns_fallback", "写入网卡 DNS 失败", self.uid)))
            self._log("网卡 DNS 写入失败，改用 PAC", level="Warn")
            self.mode = "pac"
            await self.server.proxy_only()
            self.ports = dict(self.server.ports)
            return
        self._log("系统 DNS 已指向本机（备用 223.5.5.5 / 2400:3200::1）", category="Syscfg")
    async def _start_server(self) -> dict[str, int]:
        if self.mode not in ("hosts", "dns"):
            return await self.server.start(proxy_only=True)
        extra = tuple(self.projects.ports())
        try:
            ports = await self.server.start(strict=True, extra_ports=extra)
        except PortBusy as exc:
            logfile.write(f"{exc}；改用 PAC 模式", level="Warn", category="Server")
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
        if self.resolver is None or upstream_proxy() is not None:
            return
        hosts = self.projects.hosts()
        rest = [host for host in hosts if host not in config.CORE_DOMAINS]
        await aquietly("预热其余域名", self.resolver.test_speed, rest)
        if self.server is not None:
            await aquietly("预连接常用服务", self.server.prefetch, list(config.CORE_DOMAINS)[:4])
    def _progress(self, done: int, total: int) -> None:
        self.bus.put(("warmup", (done, total, self.uid)))
    def _log(self, message: str, level: str = "Info", category: str = "GHX") -> None:
        logfile.write(message, level=level, category=category)
    def _state_payload(self) -> dict:
        return {
            "mode": self.mode,
            "ports": dict(self.ports),
            "override": self._override,
            "pac": self._pac_snapshot,
            "dns": self._dns_snapshot,
            "git_proxy": self._git_proxy,
            "sslverify": self._sslverify,
            "sslverify_changed": self._sslverify_changed,
        }
    def _take_over(self) -> None:
        self._override = None
        self._pac_snapshot = None
        self._git_proxy = None
        if self.mode == "hosts":
            self._take_over_hosts()
        elif self.mode == "dns":
            self._take_over_dns()
        if self.mode == "pac":
            self._take_over_pac()
        if self.mode == "system":
            self._take_over_system()
        if self.mode == "proxy":
            self._take_over_proxy()
        logfile.write(f"接管完成：{self.mode}", category="GHX")
        self.bus.put(("mode", (self.mode, self.uid)))
    def _take_over_hosts(self) -> None:
        self._override = syscfg.proxy_override_get()
        syscfg.save_state(self._state_payload())
        if not syscfg.proxy_override_add(list(self.domain_set.patterns)):
            logfile.write("写进系统代理例外失败，hosts 模式继续")
        try:
            syscfg.apply_hosts(tuple(self.projects.hosts()), self.domain_set)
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
    def _take_over_dns(self) -> None:
        if syscfg.git_available():
            self._sslverify = syscfg.git_sslverify()
            self._sslverify_changed = True
            quietly("保存状态文件", syscfg.save_state, self._state_payload())
            syscfg.set_git_sslverify("false")
        logfile.write("DNS 拦截接管完成", category="GHX")
    def _take_over_pac(self) -> None:
        self._pac_snapshot = syscfg.proxy_snapshot()
        if self._override is not None:
            syscfg.proxy_override_set(self._override)
            self._override = None
        if syscfg.git_available():
            self._git_proxy = syscfg.git_proxy_snapshot()
        syscfg.save_state(self._state_payload())
        pac_url = f"http://127.0.0.1:{self.ports['proxy']}{config.PAC_PATH}"
        if not syscfg.enable_pac(pac_url):
            logfile.write("系统代理写入失败，PAC 未生效", level="Warn", category="Syscfg")
        if self._git_proxy is not None:
            syscfg.git_proxy_apply(self.ports["proxy"])
    def _take_over_system(self) -> None:
        self._pac_snapshot = syscfg.proxy_snapshot()
        if syscfg.git_available():
            self._git_proxy = syscfg.git_proxy_snapshot()
        quietly("保存状态文件", syscfg.save_state, self._state_payload())
        port = self.ports.get("proxy", config.PROXY_PORT_BASE)
        if syscfg.enable_system_proxy(port):
            logfile.write(f"系统代理已指向 127.0.0.1:{port}", category="Syscfg")
        else:
            logfile.write("系统代理写入失败", level="Warn", category="Syscfg")
            self.bus.put(("notice", ("system_proxy_failed", "", self.uid)))
        if self._git_proxy is not None:
            syscfg.git_proxy_apply(port)
    def _take_over_proxy(self) -> None:
        port = self.ports.get("proxy", config.PROXY_PORT_BASE)
        logfile.write(
            f"仅正向代理模式：127.0.0.1:{port}，未修改系统设置", category="GHX"
        )
        self.bus.put(("notice", ("proxy_hint", str(port), self.uid)))
    def _restore(self) -> None:
        dns_failed = False
        if self._dns_snapshot:
            restored = quietly("还原网卡 DNS", syscfg.dns_restore, self._dns_snapshot)
            if not restored:
                dns_failed = True
                logfile.write(
                    "系统 DNS 未能还原，保留状态文件供下次启动重试", level="Warn", category="Syscfg"
                )
                self.bus.put(("notice", ("dns_restore_failed", "", self.uid)))
            self._dns_snapshot = None
        quietly("还原 hosts", syscfg.restore_hosts)
        if self._override is not None:
            quietly("还原系统代理例外", syscfg.proxy_override_set, self._override)
            self._override = None
        if self._pac_snapshot:
            quietly("还原系统代理与 PAC", syscfg.restore_auto_config, self._pac_snapshot)
            self._pac_snapshot = None
        if self._git_proxy:
            quietly("还原 git 代理配置", syscfg.git_proxy_restore, self._git_proxy)
            self._git_proxy = None
        if self._sslverify_changed and syscfg.git_available():
            quietly("还原 git 证书校验", syscfg.set_git_sslverify, self._sslverify)
            self._sslverify_changed = False
        if not dns_failed:
            quietly("清理状态文件", syscfg.clear_state)
        logfile.write("已还原系统设置", category="Syscfg")
    async def _cleanup(self) -> None:
        logfile.write("停止加速", category="GHX")
        if self.resolver is not None:
            quietly("停止域名优选", self.resolver.shutdown)
        await aquietly("还原系统设置", asyncio.to_thread(self._restore))
        if self.dns_server is not None:
            await aquietly("停止 DNS 拦截", self.dns_server.stop())
            self.dns_server = None
        if self.server is not None:
            await aquietly("停止本机服务", self.server.stop())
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
    def status_rows(self) -> list[dict] | None:
        if self.resolver is None or self._stopped:
            return None
        try:
            return self.resolver.snapshot()
        except Exception as exc:
            logfile.debug(f"读取运行状态失败：{exc!r}", category="GHX")
            return None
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
    dns = state.get("dns")
    restored = True
    if isinstance(dns, list) and dns and not syscfg.dns_restore(dns):
        restored = False
    git_proxy = state.get("git_proxy")
    if isinstance(git_proxy, dict) and git_proxy:
        syscfg.git_proxy_restore(git_proxy)
    if state.get("sslverify_changed") and syscfg.git_available():
        syscfg.set_git_sslverify(state.get("sslverify"))
    syscfg.restore_hosts()
    if restored:
        syscfg.clear_state()
    return True
