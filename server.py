from __future__ import annotations
import asyncio
import base64
import contextlib
import ipaddress
import random
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit
import certs as certmod
import config
from certs import CertService
from resolver import DomainResolver
from tlsio import Conn, NotTlsError, PeerClosedError, TlsStream, parse_client_hello
CRLF = b"\r\n"
HEAD_END = CRLF + CRLF
HOP_HEADERS = frozenset(
    (
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
    )
)
MAX_HELLO = 64 * 1024
IDEMPOTENT_METHODS = frozenset(("GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"))
SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS", "TRACE"))
MAX_CONNECT_TRIES = 8
REASONS = {
    200: "OK",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    403: "Forbidden",
    404: "Not Found",
    502: "Bad Gateway",
    503: "Service Unavailable",
}
async def _in_thread(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(None, lambda: fn(*args))
def _header_index(headers: list[tuple[str, str]]) -> dict[str, str]:
    index: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        if key not in index:
            index[key] = value
    return index
class ProxyError(Exception):
    def __init__(self, status: int, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable
class BadUpstreamResponse(ConnectionError):
    pass
class PortBusy(RuntimeError):
    def __init__(self, port: int) -> None:
        super().__init__(
            f"端口 {port} 已被占用，浏览器只会连到这个端口，请先腾出它再启动"
        )
        self.port = port
@dataclass
class FlowStats:
    requests: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    retries: int = 0
    failures: int = 0
    pool_hits: int = 0
    hedges: int = 0
class UpstreamPool:
    def __init__(self) -> None:
        self._idle: dict[tuple[str, int], list[tuple[float, Conn]]] = {}
    @staticmethod
    def _expired(conn: Conn) -> bool:
        limit = max(0, int(config.POOL_MAX_REQUESTS or 0))
        if limit and int(getattr(conn, "uses", 0) or 0) >= limit:
            return True
        age = max(0.0, float(config.POOL_MAX_AGE or 0.0))
        created = float(getattr(conn, "created", 0.0) or 0.0)
        if age and created and time.monotonic() - created > age:
            return True
        return False
    def count(self, key: tuple[str, int]) -> int:
        items = self._idle.get(key)
        return len(items) if items else 0
    def take(self, key: tuple[str, int]) -> Conn | None:
        items = self._idle.get(key)
        if not items:
            return None
        now = time.monotonic()
        while items:
            stamp, conn = items.pop()
            if (
                now - stamp > config.POOL_TTL
                or conn.closed
                or conn._buf
                or self._expired(conn)
            ):
                conn.abort()
                continue
            conn.pooled = True
            return conn
        self._idle.pop(key, None)
        return None
    def release(self, key: tuple[str, int], conn: Conn) -> None:
        if (
            not config.POOL
            or conn.tls is None
            or conn.closed
            or conn._buf
            or conn.buffered
            or self._expired(conn)
        ):
            conn.abort()
            return
        now = time.monotonic()
        items = self._idle.setdefault(key, [])
        items[:] = [
            (stamp, item)
            for stamp, item in items
            if now - stamp <= config.POOL_TTL and not item.closed
        ]
        items.append((now, conn))
        while len(items) > max(1, int(config.POOL_PER_HOST)):
            _stamp, old = items.pop(0)
            old.abort()
        self._trim()
    def _trim(self) -> None:
        total = sum(len(items) for items in self._idle.values())
        limit = max(1, int(config.POOL_TOTAL))
        if total <= limit:
            return
        flat = sorted(
            (
                (stamp, key, conn)
                for key, items in self._idle.items()
                for stamp, conn in items
            ),
            key=lambda item: item[0],
        )
        for _stamp, key, conn in flat[: total - limit]:
            items = self._idle.get(key)
            if not items:
                continue
            for index, (_when, item) in enumerate(items):
                if item is conn:
                    items.pop(index)
                    conn.abort()
                    break
            if not items:
                self._idle.pop(key, None)
    def drop_key(self, key: tuple[str, int]) -> None:
        items = self._idle.pop(key, None)
        if not items:
            return
        for _stamp, conn in items:
            conn.abort()
    def clear(self) -> None:
        for items in self._idle.values():
            for _stamp, conn in items:
                conn.abort()
        self._idle.clear()
class RelayState:
    __slots__ = (
        "started",
        "body_read",
        "body_started",
        "captured",
        "capture_ok",
        "phase",
    )
    def __init__(self) -> None:
        self.started = False
        self.body_read = 0
        self.body_started = False
        self.captured: bytearray | None = None
        self.capture_ok = False
        self.phase = "connecting"
class _HeadersMixin:
    __slots__ = ()
    headers: list[tuple[str, str]]
    _index: dict[str, str] | None
    def header(self, name: str) -> str:
        if self._index is None:
            self._index = _header_index(self.headers)
        return self._index.get(name.lower(), "")
    def has(self, name: str, needle: str) -> bool:
        return needle.lower() in self.header(name).lower()
    @property
    def keep_alive(self) -> bool:
        connection = self.header("connection").lower()
        if self.version.upper() == "HTTP/1.0":
            return "keep-alive" in connection
        return "close" not in connection
class Request(_HeadersMixin):
    __slots__ = ("method", "target", "version", "headers", "scheme", "host", "port", "path", "_index")
    def __init__(self) -> None:
        self.method = "GET"
        self.target = "/"
        self.version = "HTTP/1.1"
        self.headers: list[tuple[str, str]] = []
        self.scheme = "https"
        self.host = ""
        self.port = 0
        self.path = "/"
        self._index: dict[str, str] | None = None
    @property
    def upgrade(self) -> bool:
        return bool(self.header("upgrade"))
    @property
    def body_framing(self) -> tuple[str, int]:
        if "chunked" in self.header("transfer-encoding").lower():
            return "chunked", 0
        length = self.header("content-length")
        if length.isdigit():
            return "length", int(length)
        return "none", 0
    @classmethod
    def parse(cls, head: bytes, default_scheme: str = "https", default_port: int = 443) -> "Request":
        text = head.decode("latin-1")
        lines = text.split("\r\n")
        request = cls()
        parts = lines[0].split(" ")
        if len(parts) < 2:
            raise ProxyError(400, "请求行格式错误")
        request.method = parts[0].upper()
        request.target = parts[1]
        if len(parts) > 2:
            request.version = parts[2]
        for line in lines[1:]:
            if not line:
                continue
            name, _, value = line.partition(":")
            request.headers.append((name.strip(), value.strip()))
        lengths = {
            value.strip()
            for name, value in request.headers
            if name.lower() == "content-length"
        }
        if len(lengths) > 1:
            raise ProxyError(400, "Content-Length 冲突")
        target = request.target
        if target.lower().startswith(("http://", "https://")):
            parsed = urlsplit(target)
            request.scheme = parsed.scheme or default_scheme
            request.host = (parsed.hostname or "").lower()
            request.port = parsed.port or (443 if request.scheme == "https" else 80)
            request.path = parsed.path or "/"
            if parsed.query:
                request.path = f"{request.path}?{parsed.query}"
        else:
            request.scheme = default_scheme
            host_header = request.header("host")
            if host_header.startswith("["):
                host, _, rest = host_header[1:].partition("]")
                port_text = rest.lstrip(":")
                request.host = host.lower()
                request.port = int(port_text) if port_text.isdigit() else default_port
            else:
                host, sep, port_text = host_header.rpartition(":")
                if sep and port_text.isdigit():
                    request.host = host.lower()
                    request.port = int(port_text)
                else:
                    request.host = host_header.lower()
                    request.port = default_port
            request.path = target
        request.host = request.host.strip("[]").rstrip(".")
        request._index = _header_index(request.headers)
        return request
    def build(self, keep_alive: bool) -> bytes:
        upgrading = self.upgrade
        chunked = self.body_framing[0] == "chunked"
        out = [f"{self.method} {self.path} {self.version}"]
        for name, value in self.headers:
            lower = name.lower()
            if lower == "connection":
                continue
            if lower == "upgrade":
                if not upgrading:
                    continue
            elif lower in HOP_HEADERS:
                continue
            if chunked and lower == "content-length":
                continue
            out.append(f"{name}: {value}")
        if upgrading:
            out.append("Connection: Upgrade")
        else:
            out.append("Connection: keep-alive" if keep_alive else "Connection: close")
        return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")
class Response(_HeadersMixin):
    __slots__ = ("status", "version", "headers", "reason", "_index")
    def __init__(self) -> None:
        self.status = 0
        self.version = "HTTP/1.1"
        self.headers: list[tuple[str, str]] = []
        self.reason = ""
        self._index: dict[str, str] | None = None
    @property
    def body_framing(self) -> str:
        if "chunked" in self.header("transfer-encoding").lower():
            return "chunked"
        if self.header("content-length").isdigit():
            return "length"
        return "eof"
    @property
    def length(self) -> int:
        value = self.header("content-length")
        return int(value) if value.isdigit() else 0
    @classmethod
    def parse(cls, head: bytes) -> "Response":
        text = head.decode("latin-1")
        lines = text.split("\r\n")
        response = cls()
        parts = lines[0].split(" ", 2)
        if len(parts) < 2:
            raise ProxyError(502, "上游响应格式错误")
        response.version = parts[0]
        try:
            response.status = int(parts[1])
        except ValueError as exc:
            raise ProxyError(502, "上游响应状态异常") from exc
        if len(parts) > 2:
            response.reason = parts[2]
        for line in lines[1:]:
            if not line:
                continue
            name, _, value = line.partition(":")
            response.headers.append((name.strip(), value.strip()))
        response._index = _header_index(response.headers)
        return response
    def build(self, keep_alive: bool) -> bytes:
        out = [f"{self.version} {self.status} {self.reason}".rstrip()]
        for name, value in self.headers:
            if name.lower() in HOP_HEADERS:
                continue
            out.append(f"{name}: {value}")
        out.append("Connection: keep-alive" if keep_alive else "Connection: close")
        return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")
def _error_response(status: int, message: str) -> bytes:
    body = f"ghx: {message}\n".encode("utf-8")
    reason = {
        400: "Bad Request",
        403: "Forbidden",
        502: "Bad Gateway",
        504: "Gateway Timeout",
        431: "Request Header Fields Too Large",
    }.get(status, "Error")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin-1")
    return head + body
@dataclass(frozen=True)
class _UpstreamProxy:
    scheme: str
    host: str
    port: int
    user: str = ""
    password: str = ""
    @property
    def socks(self) -> bool:
        return self.scheme.startswith("socks")
def upstream_proxy() -> _UpstreamProxy | None:
    raw = str(config.UPSTREAM_PROXY or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    scheme = (parts.scheme or "http").lower()
    if scheme not in ("http", "https", "socks5", "socks5h", "socks4"):
        return None
    default_port = 1080 if scheme.startswith("socks") else 8080
    return _UpstreamProxy(
        scheme=scheme,
        host=parts.hostname,
        port=parts.port or default_port,
        user=unquote(parts.username or ""),
        password=unquote(parts.password or ""),
    )
async def _proxy_http_connect(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    port: int,
    proxy: _UpstreamProxy,
    timeout: float,
) -> None:
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    auth = ""
    if proxy.user or proxy.password:
        token = base64.b64encode(f"{proxy.user}:{proxy.password}".encode()).decode()
        auth = f"Proxy-Authorization: Basic {token}\r\n"
    request = (
        f"CONNECT {target} HTTP/1.1\r\n"
        f"Host: {target}\r\n"
        f"{auth}"
        "\r\n"
    ).encode("latin-1")
    writer.write(request)
    await asyncio.wait_for(writer.drain(), timeout)
    line = await asyncio.wait_for(reader.readuntil(CRLF), timeout)
    parts = line.decode("latin-1").strip().split(" ", 2)
    if len(parts) < 2 or parts[1] != "200":
        raise ProxyError(502, f"上游代理拒绝连接：{line.decode('latin-1').strip()}")
    while True:
        line = await asyncio.wait_for(reader.readuntil(CRLF), timeout)
        if line == CRLF:
            return
async def _proxy_socks5(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    port: int,
    proxy: _UpstreamProxy,
    timeout: float,
) -> None:
    methods = b"\x00\x02" if proxy.user else b"\x00"
    writer.write(bytes((0x05, len(methods))) + methods)
    await asyncio.wait_for(writer.drain(), timeout)
    reply = await asyncio.wait_for(reader.readexactly(2), timeout)
    if reply[0] != 0x05 or reply[1] not in methods:
        raise ProxyError(502, "上游 SOCKS5 代理不接受认证方式")
    method = reply[1]
    if method == 0x02:
        user = proxy.user.encode()
        password = proxy.password.encode()
        if len(user) > 255 or len(password) > 255:
            raise ProxyError(502, "SOCKS5 用户名或密码过长")
        writer.write(bytes((0x01, len(user))) + user + bytes((len(password),)) + password)
        await asyncio.wait_for(writer.drain(), timeout)
        status = await asyncio.wait_for(reader.readexactly(2), timeout)
        if status[1] != 0x00:
            raise ProxyError(502, "上游 SOCKS5 代理认证失败")
    try:
        encoded_host = host.encode("idna")
    except UnicodeError as exc:
        raise ProxyError(502, "SOCKS5 目标域名无效") from exc
    address = encoded_host if not _is_ip_literal(host) else b""
    if address:
        request = bytes((0x05, 0x01, 0x00, 0x03, len(address))) + address
    else:
        packed = ipaddress.ip_address(host)
        family = 0x01 if packed.version == 4 else 0x04
        request = bytes((0x05, 0x01, 0x00, family)) + packed.packed
    writer.write(request + port.to_bytes(2, "big"))
    await asyncio.wait_for(writer.drain(), timeout)
    head = await asyncio.wait_for(reader.readexactly(4), timeout)
    if head[0] != 0x05 or head[1] != 0x00:
        raise ProxyError(502, f"上游 SOCKS5 代理连接失败（{head[1]}）")
    if head[3] == 0x01:
        left = 4 + 2
    elif head[3] == 0x04:
        left = 16 + 2
    elif head[3] == 0x03:
        size = await asyncio.wait_for(reader.readexactly(1), timeout)
        left = size[0] + 2
    else:
        raise ProxyError(502, "上游 SOCKS5 代理应答异常")
    await asyncio.wait_for(reader.readexactly(left), timeout)
async def _proxy_socks4(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    host: str,
    port: int,
    proxy: _UpstreamProxy,
    timeout: float,
) -> None:
    suffix = b""
    try:
        packed = ipaddress.ip_address(host)
    except ValueError:
        try:
            name = host.encode("idna")
        except UnicodeError as exc:
            raise ProxyError(502, "SOCKS4 目标域名无效") from exc
        if not name or len(name) > 255:
            raise ProxyError(502, "SOCKS4 目标域名过长")
        ip_bytes = b"\x00\x00\x00\x01"
        suffix = name + b"\x00"
    else:
        if packed.version != 4:
            raise ProxyError(502, "SOCKS4 只支持 IPv4 目标")
        ip_bytes = packed.packed
    user = proxy.user.encode()
    request = (
        bytes((0x04, 0x01))
        + port.to_bytes(2, "big")
        + ip_bytes
        + user
        + b"\x00"
        + suffix
    )
    writer.write(request)
    await asyncio.wait_for(writer.drain(), timeout)
    reply = await asyncio.wait_for(reader.readexactly(8), timeout)
    if reply[1] != 0x5A:
        raise ProxyError(502, f"上游 SOCKS4 代理连接失败（{reply[1]}）")
def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True
class GhxServer:
    def __init__(
        self,
        resolver: DomainResolver,
        certs: CertService,
        domain_set: config.DomainSet,
        *,
        host: str = "127.0.0.1",
        proxy_host: str | None = None,
        log=None,
    ) -> None:
        self.resolver = resolver
        self.certs = certs
        self.domain_set = domain_set
        self.host = host
        self.proxy_host = proxy_host or host
        self.stats = FlowStats()
        self.pool = UpstreamPool()
        self.allow_passthrough = False
        self._log = log or (lambda _msg, **_kw: None)
        self._servers: list[tuple[str, asyncio.AbstractServer]] = []
        self._conns: set[Conn] = set()
        self._closing = False
        self.ports: dict[str, int] = {}
        self.skipped: list[str] = []
        self.gap_watch = False
        self.known_hosts: frozenset[str] = frozenset()
        self.on_hosts_gap = None
        self._gap_reported: set[str] = set()
        self._kick_stamps: dict[str, float] = {}
    def _report_gap(self, host: str) -> None:
        if not self.gap_watch or not host:
            return
        host = host.lower().rstrip(".")
        if not host or host in self._gap_reported or host in self.known_hosts:
            return
        if not self.domain_set.match(host):
            return
        if len(self._gap_reported) >= 16:
            return
        self._gap_reported.add(host)
        self._log(
            f"{host} 不在 hosts 名单里，按原样直连（hosts 模式覆盖不了通配域名）",
            level="Debug",
            category="Server",
        )
        if self.on_hosts_gap is not None:
            self.on_hosts_gap(host)
    def _pick_proxy_port(self, used: set[int]) -> int:
        fixed = int(config.PROXY_PORT or 0)
        if fixed and fixed not in used and config.can_bind(fixed):
            return fixed
        if fixed:
            self._log(f"代理端口 {fixed} 不可用，改用自动挑选", level="Warn")
        return config.pick_port(config.PROXY_PORT_BASE, used)
    async def start(
        self,
        *,
        strict: bool = True,
        proxy_only: bool = False,
        extra_ports: tuple[int, ...] = (),
    ) -> dict[str, int]:
        used: set[int] = set()
        self.skipped = []
        if proxy_only:
            proxy_port = self._pick_proxy_port(used)
            self.ports = {"proxy": proxy_port}
            await self._add("proxy", proxy_port, self._handle_proxy, host=self.proxy_host)
            return dict(self.ports)
        https_port = config.pick_port(config.HTTPS_PORT_BASE, used)
        if strict and https_port != config.HTTPS_PORT_BASE:
            raise PortBusy(config.HTTPS_PORT_BASE)
        used.add(https_port)
        proxy_port = self._pick_proxy_port(used)
        used.add(proxy_port)
        self.ports = {"https": https_port}
        await self._add("https", https_port, self._handle_https)
        for role, port, handler in (
            ("http", config.HTTP_PORT_BASE, self._handle_http),
            ("git", config.GIT_PORT_BASE, self._handle_git),
            ("ssh", config.SSH_PORT_BASE, self._handle_ssh),
        ):
            if port in used or not config.can_bind(port):
                self.skipped.append(role)
                self._log(f"{role} 端口 {port} 不可用，跳过：该协议不再经本工具", level="Warn")
                continue
            used.add(port)
            self.ports[role] = port
            await self._add(role, port, handler)
        for port in extra_ports:
            if not port or port in used:
                continue
            if not config.can_bind(port):
                self.skipped.append(f"port:{port}")
                self._log(f"项目端口 {port} 不可用，跳过", level="Warn")
                continue
            used.add(port)
            role = f"port:{port}"
            self.ports[role] = port
            await self._add(role, port, self._handle_https)
        self.ports["proxy"] = proxy_port
        await self._add("proxy", proxy_port, self._handle_proxy, host=self.proxy_host)
        return dict(self.ports)
    async def proxy_only(self) -> None:
        kept: list[tuple[str, asyncio.AbstractServer]] = []
        dropped: list[asyncio.AbstractServer] = []
        for role, server in self._servers:
            if role == "proxy":
                kept.append((role, server))
            else:
                dropped.append(server)
        if not dropped:
            return
        self._servers = kept
        proxy_port = self.ports.get("proxy")
        self.ports = {"proxy": proxy_port} if proxy_port else {}
        for server in dropped:
            with contextlib.suppress(Exception):
                server.close()
        for server in dropped:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), timeout=3.0)
        self._log("已释放接管端口，只保留正向代理", level="Warn")
    async def _add(self, role: str, port: int, handler, *, host: str | None = None) -> None:
        self._servers.append((role, await self._listen(port, handler, host=host)))
    async def _listen(self, port: int, handler, *, host: str | None = None) -> asyncio.AbstractServer:
        return await asyncio.start_server(
            handler,
            host=host or self.host,
            port=port,
            limit=config.MAX_HEADER,
            reuse_address=True,
            backlog=256,
        )
    async def stop(self) -> None:
        self._closing = True
        for _role, server in self._servers:
            with contextlib.suppress(Exception):
                server.close()
        for conn in list(self._conns):
            conn.abort()
        self._conns.clear()
        with contextlib.suppress(Exception):
            self.pool.clear()
        for _role, server in self._servers:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), timeout=3.0)
        self._servers.clear()
    async def prefetch(self, hosts: list[str], *, count: int = 1) -> None:
        if not config.POOL or not config.PREFETCH:
            return
        gate = asyncio.Semaphore(2)
        async def one(host: str) -> None:
            key = (host, 443)
            if self.pool.count(key) >= count or self._closing:
                return
            best = getattr(self.resolver, "best_ips", None)
            if best is not None and not best(host, 1):
                return
            async with gate:
                try:
                    conn = await self._open_stream(host, 443, tls=True)
                except (ProxyError, OSError, asyncio.TimeoutError):
                    return
                if self._closing or conn.closed:
                    conn.abort()
                    return
                self.pool.release(key, conn)
                self._log(f"预连接 {host}", level="Debug")
        await asyncio.gather(*(one(host) for host in hosts), return_exceptions=True)
    def _track(self, conn: Conn) -> Conn:
        self._conns.add(conn)
        return conn
    def _prepare_tls(self, sni: str) -> None:
        prepare = getattr(self.certs, "prepare_soon", None)
        if prepare is not None:
            prepare(sni)
    def _cached_context(self, sni: str):
        getter = getattr(self.certs, "cached_context", None)
        return getter(sni) if getter is not None else None
    def _coverable(self, sni: str) -> bool:
        check = getattr(self.certs, "covered_by_fallback", None)
        return True if check is None else bool(check(sni))
    async def _handle_https(self, reader, writer) -> None:
        conn: Conn | None = None
        try:
            buf = b""
            sni = ""
            loop = asyncio.get_running_loop()
            deadline = loop.time() + config.HEAD_TIMEOUT
            while True:
                left = deadline - loop.time()
                if left <= 0:
                    return
                chunk = await asyncio.wait_for(reader.read(4096), left)
                if not chunk:
                    return
                buf += chunk
                try:
                    complete, sni = parse_client_hello(buf)
                except NotTlsError:
                    conn = self._track(Conn(reader, writer))
                    conn.feed(buf)
                    await self._reverse_http(conn, default_scheme="http", default_port=80)
                    return
                if complete:
                    break
                if len(buf) >= MAX_HELLO:
                    return
            self._report_gap(sni)
            if not getattr(self.certs, "server_ready", lambda: True)():
                await _in_thread(self.certs.server_context)
            if self._cached_context(sni) is None and not self._coverable(sni):
                await _in_thread(self.certs.prepare, sni)
            else:
                self._prepare_tls(sni)
            tls = TlsStream(
                reader, writer, self.certs.server_context(), server_side=True, initial=buf
            )
            await tls.handshake()
            conn = self._track(Conn(reader, writer, tls))
            conn.host = sni
            await self._reverse_http(conn, default_scheme="https", default_port=443)
        except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
            pass
        except Exception as exc:
            self._log(f"https 连接异常：{exc}", level="Debug")
        finally:
            if conn is not None:
                await conn.close()
                self._conns.discard(conn)
            else:
                with contextlib.suppress(Exception):
                    writer.close()
    async def _handle_http(self, reader, writer) -> None:
        conn = self._track(Conn(reader, writer))
        try:
            await self._reverse_http(conn, default_scheme="http", default_port=80)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        except Exception as exc:
            self._log(f"http 连接异常：{exc}", level="Debug")
        finally:
            await conn.close()
            self._conns.discard(conn)
    async def _handle_proxy(self, reader, writer) -> None:
        conn = self._track(Conn(reader, writer))
        try:
            head = await conn.read_until(HEAD_END, config.MAX_HEADER, config.HEAD_TIMEOUT)
            if not head.endswith(HEAD_END):
                return
            first = head.split(CRLF, 1)[0].decode("latin-1", "replace")
            parts = first.split(" ")
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                host, port = _split_authority(target, 443)
                await self._tunnel(conn, host, port)
                return
            if _is_pac_request(target):
                await self._serve_pac(conn)
                return
            await self._reverse_http(
                conn, default_scheme="http", default_port=80, first_head=head
            )
        except ValueError:
            with contextlib.suppress(Exception):
                await conn.write(_error_response(431, "请求头过长"))
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        except Exception as exc:
            self._log(f"代理连接异常：{exc}", level="Debug")
        finally:
            await conn.close()
            self._conns.discard(conn)
    async def _handle_git(self, reader, writer) -> None:
        await self._raw_reverse(reader, writer, "github.com", 9418)
    async def _handle_ssh(self, reader, writer) -> None:
        client = self._track(Conn(reader, writer))
        upstream: Conn | None = None
        try:
            upstream = await self._open_ssh()
            if upstream is None:
                return
            self._track(upstream)
            await self._pump(client, upstream)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            await client.close()
            self._conns.discard(client)
            if upstream is not None:
                await upstream.close()
                self._conns.discard(upstream)
    async def _open_ssh(self) -> Conn | None:
        targets: list[tuple[str, int]] = [("github.com", 22)]
        if config.SSH_FALLBACK and self.domain_set.match("ssh.github.com"):
            targets.append(("ssh.github.com", 443))
        async def attempt(host: str, port: int) -> Conn:
            conn = await self._open_stream(host, port, tls=False)
            ok = False
            try:
                ok = await self._ssh_ready(conn)
            finally:
                if not ok:
                    with contextlib.suppress(Exception):
                        await conn.close()
            if not ok:
                raise ProxyError(502, f"{host}:{port} 没有 SSH 应答")
            conn.host, conn.port = host, port
            return conn
        pending: dict[asyncio.Task, tuple[str, int]] = {}
        async def delayed(host: str, port: int) -> Conn:
            await asyncio.sleep(config.SSH_HEDGE_DELAY)
            return await attempt(host, port)
        pending[asyncio.create_task(attempt(*targets[0]))] = targets[0]
        for host, port in targets[1:]:
            pending[asyncio.create_task(delayed(host, port))] = (host, port)
        try:
            while pending:
                done, still = await asyncio.wait(
                    set(pending), return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    pending.pop(task, None)
                    if task.cancelled() or task.exception() is not None:
                        continue
                    winner = task.result()
                    for other in pending:
                        other.cancel()
                    leftovers = await asyncio.gather(
                        *pending, return_exceptions=True
                    )
                    for leftover in leftovers:
                        if isinstance(leftover, Conn):
                            with contextlib.suppress(Exception):
                                await leftover.close()
                    for other in done:
                        if other is task or other.cancelled():
                            continue
                        if other.exception() is None:
                            extra = other.result()
                            with contextlib.suppress(Exception):
                                await extra.close()
                    self._log(f"SSH 线路：{winner.host}:{winner.port}", level="Debug")
                    return winner
                pending = {task: pending[task] for task in still}
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        return None
    @staticmethod
    async def _ssh_ready(conn: Conn) -> bool:
        try:
            chunk = await conn.read_some(512, 5.0)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            return False
        if not chunk:
            return False
        conn.feed(chunk)
        if chunk.startswith(b"SSH-"):
            return True
        return not chunk.startswith((b"HTTP/", b"<!DOCTYPE", b"<html"))
    async def _reverse_http(
        self,
        client: Conn,
        *,
        default_scheme: str,
        default_port: int,
        first_head: bytes = b"",
    ) -> None:
        upstream: Conn | None = None
        upstream_key: tuple[str, str, int] | None = None
        head = first_head
        try:
            while not self._closing:
                if not head:
                    try:
                        head = await client.read_until(
                            HEAD_END, config.MAX_HEADER, config.CLIENT_IDLE_TIMEOUT
                        )
                    except ValueError:
                        await client.write(_error_response(431, "请求头过长"))
                        return
                if not head.endswith(HEAD_END):
                    return
                request = Request.parse(head, default_scheme, default_port)
                head = b""
                if request.host and _is_pac_request(request.path) and not request.target.lower().startswith(
                    ("http://", "https://")
                ):
                    await self._serve_pac(client)
                    return
                if not request.host:
                    await client.write(_error_response(400, "缺少 Host"))
                    return
                if not self.domain_set.match(request.host) and not self.allow_passthrough:
                    await client.write(
                        _error_response(403, f"{request.host} 不在加速范围内")
                    )
                    return
                cfg = self.domain_set.config_or_default(request.host)
                self._report_gap(request.host)
                if upgrade_to_https(request, self.domain_set):
                    self._log(
                        f"{request.host} 明文请求改走 HTTPS 上游", level="Debug"
                    )
                if cfg.status:
                    await self._send_synthetic(client, request, cfg)
                    return
                self.stats.requests += 1
                key = (request.host, request.scheme, request.port)
                if upstream is not None and self.pool._expired(upstream):
                    self._release(upstream, False)
                    upstream = None
                    upstream_key = None
                budget = max(0.0, float(config.RETRY_BUDGET or 0.0))
                deadline = time.monotonic() + budget if budget > 0 else None
                keep_alive = request.keep_alive
                if request.has("expect", "100-continue"):
                    request.headers = [
                        (name, value)
                        for name, value in request.headers
                        if name.lower() != "expect"
                    ]
                    request._index = None
                    await client.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                try:
                    body = await self._prepare_body(client, request)
                except (ConnectionError, OSError, asyncio.TimeoutError):
                    return
                replayable = body is not None and request.method in IDEMPOTENT_METHODS
                persistent_download = _is_persistent_download_request(
                    request, replayable
                )
                if persistent_download:
                    deadline = None
                allow_non_idempotent = (
                    request.method in IDEMPOTENT_METHODS
                    or bool(config.RETRY_NON_IDEMPOTENT_POOL)
                )
                attempts = max(1, config.RETRY_ATTEMPTS) if allow_non_idempotent else 1
                pool_key = (request.host, request.port)
                if (
                    replayable
                    and config.POOL
                    and request.scheme == "https"
                    and self.pool.count(pool_key) > 0
                ):
                    attempts += 1
                response: Response | None = None
                body_ok = False
                pool_ready = False
                retries_left = attempts - 1
                free_left = max(0, int(config.RETRY_POOL_FREE))
                if not allow_non_idempotent:
                    free_left = 0
                retries_done = 0
                skip_pool = False
                captured_body: bytes | None = None
                while True:
                    if upstream is None or upstream_key != key:
                        if upstream is not None:
                            self._release(upstream, pool_ready)
                            upstream = None
                            upstream_key = None
                        try:
                            upstream = await self._open_upstream(
                                request.host,
                                request.scheme,
                                request.port,
                                skip_pool=skip_pool,
                            )
                        except ProxyError as exc:
                            if persistent_download:
                                if self._closing or _client_disconnected(client):
                                    return
                                open_retryable = getattr(exc, "retryable", False) or (
                                    exc.status in (502, 503, 504)
                                )
                                if open_retryable:
                                    retries_done += 1
                                    skip_pool = True
                                    self.stats.retries += 1
                                    self._kick_refresh(request.host)
                                    self._log(
                                        f"{request.host} 下载上游尚未连接成功，"
                                        f"持续换线重试（第 {retries_done} 次，"
                                        f"{str(exc)}）",
                                        level="Debug",
                                    )
                                    await self._retry_pause(
                                        retries_done, None, persistent=True
                                    )
                                    continue
                            in_budget = deadline is None or time.monotonic() < deadline
                            if getattr(exc, "retryable", False) and in_budget:
                                if free_left > 0:
                                    free_left -= 1
                                    retries_done += 1
                                    skip_pool = True
                                    self.stats.retries += 1
                                    self._kick_refresh(request.host)
                                    self._log(
                                        f"{request.host} 上游连接失败"
                                        f"（{type(exc).__name__}），换线重试"
                                        f"（第 {retries_done} 次）",
                                        level="Debug",
                                    )
                                    await self._retry_pause(retries_done, deadline)
                                    continue
                                if retries_left > 0:
                                    retries_left -= 1
                                    retries_done += 1
                                    skip_pool = True
                                    self.stats.retries += 1
                                    self._kick_refresh(request.host)
                                    self._log(
                                        f"{request.host} 上游连接失败"
                                        f"（{type(exc).__name__}），换线重试"
                                        f" {retries_done} 次"
                                        f"（剩余 {retries_left} 次）",
                                        level="Debug",
                                    )
                                    await self._retry_pause(retries_done, deadline)
                                    continue
                            with contextlib.suppress(Exception):
                                await client.write(
                                    _error_response(exc.status, str(exc))
                                )
                            return
                        upstream_key = key
                        pool_ready = False
                        self._conns.add(upstream)
                    state = RelayState()
                    try:
                        state.phase = "check_reuse"
                        dead = self._reuse_conn_failure(upstream)
                        if dead is not None:
                            raise dead
                        if self._needs_reuse_probe(upstream):
                            state.phase = "probe_reuse"
                            await self._probe_upstream_alive(
                                upstream,
                                config.UPSTREAM_REUSE_PROBE_TIMEOUT,
                                reject_data=True,
                            )
                        state.phase = "send_head"
                        payload = request.build(True)
                        self.stats.bytes_up += len(payload)
                        await upstream.write(payload)
                        if body is not None:
                            if body:
                                state.body_started = True
                                state.phase = "send_body"
                                self.stats.bytes_up += len(body)
                                await upstream.write(body)
                        elif captured_body is not None:
                            state.body_started = True
                            state.phase = "send_body"
                            self.stats.bytes_up += len(captured_body)
                            await upstream.write(captured_body)
                        else:
                            state.phase = "probe"
                            await self._probe_upstream_alive(upstream)
                            state.body_started = True
                            state.phase = "send_body"
                            await self._relay_request_body(client, upstream, request, state)
                        state.phase = "await_response"
                        remaining = self._remaining(deadline)
                        head_timeout = self._head_timeout(request, remaining)
                        hedge_ok = (
                            bool(config.HEDGE_RESPONSE)
                            and request.method in SAFE_METHODS
                            and not request.upgrade
                            and body is not None
                            and captured_body is None
                        )
                        if hedge_ok:
                            upstream, state, response, head, prefix = (
                                await self._hedge_response_head(
                                    upstream,
                                    request,
                                    state,
                                    payload,
                                    body if body is not None else b"",
                                    head_timeout,
                                )
                            )
                            upstream_key = key
                            pool_ready = False
                            response, body_ok = await self._deliver_response(
                                client, upstream, request, state, response, head, prefix
                            )
                        else:
                            response, body_ok = await self._relay_response(
                                client, upstream, request, state, head_timeout
                            )
                        upstream.uses += 1
                        upstream.last_used = time.monotonic()
                        pool_ready = bool(
                            body_ok
                            and response is not None
                            and response.status != 101
                            and response_keep_alive(response)
                            and upstream.tls is not None
                        )
                        break
                    except (ConnectionError, OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
                        peer = upstream.peer_ip
                        pooled_conn = bool(getattr(upstream, "pooled", False))
                        reused = pooled_conn or int(getattr(upstream, "uses", 0) or 0) > 0
                        self._release(upstream, False)
                        upstream = None
                        upstream_key = None
                        pool_ready = False
                        clean_close = isinstance(exc, PeerClosedError)
                        if not state.started and not (clean_close and reused):
                            self._note_failure(request.host, peer, str(exc))
                        if captured_body is None and state.capture_ok:
                            captured_body = bytes(state.captured or b"")
                        can_replay = (
                            body is not None
                            or captured_body is not None
                            or state.body_read == 0
                        )
                        replay_ok = (
                            request.method in IDEMPOTENT_METHODS
                            or (
                                bool(config.RETRY_NON_IDEMPOTENT_POOL)
                                and (body is not None or state.body_read == 0)
                            )
                        )
                        in_budget = deadline is None or time.monotonic() < deadline
                        if pooled_conn:
                            self.pool.drop_key(pool_key)
                        if (
                            persistent_download
                            and not state.started
                            and can_replay
                            and replay_ok
                        ):
                            if self._closing or _client_disconnected(client):
                                return
                            retries_done += 1
                            skip_pool = True
                            self.stats.retries += 1
                            self._kick_refresh(request.host)
                            self._log(
                                f"{request.host} 下载响应尚未发出，持续换线重试"
                                f"（第 {retries_done} 次，{type(exc).__name__}，"
                                f"{state.phase}）",
                                level="Debug",
                            )
                            await self._retry_pause(
                                retries_done, None, persistent=True
                            )
                            continue
                        if (
                            not state.started
                            and can_replay
                            and replay_ok
                            and clean_close
                            and reused
                            and in_budget
                        ):
                            retries_done += 1
                            skip_pool = True
                            self.stats.retries += 1
                            self._log(
                                f"{request.host} 上游空闲连接已关闭，换新连接重试"
                                f"（第 {retries_done} 次）",
                                level="Debug",
                            )
                            continue
                        if (
                            not state.started
                            and free_left > 0
                            and (reused or not state.body_started)
                            and can_replay
                            and replay_ok
                            and in_budget
                        ):
                            free_left -= 1
                            retries_done += 1
                            skip_pool = True
                            self.stats.retries += 1
                            self._kick_refresh(request.host)
                            self._log(
                                f"{request.host} 上游连接失效"
                                f"（{type(exc).__name__}，{state.phase}），"
                                f"弃用该连接并换线重试（第 {retries_done} 次）",
                                level="Debug",
                            )
                            await self._retry_pause(retries_done, deadline)
                            continue
                        if (
                            retries_left > 0
                            and not state.started
                            and can_replay
                            and replay_ok
                            and in_budget
                        ):
                            retries_left -= 1
                            retries_done += 1
                            skip_pool = True
                            self.stats.retries += 1
                            self._kick_refresh(request.host)
                            self._log(
                                f"{request.host} 上游中断，换线重试 "
                                f"{retries_done} 次（剩余 {retries_left} 次）"
                                f"（{type(exc).__name__}，{state.phase}）",
                                level="Debug",
                            )
                            await self._retry_pause(retries_done, deadline)
                            continue
                        if not state.started:
                            self.stats.failures += 1
                            status = (
                                504
                                if isinstance(exc, asyncio.TimeoutError)
                                else 502
                            )
                            if status == 504:
                                message = "上游迟迟没有响应"
                            elif isinstance(exc, PeerClosedError):
                                message = "上游连接已关闭"
                            elif isinstance(exc, BadUpstreamResponse):
                                message = "上游响应异常"
                            else:
                                message = f"上游连接中断（{type(exc).__name__}）"
                            if retries_done > 0:
                                message = (
                                    f"{message}（已自动重试 {retries_done} 次仍失败）"
                                )
                            with contextlib.suppress(Exception):
                                await client.write(
                                    _error_response(status, f"{request.host} {message}")
                                )
                        self._log(
                            f"{request.host} 转发中断（{state.phase}）："
                            f"{type(exc).__name__} {exc}；"
                            f"已重试 {retries_done} 次，"
                            f"剩余重试 {free_left + retries_left} 次",
                            level="Debug",
                        )
                        return
                if response is not None and response.status == 101:
                    await self._pump(client, upstream)
                    return
                if not keep_alive or not body_ok:
                    self._release(upstream, pool_ready)
                    upstream = None
                    upstream_key = None
                    return
                if upstream is not None and (
                    not response_keep_alive(response) or self.pool._expired(upstream)
                ):
                    self._release(upstream, False)
                    upstream = None
                    upstream_key = None
        finally:
            if upstream is not None:
                self._release(upstream, pool_ready)
    def _release(self, conn: Conn | None, pool_ready: bool = False) -> None:
        if conn is None:
            return
        self._conns.discard(conn)
        if pool_ready and config.POOL and conn.tls is not None:
            self.pool.release((conn.host, conn.port), conn)
            return
        conn.abort()
    async def _send_synthetic(
        self, client: Conn, request: Request, cfg: config.DomainConfig
    ) -> None:
        status = int(cfg.status)
        reason = REASONS.get(status, "OK")
        body = cfg.content_value.encode("utf-8") if cfg.content_value else b""
        ctype = cfg.content_type or "text/plain; charset=utf-8"
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        await client.write(head if request.method == "HEAD" else head + body)
        self._log(
            f"{request.host}{request.path} 按本地规则直接应答 {status}", level="Debug"
        )
    async def _prepare_body(self, client: Conn, request: Request) -> bytes | None:
        kind, length = request.body_framing
        if kind == "none":
            return b""
        if kind != "length":
            return None
        limit = int(config.MAX_REPLAY_BODY)
        if limit <= 0 or length > limit:
            return None
        return await self._read_exact_bytes(client, length)
    async def _read_exact_bytes(self, conn: Conn, size: int) -> bytes:
        chunks: list[bytes] = []
        left = size
        while left > 0:
            chunk = await conn.read_some(
                min(left, config.BUF_SIZE), config.CLIENT_IDLE_TIMEOUT
            )
            if not chunk:
                raise ConnectionError("客户端提前关闭")
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)
    async def _open_upstream(
        self, host: str, scheme: str, port: int, *, skip_pool: bool = False
    ) -> Conn:
        port = port or (443 if scheme == "https" else 80)
        if scheme == "https" and config.POOL and not skip_pool:
            pooled = self.pool.take((host, port))
            if pooled is not None:
                pooled.host, pooled.port = host, port
                self.stats.pool_hits += 1
                self._log(f"{host} 复用闲置的上游连接", level="Debug")
                return pooled
        return await self._open_stream(host, port, tls=scheme == "https")
    async def _open_stream(
        self, host: str, port: int, *, tls: bool, cfg: config.DomainConfig | None = None
    ) -> Conn:
        if not self.domain_set.match(host) and not self.allow_passthrough:
            raise ProxyError(403, f"{host} 不在加速范围内")
        cfg = cfg or self.domain_set.config_or_default(host)
        self._report_gap(host)
        proxy = upstream_proxy()
        if proxy is not None:
            return await self._open_via_proxy(host, port, tls=tls, cfg=cfg, proxy=proxy)
        dial_host = cfg.destination or host
        detail = "没有可用地址"
        budget = max(8.0, min(30.0, float(config.CONNECT_TIMEOUT) * 2.5))
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        min_round = min(8.0, max(4.0, float(config.CONNECT_TIMEOUT)))
        fresh_ips: list[str] | None = None
        for round_index in range(2):
            if cfg.ip:
                ips = [cfg.ip]
            elif fresh_ips is not None:
                ips, fresh_ips = fresh_ips, None
            else:
                ips = [ip async for ip in self.resolver.resolve(dial_host, port)]
                if not ips:
                    ips = await self._force_resolve(dial_host, port)
            if not ips:
                detail = "没有可用地址"
                break
            left = deadline - loop.time()
            if round_index == 0:
                round_left = min(left, max(min_round, budget * 0.5))
            else:
                round_left = max(min_round, left)
            if round_left <= 0.5:
                detail = "连接超时"
                break
            tries = list(dict.fromkeys(ips))[:MAX_CONNECT_TRIES]
            try:
                conn, errors = await asyncio.wait_for(
                    self._race(host, tries, port, tls, cfg), round_left
                )
            except asyncio.TimeoutError:
                conn, errors = None, ["连接超时"]
            if conn is not None:
                return conn
            detail = errors[-1] if errors else "没有可用地址"
            if round_index == 0 and not cfg.ip:
                fresh_ips = await self._force_resolve(dial_host, port)
        self._log(f"{host} 没有可用线路（{detail}）", level="Warn")
        low = detail.lower()
        retryable = not any(
            word in low for word in ("证书", "certificate", "认证失败", "域名无效", "不支持")
        )
        raise ProxyError(502, f"无法连接 {host}（{detail}）", retryable=retryable)
    async def _open_via_proxy(
        self,
        host: str,
        port: int,
        *,
        tls: bool,
        cfg: config.DomainConfig,
        proxy: _UpstreamProxy,
    ) -> Conn:
        timeout = max(2.0, float(config.UPSTREAM_PROXY_TIMEOUT or 8.0))
        writer = None
        try:
            if proxy.scheme == "https":
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        proxy.host,
                        proxy.port,
                        ssl=self.certs.client_context(),
                        server_hostname=proxy.host,
                    ),
                    timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(proxy.host, proxy.port), timeout
                )
            if proxy.scheme == "socks4":
                await _proxy_socks4(reader, writer, host, port, proxy, timeout)
            elif proxy.socks:
                await _proxy_socks5(reader, writer, host, port, proxy, timeout)
            else:
                await _proxy_http_connect(reader, writer, host, port, proxy, timeout)
            self._tune_socket(writer)
            conn = Conn(reader, writer)
            conn.host, conn.port, conn.peer_ip = host, port, ""
            conn.created = time.monotonic()
            if not tls:
                self._log(f"{host}:{port} 经二级代理出网", level="Debug")
                return conn
            sni = cfg.sni_for(host, proxy.host if _is_ip_literal(proxy.host) else "")
            stream = TlsStream(
                reader,
                writer,
                self.certs.client_context(),
                server_side=False,
                server_hostname=sni,
            )
            await stream.handshake(config.TLS_HANDSHAKE_TIMEOUT)
            self._verify_peer(stream, host, cfg)
            conn.tls = stream
            self._log(f"{host} 经二级代理 {proxy.host}:{proxy.port}", level="Debug")
            return conn
        except ProxyError:
            if writer is not None:
                with contextlib.suppress(Exception):
                    writer.close()
            raise
        except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
            if writer is not None:
                with contextlib.suppress(Exception):
                    writer.close()
            raise ProxyError(
                502,
                f"经二级代理连接 {host}:{port} 失败（{type(exc).__name__}）",
                retryable=not isinstance(exc, ssl.SSLCertVerificationError),
            ) from exc
        except BaseException:
            if writer is not None:
                with contextlib.suppress(Exception):
                    writer.close()
            raise
    async def _force_resolve(self, host: str, port: int) -> list[str]:
        refresh = getattr(self.resolver, "refresh", None)
        if refresh is None:
            self.resolver.invalidate(host)
            return []
        try:
            return await refresh(host, port, force=True)
        except Exception:
            return []
    async def _race(
        self,
        host: str,
        tries: list[str],
        port: int,
        tls: bool,
        cfg: config.DomainConfig,
    ) -> tuple[Conn | None, list[str]]:
        width = max(1, min(int(config.HEDGE_WIDTH), len(tries)))
        max_inflight = max(width, min(int(config.DIAL_MAX_INFLIGHT), len(tries)))
        errors: list[str] = []
        pending: dict[asyncio.Task, str] = {}
        next_index = 0
        def launch(limit: int) -> None:
            nonlocal next_index
            while next_index < len(tries) and len(pending) < limit:
                ip = tries[next_index]
                next_index += 1
                pending[asyncio.create_task(self._dial(host, ip, port, tls, cfg))] = ip
        try:
            launch(1)
            while pending:
                more_room = next_index < len(tries) and len(pending) < max_inflight
                if len(pending) < width and more_room:
                    wait_for: float | None = float(config.HEDGE_DELAY)
                elif more_room:
                    wait_for = float(config.DIAL_STAGGER_TIMEOUT)
                else:
                    wait_for = None
                done, still = await asyncio.wait(
                    set(pending),
                    timeout=wait_for,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                done_ips = {task: pending[task] for task in done}
                pending = {task: pending[task] for task in still}
                for task in sorted(done, key=lambda item: tries.index(done_ips[item])):
                    ip = done_ips[task]
                    if task.cancelled():
                        continue
                    exc = task.exception()
                    if exc is None:
                        conn = task.result()
                        for other in pending:
                            other.cancel()
                        if pending:
                            leftovers = await asyncio.gather(
                                *pending, return_exceptions=True
                            )
                            for leftover in leftovers:
                                if isinstance(leftover, Conn):
                                    with contextlib.suppress(Exception):
                                        await leftover.close()
                        for other in done:
                            if other is task or other.cancelled():
                                continue
                            if other.exception() is None:
                                extra = other.result()
                                with contextlib.suppress(Exception):
                                    await extra.close()
                        return conn, errors
                    reason = (
                        "连接超时"
                        if isinstance(exc, asyncio.TimeoutError)
                        else (str(exc) or type(exc).__name__)
                    )
                    errors.append(reason)
                    self.stats.failures += 1
                    penalty = (
                        config.FAILURE_COOLDOWN_MAX
                        if self._cert_failure(exc)
                        else None
                    )
                    self._note_failure(host, ip, str(exc), penalty=penalty)
                    self._log(f"{host} 的 {ip} 连接失败：{exc}", level="Debug")
                if len(pending) < width:
                    launch(width)
                elif not done and len(pending) < max_inflight and next_index < len(tries):
                    launch(min(max_inflight, len(pending) + 1))
            return None, errors
        finally:
            for task in pending:
                if not task.done():
                    task.cancel()
            if pending:
                leftovers = await asyncio.gather(*pending, return_exceptions=True)
                for leftover in leftovers:
                    if isinstance(leftover, Conn):
                        with contextlib.suppress(Exception):
                            await leftover.close()
    @staticmethod
    def _cert_failure(exc: BaseException) -> bool:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        return isinstance(exc, ProxyError) and "证书" in str(exc)
    async def _dial(
        self,
        host: str,
        ip: str,
        port: int,
        tls: bool,
        cfg: config.DomainConfig,
    ) -> Conn:
        loop = asyncio.get_running_loop()
        sni = cfg.sni_for(host, ip) if tls else None
        attempts: list[str | None] = [sni]
        if tls and not sni:
            attempts.append(host)
        if tls:
            known_fn = getattr(self.resolver, "known_sni", None)
            if known_fn is not None:
                has_known, known_value = known_fn(host, ip)
                if has_known:
                    attempts = [known_value] + [
                        item for item in attempts if item != known_value
                    ]
        last_exc: BaseException | None = None
        tcp_timeout = min(
            float(config.CONNECT_TIMEOUT), float(config.DIAL_TCP_TIMEOUT)
        )
        for index, server_name in enumerate(attempts):
            started = loop.time()
            writer = None
            handshaking = False
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), tcp_timeout
                )
                self._tune_socket(writer)
                conn = Conn(reader, writer)
                conn.host, conn.port, conn.peer_ip = host, port, ip
                conn.created = time.monotonic()
                if not tls:
                    self._note_success(host, ip, (loop.time() - started) * 1000)
                    return conn
                handshaking = True
                stream = TlsStream(
                    reader,
                    writer,
                    self.certs.client_context(),
                    server_side=False,
                    server_hostname=server_name,
                )
                hs_timeout = config.TLS_HANDSHAKE_TIMEOUT
                if server_name is None and index + 1 < len(attempts):
                    hs_timeout = min(hs_timeout, 3.0)
                await stream.handshake(hs_timeout)
                self._verify_peer(stream, host, cfg)
                conn.tls = stream
                self._note_success(host, ip, (loop.time() - started) * 1000)
                return conn
            except BaseException as exc:
                if writer is not None:
                    with contextlib.suppress(Exception):
                        writer.close()
                last_exc = exc
                if (
                    index + 1 < len(attempts)
                    and handshaking
                    and isinstance(
                        exc,
                        (ssl.SSLError, ProxyError, asyncio.TimeoutError, OSError),
                    )
                ):
                    self._log(
                        f"{host} 的 {ip} 首次握手失败，换用{'域名 SNI' if server_name is None else '无 SNI'}重试一次",
                        level="Debug",
                    )
                    continue
                raise
        raise last_exc or ConnectionError("TLS 连接失败")
    @staticmethod
    def _tune_socket(writer) -> None:
        sock = writer.get_extra_info("socket")
        if sock is None:
            return
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        size = int(config.SOCKET_BUFFER or 0)
        if size <= 0:
            return
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, size)
    def _note_success(self, host: str, ip: str, latency: float | None = None) -> None:
        if not self.domain_set.match(host):
            return
        note = getattr(self.resolver, "note_success", None)
        if note is not None:
            note(host, ip, latency)
    def _note_failure(
        self, host: str, ip: str, reason: str = "", *, penalty: float | None = None
    ) -> None:
        if not self.domain_set.match(host):
            return
        note = getattr(self.resolver, "note_failure", None)
        if note is not None:
            note(host, ip, reason, quiet=True, penalty=penalty)
    def _kick_refresh(self, host: str) -> None:
        refresh = getattr(self.resolver, "refresh", None)
        if refresh is None or self._closing or not host:
            return
        host = host.lower().rstrip(".")
        now = time.monotonic()
        last = self._kick_stamps.get(host)
        if last is not None and now - last < config.KICK_REFRESH_MIN_INTERVAL:
            return
        if len(self._kick_stamps) > 1024:
            self._kick_stamps.clear()
        self._kick_stamps[host] = now
        task = asyncio.create_task(self._kick_refresh_run(host))
        task.add_done_callback(
            lambda done: done.exception() if not done.cancelled() else None
        )
    async def _kick_refresh_run(self, host: str) -> None:
        try:
            await self.resolver.refresh(host, force=True)
            self._log(f"{host} 重试触发即时优选完成", level="Debug")
        except Exception as exc:
            self._log(f"{host} 即时优选失败：{type(exc).__name__} {exc}", level="Debug")
    @staticmethod
    def _verify_peer(tls: TlsStream, host: str, cfg: config.DomainConfig) -> None:
        with contextlib.suppress(ValueError):
            ipaddress.ip_address(host)
            return
        names = certmod.cert_names(tls.peer_cert())
        if not names:
            raise ProxyError(502, f"{host} 没有提供证书")
        if certmod.verify_peer(names, host, cfg.tls_ignore_name_mismatch):
            return
        raise ProxyError(502, f"{host} 的证书与域名不符")
    async def _relay_request_body(
        self, client: Conn, upstream: Conn, request: Request, state: RelayState | None = None
    ) -> None:
        kind, length = request.body_framing
        if state is not None:
            state.captured = bytearray()
        if kind == "chunked":
            await self._relay_chunked(client, upstream, upload=True, state=state)
        elif kind == "length" and length:
            await self._relay_exact(client, upstream, length, upload=True, state=state)
        if state is not None and state.captured is not None:
            state.capture_ok = True
    def _reuse_conn_failure(self, upstream: Conn) -> BaseException | None:
        if not (
            int(getattr(upstream, "uses", 0) or 0) > 0
            or bool(getattr(upstream, "pooled", False))
        ):
            return None
        reader = getattr(upstream, "reader", None)
        if reader is not None:
            get_exc = getattr(reader, "exception", None)
            exc = get_exc() if get_exc is not None else None
            if exc is not None:
                if isinstance(exc, OSError):
                    return ConnectionResetError(f"上游连接已重置：{exc}")
                return ConnectionError(str(exc))
            if reader.at_eof():
                return PeerClosedError("上游连接已关闭")
        writer = getattr(upstream, "writer", None)
        if writer is not None and writer.is_closing():
            return PeerClosedError("上游连接已关闭")
        return None
    def _needs_reuse_probe(self, upstream: Conn) -> bool:
        if not (
            bool(getattr(upstream, "pooled", False))
            or int(getattr(upstream, "uses", 0) or 0) > 0
        ):
            return False
        threshold = max(0.0, float(config.UPSTREAM_REUSE_PROBE_IDLE or 0.0))
        stamp = max(
            float(getattr(upstream, "last_used", 0.0) or 0.0),
            float(getattr(upstream, "created", 0.0) or 0.0),
        )
        return time.monotonic() - stamp >= threshold
    async def _probe_upstream_alive(
        self, upstream: Conn, timeout: float | None = None, *, reject_data: bool = False
    ) -> None:
        wait = config.UPSTREAM_PROBE_TIMEOUT if timeout is None else timeout
        try:
            chunk = await upstream.read_some(4096, wait)
        except asyncio.TimeoutError:
            return
        if chunk:
            if reject_data:
                raise ConnectionError("上游连接有残留数据")
            upstream.feed(chunk)
            return
        raise PeerClosedError("上游连接已失效")
    def _head_timeout(self, request: Request, budget_left: float | None = None) -> float:
        base = (
            config.RESPONSE_HEAD_TIMEOUT
            if request.method in SAFE_METHODS
            else config.CLIENT_IDLE_TIMEOUT
        )
        if budget_left is None:
            return base
        return max(0.05, min(float(base), float(budget_left)))
    @staticmethod
    def _remaining(deadline: float | None) -> float | None:
        if deadline is None:
            return None
        return max(0.0, deadline - time.monotonic())
    @staticmethod
    async def _retry_pause(
        retries_done: int, deadline: float | None, *, persistent: bool = False
    ) -> None:
        cap = 2.0 if persistent else 0.5
        delay = min(cap, 0.05 * (2 ** min(5, max(0, retries_done - 1))))
        delay += random.uniform(0.0, 0.05)
        if deadline is not None:
            delay = min(delay, max(0.0, deadline - time.monotonic()))
        if delay > 0:
            await asyncio.sleep(delay)
    async def _read_response_head(
        self, upstream: Conn, request: Request, head_timeout: float
    ) -> tuple[Response, bytes, bytes]:
        interim: list[bytes] = []
        while True:
            head = await upstream.read_until(HEAD_END, config.MAX_HEADER, head_timeout)
            if not head.endswith(HEAD_END):
                raise PeerClosedError("上游关闭")
            try:
                response = Response.parse(head)
            except ProxyError as exc:
                raise BadUpstreamResponse(str(exc)) from exc
            if 100 <= response.status < 200 and response.status != 101:
                interim.append(head)
                continue
            return response, head, b"".join(interim)
    async def _read_exact_response_body(self, upstream: Conn, size: int) -> bytes:
        chunks: list[bytes] = []
        left = size
        while left > 0:
            chunk = await upstream.read_some(
                min(left, config.BUF_SIZE), config.CLIENT_IDLE_TIMEOUT
            )
            if not chunk:
                raise PeerClosedError("对端提前关闭")
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)
    async def _deliver_response(
        self,
        client: Conn,
        upstream: Conn,
        request: Request,
        state: RelayState,
        response: Response,
        head: bytes,
        prefix: bytes,
    ) -> tuple[Response, bool]:
        keep_alive = request.keep_alive and response_keep_alive(response)
        if response.status == 101:
            out = prefix + head
            state.started = True
            state.phase = "stream_response"
            self.stats.bytes_down += len(out)
            await client.write(out)
            return response, False
        head_out = prefix + response.build(keep_alive)
        if request.method == "HEAD" or response.status in (204, 304):
            state.started = True
            state.phase = "stream_response"
            self.stats.bytes_down += len(head_out)
            await client.write(head_out)
            return response, keep_alive
        framing = response.body_framing
        limit = max(0, int(config.BUFFER_RESPONSE_MAX or 0))
        if (
            limit > 0
            and request.method in IDEMPOTENT_METHODS
            and framing == "length"
            and 0 <= response.length <= limit
        ):
            state.phase = "buffer_response"
            body = await self._read_exact_response_body(upstream, response.length)
            state.started = True
            state.phase = "stream_response"
            out = head_out + body
            self.stats.bytes_down += len(out)
            await client.write(out)
            return response, keep_alive
        state.started = True
        state.phase = "stream_response"
        self.stats.bytes_down += len(head_out)
        await client.write(head_out)
        if framing == "chunked":
            await self._relay_chunked(upstream, client, upload=False)
            return response, keep_alive
        if framing == "length":
            await self._relay_exact(upstream, client, response.length, upload=False)
            return response, keep_alive
        await self._relay_eof(upstream, client)
        return response, False
    async def _relay_response(
        self,
        client: Conn,
        upstream: Conn,
        request: Request,
        state: RelayState,
        head_timeout: float | None = None,
    ) -> tuple[Response | None, bool]:
        timeout = self._head_timeout(request) if head_timeout is None else head_timeout
        response, head, prefix = await self._read_response_head(
            upstream, request, timeout
        )
        return await self._deliver_response(
            client, upstream, request, state, response, head, prefix
        )
    async def _hedge_response_head(
        self,
        primary: Conn,
        request: Request,
        state: RelayState,
        payload: bytes,
        body: bytes,
        head_timeout: float,
    ) -> tuple[Conn, RelayState, Response, bytes, bytes]:
        task1 = asyncio.create_task(
            self._read_response_head(primary, request, head_timeout)
        )
        delay = max(0.0, float(config.HEDGE_RESPONSE_DELAY or 0.0))
        try:
            done, _pending = await asyncio.wait({task1}, timeout=delay)
        except BaseException:
            if not task1.done():
                task1.cancel()
            with contextlib.suppress(BaseException):
                await asyncio.gather(task1, return_exceptions=True)
            raise
        if done:
            response, head, prefix = task1.result()
            return primary, state, response, head, prefix
        secondary: Conn | None = None
        state2: RelayState | None = None
        task2: asyncio.Task | None = None
        try:
            try:
                secondary = await self._open_upstream(
                    request.host, request.scheme, request.port, skip_pool=True
                )
            except ProxyError:
                secondary = None
            if secondary is not None:
                self._conns.add(secondary)
                if task1.done():
                    self._release(secondary, False)
                    secondary = None
                    response, head, prefix = task1.result()
                    return primary, state, response, head, prefix
                try:
                    state2 = RelayState()
                    state2.phase = "send_head"
                    await secondary.write(payload)
                    if body:
                        state2.body_started = True
                        state2.phase = "send_body"
                        await secondary.write(body)
                    self.stats.bytes_up += len(payload) + len(body)
                    self.stats.hedges += 1
                    self._log(
                        f"{request.host} 响应较慢，已并发第二线路", level="Debug"
                    )
                    task2 = asyncio.create_task(
                        self._read_response_head(secondary, request, head_timeout)
                    )
                except (ConnectionError, OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
                    self._log(
                        f"{request.host} 备用线路发送失败：{type(exc).__name__}",
                        level="Debug",
                    )
                    self._release(secondary, False)
                    secondary = None
                    state2 = None
                    response, head, prefix = await task1
                    return primary, state, response, head, prefix
            if task2 is None:
                response, head, prefix = await task1
                return primary, state, response, head, prefix
            pending: set[asyncio.Task] = {task1, task2}
            last_exc: BaseException | None = None
            while pending:
                done, pending = await asyncio.wait(
                    pending, return_when=asyncio.FIRST_COMPLETED
                )
                winner: asyncio.Task | None = None
                for task in done:
                    if task.cancelled():
                        continue
                    exc = task.exception()
                    if exc is None:
                        winner = task
                        break
                    last_exc = exc
                if winner is None:
                    continue
                if pending:
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                if winner is task1:
                    if secondary is not None:
                        self._release(secondary, False)
                        secondary = None
                    response, head, prefix = task1.result()
                    return primary, state, response, head, prefix
                self._release(primary, False)
                response, head, prefix = task2.result()
                assert secondary is not None and state2 is not None
                return secondary, state2, response, head, prefix
            if last_exc is not None:
                raise last_exc
            raise ConnectionError("上游没有响应")
        except BaseException:
            if task2 is not None and not task2.done():
                task2.cancel()
            if task2 is not None:
                with contextlib.suppress(BaseException):
                    await asyncio.gather(task2, return_exceptions=True)
            if secondary is not None:
                self._release(secondary, False)
                secondary = None
            if not task1.done():
                task1.cancel()
            with contextlib.suppress(BaseException):
                await asyncio.gather(task1, return_exceptions=True)
            raise
    async def _relay_exact(
        self, src: Conn, dst: Conn, size: int, *, upload: bool, state: RelayState | None = None
    ) -> None:
        left = size
        while left > 0:
            chunk = await src.read_some(min(left, config.BUF_SIZE), config.CLIENT_IDLE_TIMEOUT)
            if not chunk:
                raise ConnectionError("对端提前关闭")
            left -= len(chunk)
            if state is not None:
                state.body_read += len(chunk)
                if state.captured is not None:
                    state.captured += chunk
                    if len(state.captured) > config.STREAM_REPLAY_MAX:
                        state.captured = None
            self._count(len(chunk), upload)
            await dst.write(chunk, flush=False)
            if dst.buffered >= config.WRITE_BATCH:
                await dst.flush()
        await dst.flush()
    async def _relay_chunked(
        self, src: Conn, dst: Conn, *, upload: bool, state: RelayState | None = None
    ) -> None:
        while True:
            line = await src.read_until(CRLF, 4096, config.CLIENT_IDLE_TIMEOUT)
            if not line.endswith(CRLF):
                raise ConnectionError("分块长度不完整")
            if state is not None:
                state.body_read += len(line)
                if state.captured is not None:
                    state.captured += line
                    if len(state.captured) > config.STREAM_REPLAY_MAX:
                        state.captured = None
            self._count(len(line), upload)
            await dst.write(line)
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError as exc:
                raise ConnectionError("分块长度异常") from exc
            if size == 0:
                while True:
                    trailer = await src.read_until(CRLF, config.MAX_HEADER, config.CLIENT_IDLE_TIMEOUT)
                    if state is not None:
                        state.body_read += len(trailer)
                        if state.captured is not None:
                            state.captured += trailer
                            if len(state.captured) > config.STREAM_REPLAY_MAX:
                                state.captured = None
                    self._count(len(trailer), upload)
                    await dst.write(trailer)
                    if trailer == CRLF:
                        return
            await self._relay_exact(src, dst, size + 2, upload=upload, state=state)
    async def _relay_eof(self, src: Conn, dst: Conn) -> None:
        while True:
            chunk = await src.read_some(config.BUF_SIZE, config.CLIENT_IDLE_TIMEOUT)
            if not chunk:
                await dst.flush()
                return
            self._count(len(chunk), False)
            await dst.write(chunk, flush=False)
            if dst.buffered >= config.WRITE_BATCH:
                await dst.flush()
    def _count(self, size: int, upload: bool) -> None:
        if upload:
            self.stats.bytes_up += size
        else:
            self.stats.bytes_down += size
    async def _tunnel(self, client: Conn, host: str, port: int) -> None:
        if not self.domain_set.match(host) and not self.allow_passthrough:
            await client.write(_error_response(403, f"{host} 不在加速范围内"))
            return
        persistent = _is_persistent_download_host(host)
        retries_done = 0
        upstream: Conn | None = None
        while not self._closing:
            if persistent and _client_disconnected(client):
                return
            try:
                upstream = self._track(
                    await self._open_stream(host, port, tls=False)
                )
                break
            except ProxyError as exc:
                retryable = getattr(exc, "retryable", False) or exc.status in (
                    502,
                    503,
                    504,
                )
                if (
                    not persistent
                    or not retryable
                    or self._closing
                    or _client_disconnected(client)
                ):
                    with contextlib.suppress(Exception):
                        await client.write(_error_response(exc.status, str(exc)))
                    return
                retries_done += 1
                self.stats.retries += 1
                self._kick_refresh(host)
                self._log(
                    f"{host} 下载隧道尚未建立，继续换线重试"
                    f"（第 {retries_done} 次）",
                    level="Debug",
                )
                await self._retry_pause(retries_done, None, persistent=True)
        if upstream is None or _client_disconnected(client):
            if upstream is not None:
                await upstream.close()
                self._conns.discard(upstream)
            return
        try:
            await client.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except Exception:
            await upstream.close()
            self._conns.discard(upstream)
            return
        self.stats.requests += 1
        try:
            await self._pump(client, upstream)
        finally:
            await upstream.close()
            self._conns.discard(upstream)
    async def _raw_reverse(self, reader, writer, host: str, port: int) -> None:
        client = self._track(Conn(reader, writer))
        upstream: Conn | None = None
        try:
            try:
                upstream = self._track(
                    await self._open_stream(host, port, tls=False)
                )
            except ProxyError as exc:
                self._log(f"{host}:{port} 直连转发不可用：{exc}", level="Debug")
                return
            await self._pump(client, upstream)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            await client.close()
            self._conns.discard(client)
            if upstream is not None:
                await upstream.close()
                self._conns.discard(upstream)
    async def _pump(self, left: Conn, right: Conn) -> None:
        async def move(src: Conn, dst: Conn, upload: bool) -> None:
            broken = False
            try:
                while not self._closing:
                    chunk = await src.read_some(config.BUF_SIZE, config.CLIENT_IDLE_TIMEOUT)
                    if not chunk:
                        break
                    self._count(len(chunk), upload)
                    await dst.write(chunk)
            except ConnectionResetError:
                broken = True
            except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
                broken = True
                self._log(f"隧道中断：{type(exc).__name__} {exc}", level="Debug")
            finally:
                if broken:
                    with contextlib.suppress(Exception):
                        dst.abort()
                else:
                    await dst.write_eof()
        await asyncio.gather(
            move(left, right, True),
            move(right, left, False),
            return_exceptions=True,
        )
    def pac_text(self) -> str:
        proxy = f"PROXY 127.0.0.1:{self.ports.get('proxy', config.PROXY_PORT_BASE)}"
        rules = [
            f"    if (shExpMatch(host, '{pattern}')) return ghx;"
            for pattern in self.domain_set.patterns
        ]
        return "\n".join(
            [
                "function FindProxyForURL(url, host){",
                "    host = host.toLowerCase();",
                f"    var ghx = '{proxy}';",
                *rules,
                "    return 'DIRECT';",
                "}",
                "",
            ]
        )
    async def _serve_pac(self, conn: Conn) -> None:
        body = self.pac_text().encode("utf-8")
        head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/x-ns-proxy-autoconfig\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        await conn.write(head + body)
def upgrade_to_https(request: "Request", domain_set: config.DomainSet) -> bool:
    if not config.HTTP_TO_HTTPS:
        return False
    if request.scheme != "http" or not domain_set.match(request.host):
        return False
    request.scheme = "https"
    request.port = config.HTTPS_PORT_BASE
    return True
def _is_persistent_download_host(host: str) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    return host in config.DOWNLOAD_RETRY_HOSTS
def _is_persistent_download_request(request: Request, can_replay: bool) -> bool:
    if not can_replay or request.method not in ("GET", "HEAD") or request.upgrade:
        return False
    host = request.host.lower().rstrip(".")
    if _is_persistent_download_host(host):
        return True
    path = request.path.split("?", 1)[0]
    parts = path.split("/")
    return (
        host in ("github.com", "www.github.com")
        and len(parts) >= 6
        and parts[3:5] == ["releases", "download"]
    )
def _client_disconnected(client: Conn) -> bool:
    with contextlib.suppress(Exception):
        if client.closed:
            return True
    reader = getattr(client, "reader", None)
    at_eof = getattr(reader, "at_eof", None)
    return bool(at_eof is not None and at_eof())
def response_keep_alive(response: Response | None) -> bool:
    return bool(response is not None and response.keep_alive)
def _is_pac_request(target: str) -> bool:
    path = target
    if "://" in target:
        with contextlib.suppress(ValueError):
            path = urlsplit(target).path
    return path.split("?")[0].rstrip("/").endswith("proxy.pac")
def _split_authority(target: str, default_port: int) -> tuple[str, int]:
    target = target.strip()
    if not target:
        raise ProxyError(400, "空目标")
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port_text = rest.lstrip(":")
        return host, int(port_text) if port_text.isdigit() else default_port
    host, sep, port_text = target.rpartition(":")
    if sep and port_text.isdigit():
        return host, int(port_text)
    return target, default_port
