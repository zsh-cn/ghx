from __future__ import annotations
import asyncio
import contextlib
import ipaddress
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit
import certs as certmod
import config
from certs import CertService
from resolver import DomainResolver
from tlsio import Conn, NotTlsError, TlsStream, parse_client_hello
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
MAX_HELLO = 16 * 1024


class ProxyError(Exception):

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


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


class Request:
    __slots__ = ("method", "target", "version", "headers", "scheme", "host", "port", "path")

    def __init__(self) -> None:
        self.method = "GET"
        self.target = "/"
        self.version = "HTTP/1.1"
        self.headers: list[tuple[str, str]] = []
        self.scheme = "https"
        self.host = ""
        self.port = 0
        self.path = "/"

    def header(self, name: str) -> str:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return ""

    def has(self, name: str, needle: str) -> bool:
        return needle.lower() in self.header(name).lower()

    @property
    def keep_alive(self) -> bool:
        connection = self.header("connection").lower()
        if self.version.upper() == "HTTP/1.0":
            return "keep-alive" in connection
        return "close" not in connection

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


class Response:
    __slots__ = ("status", "version", "headers", "reason")

    def __init__(self) -> None:
        self.status = 0
        self.version = "HTTP/1.1"
        self.headers: list[tuple[str, str]] = []
        self.reason = ""

    def header(self, name: str) -> str:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return ""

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

    @property
    def keep_alive(self) -> bool:
        connection = self.header("connection").lower()
        if self.version.upper() == "HTTP/1.0":
            return "keep-alive" in connection
        return "close" not in connection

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


class GhxServer:

    def __init__(
        self,
        resolver: DomainResolver,
        certs: CertService,
        domain_set: config.DomainSet,
        *,
        host: str = "127.0.0.1",
        log=None,
    ) -> None:
        self.resolver = resolver
        self.certs = certs
        self.domain_set = domain_set
        self.host = host
        self.stats = FlowStats()
        self._log = log or (lambda _msg: None)
        self._servers: list[tuple[str, asyncio.AbstractServer]] = []
        self._conns: set[Conn] = set()
        self._closing = False
        self.ports: dict[str, int] = {}
        self.skipped: list[str] = []

    async def start(self, *, strict: bool = True, proxy_only: bool = False) -> dict[str, int]:
        used: set[int] = set()
        self.skipped = []
        if proxy_only:
            proxy_port = config.pick_port(config.PROXY_PORT_BASE, used)
            self.ports = {"proxy": proxy_port}
            await self._add("proxy", proxy_port, self._handle_proxy)
            return dict(self.ports)
        https_port = config.pick_port(config.HTTPS_PORT_BASE, used)
        if strict and https_port != config.HTTPS_PORT_BASE:
            raise PortBusy(config.HTTPS_PORT_BASE)
        used.add(https_port)
        proxy_port = config.pick_port(config.PROXY_PORT_BASE, used)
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
                self._log(f"{role} 端口 {port} 不可用，跳过：该协议不再经本工具")
                continue
            used.add(port)
            self.ports[role] = port
            await self._add(role, port, handler)
        self.ports["proxy"] = proxy_port
        await self._add("proxy", proxy_port, self._handle_proxy)
        return dict(self.ports)

    async def drop_hosts_ports(self) -> None:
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
        released = [self.ports[role] for role in ("https", "http", "git", "ssh") if role in self.ports]
        for port in ("https", "http", "git", "ssh"):
            self.ports.pop(port, None)
        for server in dropped:
            with contextlib.suppress(Exception):
                server.close()
        for server in dropped:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), timeout=3.0)
        self._log(f"已释放端口 {released}，只保留正向代理")

    async def _add(self, role: str, port: int, handler) -> None:
        self._servers.append((role, await self._listen(port, handler)))

    async def _listen(self, port: int, handler) -> asyncio.AbstractServer:
        return await asyncio.start_server(
            handler,
            host=self.host,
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
        for _role, server in self._servers:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(server.wait_closed(), timeout=3.0)
        self._servers.clear()

    def _track(self, conn: Conn) -> Conn:
        self._conns.add(conn)
        return conn

    def _prepare_tls(self, sni: str) -> None:
        self.certs.prepare(sni)
        self.certs.server_context()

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
            await asyncio.to_thread(self._prepare_tls, sni)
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
            self._log(f"https 连接异常：{exc}")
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
            self._log(f"http 连接异常：{exc}")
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
            self._log(f"代理连接异常：{exc}")
        finally:
            await conn.close()
            self._conns.discard(conn)

    async def _handle_git(self, reader, writer) -> None:
        await self._raw_reverse(reader, writer, "github.com", 9418)

    async def _handle_ssh(self, reader, writer) -> None:
        await self._raw_reverse(reader, writer, "github.com", 22)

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
                self.stats.requests += 1
                key = (request.host, request.scheme, request.port)
                if upstream is None or upstream_key != key:
                    if upstream is not None:
                        await upstream.close()
                        self._conns.discard(upstream)
                    try:
                        upstream = await self._open_upstream(
                            request.host, request.scheme, request.port
                        )
                    except ProxyError as exc:
                        await client.write(_error_response(exc.status, str(exc)))
                        return
                    upstream_key = key
                    self._conns.add(upstream)
                keep_alive = request.keep_alive
                try:
                    payload = request.build(keep_alive)
                    self.stats.bytes_up += len(payload)
                    await upstream.write(payload)
                    await self._relay_request_body(client, upstream, request)
                    response, body_ok = await self._relay_response(client, upstream, request)
                except (ConnectionError, OSError, asyncio.TimeoutError):
                    await upstream.close()
                    upstream = None
                    upstream_key = None
                    return
                if response is not None and response.status == 101:
                    await self._pump(client, upstream)
                    return
                if not keep_alive or not body_ok:
                    return
                if upstream is not None and not response_keep_alive(response):
                    await upstream.close()
                    upstream = None
                    upstream_key = None
        finally:
            if upstream is not None:
                await upstream.close()
                self._conns.discard(upstream)

    async def _open_upstream(self, host: str, scheme: str, port: int) -> Conn:
        port = port or (443 if scheme == "https" else 80)
        if not self.domain_set.match(host):
            raise ProxyError(403, f"{host} 不在加速范围内")
        cfg = self.domain_set.config_or_default(host)
        errors: list[str] = []
        async for ip in self.resolver.resolve(host, port):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), config.CONNECT_TIMEOUT
                )
            except (asyncio.TimeoutError, OSError) as exc:
                errors.append(f"{ip}: {exc}")
                continue
            conn = Conn(reader, writer)
            conn.host, conn.port = host, port
            if scheme != "https":
                return conn
            try:
                sni = cfg.sni_for(host, ip)
                tls = TlsStream(
                    reader,
                    writer,
                    self.certs.client_context(),
                    server_side=False,
                    server_hostname=sni,
                )
                await tls.handshake(config.CONNECT_TIMEOUT)
                self._verify_peer(tls, host, cfg)
            except Exception as exc:
                errors.append(f"{ip}: {exc}")
                with contextlib.suppress(Exception):
                    writer.close()
                continue
            return Conn(reader, writer, tls)
        detail = errors[-1] if errors else "没有可用地址"
        self.resolver.invalidate(host)
        raise ProxyError(502, f"无法连接 {host}（{detail}）")

    @staticmethod
    def _verify_peer(tls: TlsStream, host: str, cfg: config.DomainConfig) -> None:
        with contextlib.suppress(ValueError):
            ipaddress.ip_address(host)
            return
        names = certmod.cert_names(tls.peer_cert())
        if not names:
            raise ProxyError(502, f"{host} 没有提供证书")
        if certmod.name_matches(names, host):
            return
        if cfg.tls_ignore_name_mismatch:
            return
        raise ProxyError(502, f"{host} 的证书与域名不符")

    async def _relay_request_body(self, client: Conn, upstream: Conn, request: Request) -> None:
        kind, length = request.body_framing
        if kind == "chunked":
            await self._relay_chunked(client, upstream, upload=True)
        elif kind == "length" and length:
            await self._relay_exact(client, upstream, length, upload=True)

    async def _relay_response(
        self, client: Conn, upstream: Conn, request: Request
    ) -> tuple[Response | None, bool]:
        while True:
            head = await upstream.read_until(HEAD_END, config.MAX_HEADER, config.CLIENT_IDLE_TIMEOUT)
            if not head.endswith(HEAD_END):
                raise ConnectionError("上游关闭")
            response = Response.parse(head)
            if 100 <= response.status < 200 and response.status != 101:
                await client.write(head)
                continue
            break
        keep_alive = request.keep_alive and response_keep_alive(response)
        if response.status == 101:
            self.stats.bytes_down += len(head)
            await client.write(head)
            return response, False
        head_out = response.build(keep_alive)
        self.stats.bytes_down += len(head_out)
        await client.write(head_out)
        if request.method == "HEAD" or response.status in (204, 304):
            return response, keep_alive
        framing = response.body_framing
        if framing == "chunked":
            await self._relay_chunked(upstream, client, upload=False)
            return response, keep_alive
        if framing == "length":
            await self._relay_exact(upstream, client, response.length, upload=False)
            return response, keep_alive
        await self._relay_eof(upstream, client)
        return response, False

    async def _relay_exact(self, src: Conn, dst: Conn, size: int, *, upload: bool) -> None:
        left = size
        while left > 0:
            chunk = await src.read_some(min(left, config.BUF_SIZE), config.CLIENT_IDLE_TIMEOUT)
            if not chunk:
                raise ConnectionError("对端提前关闭")
            left -= len(chunk)
            self._count(len(chunk), upload)
            await dst.write(chunk)

    async def _relay_chunked(self, src: Conn, dst: Conn, *, upload: bool) -> None:
        while True:
            line = await src.read_until(CRLF, 4096, config.CLIENT_IDLE_TIMEOUT)
            if not line.endswith(CRLF):
                raise ConnectionError("分块长度不完整")
            self._count(len(line), upload)
            await dst.write(line)
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError as exc:
                raise ConnectionError("分块长度异常") from exc
            if size == 0:
                while True:
                    trailer = await src.read_until(CRLF, config.MAX_HEADER, config.CLIENT_IDLE_TIMEOUT)
                    self._count(len(trailer), upload)
                    await dst.write(trailer)
                    if trailer == CRLF:
                        return
            await self._relay_exact(src, dst, size + 2, upload=upload)

    async def _relay_eof(self, src: Conn, dst: Conn) -> None:
        while True:
            chunk = await src.read_some(config.BUF_SIZE, config.CLIENT_IDLE_TIMEOUT)
            if not chunk:
                return
            self._count(len(chunk), False)
            await dst.write(chunk)

    def _count(self, size: int, upload: bool) -> None:
        if upload:
            self.stats.bytes_up += size
        else:
            self.stats.bytes_down += size

    async def _tunnel(self, client: Conn, host: str, port: int) -> None:
        if not self.domain_set.match(host):
            await client.write(_error_response(403, f"{host} 不在加速范围内"))
            return
        upstream: Conn | None = None
        errors: list[str] = []
        async for ip in self.resolver.resolve(host, port):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), config.CONNECT_TIMEOUT
                )
            except (asyncio.TimeoutError, OSError) as exc:
                errors.append(f"{ip}: {exc}")
                continue
            upstream = self._track(Conn(reader, writer))
            break
        if upstream is None:
            detail = errors[-1] if errors else "没有可用地址"
            self.resolver.invalidate(host)
            await client.write(_error_response(502, f"无法连接 {host}:{port}（{detail}）"))
            return
        await client.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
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
            async for ip in self.resolver.resolve(host, port):
                try:
                    u_reader, u_writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), config.CONNECT_TIMEOUT
                    )
                except (asyncio.TimeoutError, OSError):
                    continue
                upstream = self._track(Conn(u_reader, u_writer))
                break
            if upstream is None:
                self.resolver.invalidate(host)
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
            except (asyncio.TimeoutError, ConnectionError, OSError) as exc:
                broken = True
                self._log(f"隧道中断：{type(exc).__name__} {exc}")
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
