from __future__ import annotations
import asyncio
import contextlib
import ipaddress
import socket
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass
import config
from dnsclient import DnsError, _same_address, _skip_name
INTERCEPT_ADDRESS = "127.0.0.1"
INTERCEPT_TTL = 60
FALLBACK_UPSTREAMS: tuple[str, ...] = ("223.5.5.5", "119.29.29.29")
QUERY_TIMEOUT = 1.8
UPSTREAM_TRIES = 2
TYPE_A = 1
TYPE_AAAA = 28
PASSTHROUGH_NAMES = frozenset(("ssh.github.com",))
_REASONS = {1: "Format Error", 2: "Server Failure", 3: "Name Error", 4: "Not Implemented"}
@dataclass
class _Question:
    name: str
    qtype: int
    end: int
def _question(query: bytes) -> _Question:
    if len(query) < 12:
        raise DnsError("查询过短")
    name, pos = _skip_name(query, 12)
    if pos + 4 > len(query):
        raise DnsError("查询截断")
    qtype, _qclass = struct.unpack(">HH", query[pos : pos + 4])
    return _Question(name.lower().rstrip("."), qtype, pos + 4)
def _header(query: bytes, rcode: int, answers: int) -> bytes:
    tid, flags = struct.unpack(">HH", query[:4])
    out = 0x8000 | (flags & 0x0100) | 0x0080 | (rcode & 0x0F)
    return struct.pack(">HHHHHH", tid, out, 1, answers, 0, 0)
def build_answer(query: bytes, address: str = INTERCEPT_ADDRESS) -> bytes:
    try:
        q = _question(query)
    except DnsError:
        return build_error(query, 1)
    question = query[12 : q.end]
    if q.qtype != TYPE_A:
        return _header(query, 0, 0) + question
    record = (
        b"\xc0\x0c"
        + struct.pack(">HHIH", TYPE_A, 1, INTERCEPT_TTL, 4)
        + socket.inet_aton(address)
    )
    return _header(query, 0, 1) + question + record
def build_error(query: bytes, rcode: int = 2) -> bytes:
    if len(query) < 4:
        return b""
    tid = struct.unpack(">H", query[:2])[0]
    if len(query) < 12:
        return struct.pack(">HHHHHH", tid, 0x8080 | rcode, 0, 0, 0, 0)
    try:
        q = _question(query)
    except DnsError:
        return struct.pack(">HHHHHH", tid, 0x8080 | rcode, 0, 0, 0, 0)
    return _header(query, rcode, 0) + query[12 : q.end]
class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: "DnsInterceptor") -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None
    def connection_made(self, transport) -> None:
        self.transport = transport
    def datagram_received(self, data: bytes, addr) -> None:
        task = asyncio.create_task(self.server._serve_udp(data, addr, self.transport))
        task.add_done_callback(
            lambda done: done.exception() if not done.cancelled() else None
        )
class DnsInterceptor:
    def __init__(
        self,
        domains: config.DomainSet,
        *,
        upstreams: Sequence[str] = (),
        host: str = INTERCEPT_ADDRESS,
        port: int = 53,
        log: Callable[..., None] | None = None,
    ) -> None:
        self.domains = domains
        self.host = host
        self.port = port
        self.log = log or (lambda _msg, **_kw: None)
        self.upstreams = self._clean_upstreams(upstreams)
        self.queries = 0
        self.intercepted = 0
        self.forwarded = 0
        self._cursor = 0
        self.last_error = ""
        self._transport: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.AbstractServer | None = None
        self._transport6: asyncio.DatagramTransport | None = None
        self._tcp6: asyncio.AbstractServer | None = None
        self._closing = False
    @staticmethod
    def _clean_upstreams(upstreams: Sequence[str]) -> tuple[str, ...]:
        seen: set[str] = set()
        result: list[str] = []
        for item in upstreams:
            text = str(item or "").strip()
            try:
                addr = ipaddress.ip_address(text)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_unspecified or addr.is_link_local:
                continue
            text = str(addr)
            if text in seen:
                continue
            seen.add(text)
            result.append(text)
        for item in FALLBACK_UPSTREAMS:
            if item not in seen:
                seen.add(item)
                result.append(item)
        return tuple(result)
    async def start(self) -> bool:
        loop = asyncio.get_running_loop()
        try:
            self._transport, _protocol = await loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self), local_addr=(self.host, self.port)
            )
        except OSError as exc:
            self.last_error = f"UDP {self.port}: {exc}"
            self.log(f"DNS 拦截无法监听 {self.host}:{self.port}：{exc}", level="Warn")
            return False
        try:
            self._tcp = await asyncio.start_server(
                self._handle_tcp, self.host, self.port, backlog=64
            )
        except OSError as exc:
            self.last_error = f"TCP {self.port}: {exc}"
            await self.stop()
            self.log(f"DNS 拦截的 TCP 端口不可用：{exc}", level="Warn")
            return False
        self.log(
            f"DNS 拦截已就绪：{self.host}:{self.port}，上游 {', '.join(self.upstreams)}",
            level="Info",
        )
        try:
            self._transport6, _protocol6 = await loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self), local_addr=("::1", self.port)
            )
        except OSError as exc:
            self.log(f"IPv6 回环的 UDP 监听不可用（IPv4 接管不受影响）：{exc}", level="Debug")
        try:
            self._tcp6 = await asyncio.start_server(
                self._handle_tcp, "::1", self.port, backlog=64
            )
        except OSError as exc:
            self._tcp6 = None
            self.log(f"IPv6 回环的 TCP 监听不可用（IPv4 接管不受影响）：{exc}", level="Debug")
        return True
    async def stop(self) -> None:
        self._closing = True
        if self._transport is not None:
            with contextlib.suppress(Exception):
                self._transport.close()
            self._transport = None
        if self._transport6 is not None:
            with contextlib.suppress(Exception):
                self._transport6.close()
            self._transport6 = None
        server = self._tcp
        self._tcp = None
        server6 = self._tcp6
        self._tcp6 = None
        for item in (server, server6):
            if item is None:
                continue
            with contextlib.suppress(Exception):
                item.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(item.wait_closed(), timeout=2.0)
    async def _serve_udp(self, data: bytes, addr, transport) -> None:
        if transport is None:
            return
        response = await self._answer(data)
        if response:
            with contextlib.suppress(Exception):
                transport.sendto(response, addr)
    async def _answer(self, query: bytes) -> bytes:
        self.queries += 1
        try:
            name = _question(query).name
        except DnsError:
            return build_error(query, 1)
        if name not in PASSTHROUGH_NAMES and self.domains.match(name):
            self.intercepted += 1
            return build_answer(query)
        self.forwarded += 1
        response = await self._forward(query)
        if response is None:
            return build_error(query, 2)
        return response
    async def _forward(self, query: bytes) -> bytes | None:
        total = len(self.upstreams)
        if not total:
            return None
        start = self._cursor % total
        self._cursor = (self._cursor + 1) % max(1, total)
        for offset in range(min(UPSTREAM_TRIES, total)):
            if self._closing:
                return None
            upstream = self.upstreams[(start + offset) % total]
            try:
                return await self._forward_one(upstream, query)
            except (OSError, asyncio.TimeoutError, DnsError):
                continue
        return None
    async def _forward_one(self, upstream: str, query: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        family = socket.AF_INET6 if ":" in upstream else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, query, (upstream, 53))
            deadline = loop.time() + QUERY_TIMEOUT
            while True:
                left = deadline - loop.time()
                if left <= 0:
                    raise asyncio.TimeoutError
                data, addr = await asyncio.wait_for(
                    loop.sock_recvfrom(sock, 4096), left
                )
                if addr and not _same_address(str(addr[0]), upstream):
                    continue
                if len(data) >= 12 and data[:2] == query[:2]:
                    return data
        finally:
            sock.close()
    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while not self._closing:
                try:
                    size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), 10.0))[0]
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    return
                if size <= 0 or size > 4096:
                    return
                query = await asyncio.wait_for(reader.readexactly(size), 10.0)
                response = await self._answer(query)
                writer.write(struct.pack(">H", len(response)) + response)
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()
