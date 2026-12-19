from __future__ import annotations
import asyncio
import contextlib
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import time
from urllib.parse import urlsplit
import config
DOH_SERVERS: tuple[tuple[str, str], ...] = (
    ("doh.pub", "https://doh.pub/dns-query"),
    ("alidns", "https://dns.alidns.com/dns-query"),
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/dns-query"),
)
PLAIN_SERVERS: tuple[tuple[str, str], ...] = (
    ("ali", "223.5.5.5"),
    ("dnspod", "119.29.29.29"),
    ("114", "114.114.114.114"),
    ("ali2", "223.6.6.6"),
    ("dnspod2", "120.53.53.53"),
    ("baidu", "180.76.76.76"),
)
SYSTEM_SERVER = "system"
RESOLVE_GRACE = 0.6
_QUERY_TYPE_A = 1
_QUERY_TYPE_AAAA = 28
_NAME_BY_ENDPOINT = {
    endpoint: name for name, endpoint in (*DOH_SERVERS, *PLAIN_SERVERS)
}
_NAME_BY_ENDPOINT.update(
    {
        "https://dns.alidns.com/resolve": "alidns",
        "https://dns.google/resolve": "google",
        "https://cloudflare-dns.com/resolve": "cloudflare",
    }
)
BOOTSTRAP: dict[str, tuple[str, ...]] = {
    "doh.pub": ("1.12.12.12", "120.53.53.53"),
    "dns.alidns.com": ("223.5.5.5", "223.6.6.6"),
    "dns.google": ("8.8.8.8", "8.8.4.4"),
    "cloudflare-dns.com": ("1.1.1.1", "1.0.0.1"),
    "doh.360.cn": ("101.226.4.6",),
}
_DOH_CTX: ssl.SSLContext | None = None
_DOH_KEEPALIVE = 55.0
def _doh_context() -> ssl.SSLContext:
    global _DOH_CTX
    if _DOH_CTX is None:
        ctx = ssl.create_default_context()
        with contextlib.suppress(NotImplementedError):
            ctx.set_alpn_protocols(["http/1.1"])
        _DOH_CTX = ctx
    return _DOH_CTX
class DnsError(RuntimeError):
    pass
def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return bool(addr.is_global) and not addr.is_multicast and not addr.is_link_local
def is_public_ipv6(ip: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(ip)
    except ValueError:
        return False
    return (
        bool(addr.is_global)
        and not addr.is_multicast
        and not addr.is_link_local
        and not addr.is_loopback
        and not addr.ipv4_mapped
    )
def is_queryable(ip: str) -> bool:
    return is_public_ipv4(ip) or is_public_ipv6(ip)
def _build_query(domain: str, qtype: int = _QUERY_TYPE_A) -> tuple[int, bytes]:
    tid = secrets.randbits(16)
    labels = []
    for label in domain.rstrip(".").split("."):
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DnsError(f"域名格式错误：{domain}") from exc
        if not raw or len(raw) > 63:
            raise DnsError(f"域名格式错误：{domain}")
        labels.append(bytes([len(raw)]) + raw)
    question = b"".join(labels) + b"\x00" + struct.pack(">HH", qtype, 1)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    return tid, header + question
def _skip_name(data: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        if pos >= len(data):
            raise DnsError("DNS 报文截断")
        length = data[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsError("DNS 指针截断")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if end is None:
                end = pos + 2
            pos = pointer
            jumps += 1
            if jumps > 16:
                raise DnsError("DNS 指针循环")
            continue
        if length == 0:
            pos += 1
            if end is None:
                end = pos
            break
        if pos + 1 + length > len(data):
            raise DnsError("DNS 标签截断")
        labels.append(data[pos + 1 : pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    return ".".join(labels), end if end is not None else pos
def _parse_response(
    data: bytes, tid: int, qtype: int = _QUERY_TYPE_A
) -> tuple[list[str], float, bool]:
    if len(data) < 12:
        raise DnsError("DNS 响应过短")
    rid, flags, questions, answers, _authority, _additional = struct.unpack(
        ">HHHHHH", data[:12]
    )
    if rid != tid:
        raise DnsError("DNS 事务号不匹配")
    if not (flags & 0x8000):
        raise DnsError("不是 DNS 应答报文")
    rcode = flags & 0x000F
    if rcode == 3:
        return [], config.DNS_TTL_MIN
    if rcode:
        raise DnsError(f"DNS 状态码 {rcode}")
    truncated = bool(flags & 0x0200)
    pos = 12
    for _ in range(questions):
        _, pos = _skip_name(data, pos)
        pos += 4
    addresses: list[str] = []
    ttl = config.DNS_TTL_MIN
    for _ in range(answers):
        _, pos = _skip_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, rclass, record_ttl, length = struct.unpack(">HHIH", data[pos : pos + 10])
        pos += 10
        if pos + length > len(data):
            break
        if rtype == qtype and rclass == 1:
            if qtype == _QUERY_TYPE_A and length == 4:
                ip = socket.inet_ntoa(data[pos : pos + 4])
                if is_public_ipv4(ip):
                    addresses.append(ip)
                    ttl = min(ttl, float(record_ttl or config.DNS_TTL_MIN))
            elif qtype == _QUERY_TYPE_AAAA and length == 16:
                ip = socket.inet_ntop(socket.AF_INET6, data[pos : pos + 16])
                if is_public_ipv6(ip):
                    addresses.append(ip)
                    ttl = min(ttl, float(record_ttl or config.DNS_TTL_MIN))
        pos += length
    return addresses, ttl, truncated
def _parse_json(payload: dict, qtype: int = _QUERY_TYPE_A) -> tuple[list[str], float]:
    status = payload.get("Status", payload.get("status", 0))
    if status in (3, "3"):
        return [], config.DNS_TTL_MIN
    if status not in (0, None):
        raise DnsError(f"状态码 {status}")
    addresses: list[str] = []
    ttl = config.DNS_TTL_MIN
    for answer in payload.get("Answer") or payload.get("answer") or []:
        if answer.get("type") != qtype:
            continue
        value = str(answer.get("data", "")).strip()
        if not is_queryable(value):
            continue
        if qtype == _QUERY_TYPE_A and not is_public_ipv4(value):
            continue
        if qtype == _QUERY_TYPE_AAAA and not is_public_ipv6(value):
            continue
        addresses.append(value)
        try:
            ttl = min(ttl, float(answer.get("TTL") or config.DNS_TTL_MIN))
        except (TypeError, ValueError):
            pass
    return addresses, ttl
async def _read_head(reader: asyncio.StreamReader, limit: int = 16 * 1024) -> tuple[int, dict[str, str]]:
    head = await reader.readuntil(b"\r\n\r\n")
    if len(head) > limit:
        raise DnsError("DoH 响应头过长")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise DnsError("DoH 响应行异常")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return int(parts[1]), headers
class _DohClient:
    __slots__ = ("endpoint", "host", "port", "path", "secure", "reader", "writer", "at", "lock")
    def __init__(self, endpoint: str) -> None:
        parsed = urlsplit(endpoint)
        self.endpoint = endpoint
        self.host = (parsed.hostname or "").lower()
        self.secure = parsed.scheme != "http"
        self.port = parsed.port or (443 if self.secure else 80)
        self.path = parsed.path or "/dns-query"
        if parsed.query:
            self.path = f"{self.path}?{parsed.query}"
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.at = 0.0
        self.lock = asyncio.Lock()
    def alive(self) -> bool:
        writer = self.writer
        if writer is None or writer.is_closing():
            return False
        if time.monotonic() - self.at > _DOH_KEEPALIVE:
            return False
        return self.reader is not None
    def close(self) -> None:
        writer = self.writer
        self.writer = None
        self.reader = None
        if writer is not None:
            with contextlib.suppress(Exception):
                writer.close()
    async def _connect(self, timeout: float) -> None:
        self.close()
        addresses: list[str | None] = list(BOOTSTRAP.get(self.host, ()))
        addresses.append(None)
        error: Exception | None = None
        for address in addresses:
            target = address or self.host
            try:
                if self.secure:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(
                            target,
                            self.port,
                            ssl=_doh_context(),
                            server_hostname=self.host,
                        ),
                        timeout,
                    )
                else:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(target, self.port), timeout
                    )
            except Exception as exc:
                error = exc
                continue
            self.reader, self.writer = reader, writer
            self.at = time.monotonic()
            return
        raise DnsError(f"{self.host}: {error}")
    async def _post(self, path: str, body: bytes, content_type: str, timeout: float) -> bytes:
        if not self.alive():
            await self._connect(timeout)
        assert self.reader is not None and self.writer is not None
        head = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {self.host}\r\n"
            f"Content-Type: {content_type}\r\n"
            "Accept: application/dns-message, application/dns-json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"User-Agent: ghx/{config.VERSION}\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("latin-1")
        self.writer.write(head + body)
        await self.writer.drain()
        status, headers = await _read_head(self.reader)
        if status != 200:
            raise DnsError(f"HTTP {status}")
        length = headers.get("content-length", "")
        if length.isdigit():
            data = await self.reader.readexactly(int(length))
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            data = await _read_chunked(self.reader)
        else:
            data = await self.reader.read()
            self.close()
        self.at = time.monotonic()
        return data
    async def wire(self, query: bytes, timeout: float) -> bytes:
        async with self.lock:
            try:
                return await self._post(
                    self.path, query, "application/dns-message", timeout
                )
            except (DnsError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                self.close()
                return await self._post(
                    self.path, query, "application/dns-message", timeout
                )
    async def _json(self, domain: str, timeout: float, qtype: int = _QUERY_TYPE_A) -> bytes:
        separator = "&" if "?" in self.path else "?"
        record = "AAAA" if qtype == _QUERY_TYPE_AAAA else "A"
        path = f"{self.path}{separator}name={domain}&type={record}"
        if not self.alive():
            await self._connect(timeout)
        assert self.reader is not None and self.writer is not None
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {self.host}\r\n"
            "Accept: application/dns-json\r\n"
            f"User-Agent: ghx/{config.VERSION}\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("latin-1")
        self.writer.write(request)
        await self.writer.drain()
        status, headers = await _read_head(self.reader)
        if status != 200:
            raise DnsError(f"HTTP {status}")
        length = headers.get("content-length", "")
        if length.isdigit():
            data = await self.reader.readexactly(int(length))
        else:
            data = await self.reader.read()
            self.close()
        self.at = time.monotonic()
        return data
    async def json(self, domain: str, timeout: float, qtype: int = _QUERY_TYPE_A) -> bytes:
        async with self.lock:
            try:
                return await self._json(domain, timeout, qtype)
            except (DnsError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                self.close()
                return await self._json(domain, timeout, qtype)
async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    out = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError as exc:
            raise DnsError("DoH 分块长度异常") from exc
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    return bytes(out)
        out += await reader.readexactly(size)
        await reader.readexactly(2)
def _server_family(server: str) -> int:
    return socket.AF_INET6 if ":" in server else socket.AF_INET
class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue = asyncio.Queue()
    def datagram_received(self, data: bytes, addr) -> None:
        self.queue.put_nowait((data, addr))
    def error_received(self, exc: Exception) -> None:
        self.queue.put_nowait(exc)
    def connection_lost(self, exc: Exception | None) -> None:
        self.queue.put_nowait(None)
class _UdpClient:
    def __init__(self, transport, protocol: _UdpProtocol) -> None:
        self.transport = transport
        self.protocol = protocol
    @classmethod
    async def open(cls, family: int) -> "_UdpClient":
        loop = asyncio.get_running_loop()
        protocol = _UdpProtocol()
        local = ("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol, local_addr=local
        )
        return cls(transport, protocol)
    def sendto(self, data: bytes, addr) -> None:
        self.transport.sendto(data, addr)
    async def recvfrom(self, timeout: float):
        item = await asyncio.wait_for(self.protocol.queue.get(), timeout)
        if item is None:
            raise ConnectionError("UDP 连接已关闭")
        if isinstance(item, BaseException):
            raise item
        return item
    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.transport.close()
def _same_address(left: str, right: str) -> bool:
    try:
        return ipaddress.ip_address(left) == ipaddress.ip_address(right)
    except ValueError:
        return left == right
async def _udp_query(
    server: str, domain: str, timeout: float, qtype: int = _QUERY_TYPE_A
) -> tuple[list[str], float]:
    tid, query = _build_query(domain, qtype)
    loop = asyncio.get_running_loop()
    client = await _UdpClient.open(_server_family(server))
    try:
        deadline = loop.time() + timeout
        for attempt in range(2):
            if loop.time() >= deadline:
                break
            client.sendto(query, (server, 53))
            attempt_deadline = min(deadline, loop.time() + max(0.05, timeout * 0.5))
            while True:
                left = attempt_deadline - loop.time()
                if left <= 0:
                    break
                try:
                    data, addr = await client.recvfrom(left)
                except asyncio.TimeoutError:
                    break
                if addr and not _same_address(str(addr[0]), server):
                    continue
                try:
                    addresses, ttl, truncated = _parse_response(data, tid, qtype)
                except DnsError:
                    continue
                if truncated:
                    remaining = max(0.05, deadline - loop.time())
                    return await _tcp_query(server, domain, remaining, qtype)
                return addresses, ttl
        raise asyncio.TimeoutError(f"{server} 无响应")
    finally:
        client.close()
async def _tcp_query(
    server: str, domain: str, timeout: float, qtype: int = _QUERY_TYPE_A
) -> tuple[list[str], float]:
    tid, query = _build_query(domain, qtype)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(server, 53), timeout
    )
    try:
        writer.write(struct.pack(">H", len(query)) + query)
        await writer.drain()
        size = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), timeout))[0]
        data = await asyncio.wait_for(reader.readexactly(size), timeout)
    finally:
        with contextlib.suppress(Exception):
            writer.close()
    addresses, ttl, _truncated = _parse_response(data, tid, qtype)
    return addresses, ttl
async def _plain_query(
    server: str, domain: str, timeout: float, qtype: int = _QUERY_TYPE_A
) -> tuple[list[str], float]:
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        return await _udp_query(server, domain, max(0.2, timeout * 0.5), qtype)
    except (OSError, DnsError, asyncio.TimeoutError):
        left = max(0.2, timeout - (loop.time() - started))
        return await _tcp_query(server, domain, left, qtype)
async def _system_query(
    domain: str, qtype: int = _QUERY_TYPE_A
) -> tuple[list[str], float]:
    loop = asyncio.get_running_loop()
    family = socket.AF_INET6 if qtype == _QUERY_TYPE_AAAA else socket.AF_INET
    try:
        infos = await loop.getaddrinfo(
            domain, None, family=family, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        raise DnsError(f"系统解析失败: {exc}") from exc
    if qtype == _QUERY_TYPE_AAAA:
        addresses = [info[4][0] for info in infos if is_public_ipv6(info[4][0])]
    else:
        addresses = [info[4][0] for info in infos if is_public_ipv4(info[4][0])]
    return addresses, config.DNS_TTL_MIN * 2
class DnsClient:
    def __init__(self, timeout: float = config.DNS_RESOLVE_TIMEOUT) -> None:
        self.timeout = timeout
        self._lookups: dict[tuple[str, str, int], tuple[list[str], float]] = {}
        self._state: dict[str, tuple[bool, float]] = {}
        self._strikes: dict[str, int] = {}
        self._locks: dict[tuple[str, str, int], asyncio.Lock] = {}
        self._generation: tuple | None = None
        self._doh: dict[str, _DohClient] = {}
    def _current_servers(self) -> list[tuple[str, str]]:
        entries = tuple(config.DNS_SERVERS or ())
        generation = (entries, bool(config.DNS_FALLBACK_SYSTEM))
        if generation != self._generation:
            self._generation = generation
            self._lookups.clear()
            self._state.clear()
            self._strikes.clear()
        servers: list[tuple[str, str]] = []
        seen: set[str] = set()
        for endpoint in entries:
            endpoint = str(endpoint).strip()
            if not endpoint:
                continue
            name = SYSTEM_SERVER if endpoint.lower() == SYSTEM_SERVER else _NAME_BY_ENDPOINT.get(endpoint, endpoint)
            if name in seen:
                continue
            seen.add(name)
            servers.append((name, endpoint))
        if not servers:
            servers.append((SYSTEM_SERVER, SYSTEM_SERVER))
        return servers
    def _available(self, server: str) -> bool:
        hit = self._state.get(server)
        if hit is None:
            return True
        ok, expires = hit
        if time.monotonic() > expires:
            self._state.pop(server, None)
            self._strikes.pop(server, None)
            return True
        return ok
    def _mark(self, server: str, ok: bool) -> None:
        now = time.monotonic()
        if ok:
            self._strikes[server] = 0
            self._state[server] = (True, now + config.STATE_TTL)
            return
        strikes = min(8, self._strikes.get(server, 0) + 1)
        self._strikes[server] = strikes
        cooldown = min(
            config.FAILURE_COOLDOWN_MAX,
            config.STATE_TTL_BAD * (2 ** (strikes - 1)) / 2,
        )
        self._state[server] = (False, now + cooldown)
    def servers(self) -> list[str]:
        return [name for name, _ in DOH_SERVERS] + [name for name, _ in PLAIN_SERVERS] + [
            SYSTEM_SERVER
        ]
    def invalidate(self, domain: str) -> None:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return
        for key in [k for k in self._lookups if k[1] == domain]:
            self._lookups.pop(key, None)
    def close(self) -> None:
        for client in list(self._doh.values()):
            with contextlib.suppress(Exception):
                client.close()
        self._doh.clear()
    async def _lookup(
        self, name: str, endpoint: str, domain: str, qtype: int = _QUERY_TYPE_A
    ) -> list[str]:
        key = (name, domain, qtype)
        hit = self._lookups.get(key)
        if hit is not None and time.monotonic() < hit[1]:
            return hit[0]
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            hit = self._lookups.get(key)
            if hit is not None and time.monotonic() < hit[1]:
                return hit[0]
            try:
                if name == SYSTEM_SERVER:
                    addresses, ttl = await asyncio.wait_for(
                        _system_query(domain, qtype), self.timeout
                    )
                elif endpoint.startswith(("http://", "https://")):
                    addresses, ttl = await asyncio.wait_for(
                        self._doh_query(endpoint, domain, qtype), self.timeout
                    )
                else:
                    addresses, ttl = await asyncio.wait_for(
                        _plain_query(endpoint, domain, self.timeout, qtype),
                        self.timeout,
                    )
            except asyncio.TimeoutError as exc:
                if endpoint.startswith(("http://", "https://")):
                    client = self._doh.get(endpoint)
                    if client is not None:
                        client.close()
                self._mark(name, False)
                raise DnsError(f"{name}: 超时") from exc
            except Exception as exc:
                if endpoint.startswith(("http://", "https://")):
                    client = self._doh.get(endpoint)
                    if client is not None:
                        client.close()
                self._mark(name, False)
                raise DnsError(f"{name}: {exc}") from exc
            self._mark(name, True)
            if addresses:
                ttl = max(config.DNS_TTL_MIN, min(config.DNS_TTL_MAX, ttl))
                self._lookups[key] = (addresses, time.monotonic() + ttl)
            else:
                self._lookups[key] = (addresses, time.monotonic() + config.DNS_EMPTY_TTL)
            if len(self._lookups) > 4096:
                self._lookups.clear()
                for item in [k for k, lock in self._locks.items() if not lock.locked()]:
                    self._locks.pop(item, None)
            return addresses
    async def _doh_query(
        self, endpoint: str, domain: str, qtype: int = _QUERY_TYPE_A
    ) -> tuple[list[str], float]:
        client = self._doh.get(endpoint)
        if client is None:
            client = self._doh[endpoint] = _DohClient(endpoint)
        tid, query = _build_query(domain, qtype)
        try:
            data = await client.wire(query, self.timeout)
            addresses, ttl, _truncated = _parse_response(data, tid, qtype)
            return addresses, ttl
        except Exception as wire_error:
            with contextlib.suppress(Exception):
                raw = await client.json(domain, self.timeout, qtype)
                payload = json.loads(raw.decode("utf-8", "replace"))
                return _parse_json(payload, qtype)
            raise wire_error
    async def _collect(
        self,
        targets: list[tuple[str, str]],
        domain: str,
        qtype: int = _QUERY_TYPE_A,
    ) -> list[str]:
        if not targets:
            return []
        had_cache = any((name, domain, qtype) in self._lookups for name, _ in targets)
        grace = 0.15 if had_cache else RESOLVE_GRACE
        tasks = {
            asyncio.create_task(self._lookup(name, endpoint, domain, qtype)): name
            for name, endpoint in targets
        }
        seen: dict[str, None] = {}
        deadline = time.monotonic() + self.timeout
        grace_deadline: float | None = None
        pending = set(tasks)
        try:
            while pending:
                now = time.monotonic()
                limit = deadline
                if grace_deadline is not None:
                    limit = min(limit, grace_deadline)
                if now >= limit:
                    break
                done, pending = await asyncio.wait(
                    pending, timeout=limit - now, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    if task.cancelled() or task.exception() is not None:
                        continue
                    for ip in task.result():
                        seen.setdefault(ip, None)
                if seen and grace_deadline is None:
                    grace_deadline = time.monotonic() + grace
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        return list(seen)
    async def resolve(self, domain: str, qtype: int = _QUERY_TYPE_A) -> list[str]:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return []
        servers = self._current_servers()
        healthy = [item for item in servers if self._available(item[0])]
        if not healthy:
            servers.sort(key=lambda item: self._state.get(item[0], (True, 0.0))[1])
            healthy = servers[:2]
        addresses = await self._collect(healthy, domain, qtype)
        if addresses:
            return addresses
        tried_system = any(name == SYSTEM_SERVER for name, _ in healthy)
        if config.DNS_FALLBACK_SYSTEM and not tried_system:
            addresses = await self._collect(
                [(SYSTEM_SERVER, SYSTEM_SERVER)], domain, qtype
            )
        return addresses
    async def resolve6(self, domain: str) -> list[str]:
        return await self.resolve(domain, _QUERY_TYPE_AAAA)
    async def ipv6_supported(self, probe: str = "dns.google") -> bool:
        try:
            return bool(await asyncio.wait_for(self.resolve6(probe), self.timeout))
        except (asyncio.TimeoutError, DnsError, OSError):
            return False
    async def check_servers(self, domain: str = "github.com") -> list[tuple[str, bool]]:
        servers = self._current_servers()
        async def one(name: str, endpoint: str) -> tuple[str, bool]:
            try:
                addresses = await asyncio.wait_for(
                    self._lookup(name, endpoint, domain), self.timeout + 1.0
                )
                return name, bool(addresses)
            except (asyncio.TimeoutError, DnsError, OSError):
                return name, False
        return list(await asyncio.gather(*(one(n, e) for n, e in servers)))
