from __future__ import annotations
import asyncio
import contextlib
import socket
import time
import unittest
import config
import server
from server import GhxServer, ProxyError, Request, Response
def _make_server(domain: str = "test.local") -> tuple[GhxServer, object]:
    domain_set = config.DomainSet({domain: config.DomainConfig()})
    resolver = _FakeResolver()
    server = GhxServer(resolver, _FakeCerts(), domain_set)
    return server, resolver
class _FakeResolver:
    def __init__(self, ip: str = "127.0.0.1") -> None:
        self.ip = ip
        self.invalidated: list[str] = []
    async def resolve(self, host: str, port: int = 443):
        yield self.ip
    def invalidate(self, host: str) -> None:
        self.invalidated.append(host)
class _FakeCerts:
    def client_context(self):
        raise AssertionError("明文路径不应创建客户端 TLS 上下文")
class RequestParsingTest(unittest.TestCase):
    def test_origin_form_uses_host_header(self) -> None:
        head = (
            b"GET /a?b=1 HTTP/1.1\r\nHost: Example.COM:8443\r\n"
            b"Connection: close\r\n\r\n"
        )
        request = Request.parse(head)
        self.assertEqual(request.host, "example.com")
        self.assertEqual(request.port, 8443)
        self.assertEqual(request.path, "/a?b=1")
        self.assertFalse(request.keep_alive)
    def test_absolute_form_overrides_host(self) -> None:
        head = (
            b"GET https://raw.githubusercontent.com/x/y HTTP/1.1\r\n"
            b"Host: raw.githubusercontent.com\r\n\r\n"
        )
        request = Request.parse(head, default_scheme="http", default_port=80)
        self.assertEqual(request.scheme, "https")
        self.assertEqual(request.host, "raw.githubusercontent.com")
        self.assertEqual(request.port, 443)
        self.assertEqual(request.path, "/x/y")
        self.assertTrue(request.keep_alive)
    def test_ipv6_host_header(self) -> None:
        head = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n"
        request = Request.parse(head)
        self.assertEqual(request.host, "2001:db8::1")
        self.assertEqual(request.port, 8080)
    def test_http10_keep_alive(self) -> None:
        head = b"GET / HTTP/1.0\r\nHost: a.github.com\r\nConnection: keep-alive\r\n\r\n"
        self.assertTrue(Request.parse(head).keep_alive)
    def test_conflicting_content_length_is_rejected(self) -> None:
        head = (
            b"POST / HTTP/1.1\r\nHost: a.github.com\r\n"
            b"Content-Length: 5\r\nContent-Length: 6\r\n\r\n"
        )
        with self.assertRaises(ProxyError) as caught:
            Request.parse(head)
        self.assertEqual(caught.exception.status, 400)
    def test_duplicate_identical_content_length_is_fine(self) -> None:
        head = (
            b"POST / HTTP/1.1\r\nHost: a.github.com\r\n"
            b"Content-Length: 5\r\nContent-Length: 5\r\n\r\n"
        )
        self.assertEqual(Request.parse(head).body_framing, ("length", 5))
class HostsGapTest(unittest.TestCase):
    def _server(self) -> GhxServer:
        return GhxServer(None, None, config.DomainSet(), log=lambda *_a, **_kw: None)
    def test_gap_is_reported_once(self) -> None:
        server = self._server()
        server.gap_watch = True
        server.known_hosts = frozenset(("github.com",))
        seen: list[str] = []
        server.on_hosts_gap = seen.append
        server._report_gap("some-user.github.io")
        server._report_gap("some-user.github.io")
        self.assertEqual(seen, ["some-user.github.io"])
    def test_known_host_and_out_of_scope_are_not_reported(self) -> None:
        server = self._server()
        server.gap_watch = True
        server.known_hosts = frozenset(("github.com",))
        seen: list[str] = []
        server.on_hosts_gap = seen.append
        server._report_gap("github.com")
        server._report_gap("example.com")
        self.assertEqual(seen, [])
    def test_disabled_when_not_in_hosts_mode(self) -> None:
        server = self._server()
        server.gap_watch = False
        seen: list[str] = []
        server.on_hosts_gap = seen.append
        server._report_gap("some-user.github.io")
        self.assertEqual(seen, [])
    def test_missing_request_line_is_bad_request(self) -> None:
        with self.assertRaises(ProxyError):
            Request.parse(b"\r\n\r\n")
class RequestBuildTest(unittest.TestCase):
    def _build(self, head: bytes) -> str:
        return Request.parse(head).build(keep_alive=True).decode("latin-1")
    def test_hop_headers_are_dropped(self) -> None:
        text = self._build(
            b"GET / HTTP/1.1\r\nHost: a.github.com\r\nProxy-Connection: keep-alive\r\n"
            b"Keep-Alive: timeout=5\r\nTE: trailers\r\n\r\n"
        )
        lowered = text.lower()
        self.assertNotIn("proxy-connection", lowered)
        self.assertNotIn("keep-alive: timeout", lowered)
        self.assertNotIn("te:", lowered)
        self.assertIn("connection: keep-alive", lowered)
    def test_upgrade_is_forwarded(self) -> None:
        text = self._build(
            b"GET /socket HTTP/1.1\r\nHost: a.github.com\r\n"
            b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Key: abc\r\n\r\n"
        )
        lowered = text.lower()
        self.assertIn("upgrade: websocket", lowered)
        self.assertIn("connection: upgrade", lowered)
        self.assertIn("sec-websocket-key: abc", lowered)
        self.assertNotIn("connection: keep-alive", lowered)
    def test_chunked_drops_content_length(self) -> None:
        text = self._build(
            b"POST / HTTP/1.1\r\nHost: a.github.com\r\n"
            b"Transfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n"
        )
        self.assertNotIn("content-length", text.lower())
        self.assertIn("transfer-encoding: chunked", text.lower())
    def test_response_build_strips_hop_headers(self) -> None:
        head = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: keep-alive\r\n\r\n"
        )
        text = Response.parse(head).build(keep_alive=False).decode("latin-1")
        self.assertIn("connection: close", text.lower())
        self.assertIn("transfer-encoding: chunked", text.lower())
class _Upstream:
    def __init__(self) -> None:
        self.last: tuple[str, str, dict[str, str]] | None = None
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            method, target, _version = lines[0].decode("latin-1").split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if not line:
                    continue
                name, _, value = line.decode("latin-1").partition(":")
                headers[name.strip().lower()] = value.strip()
            self.last = (method, target, headers)
            if headers.get("upgrade", "").lower() == "websocket":
                writer.write(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                )
                await writer.drain()
                while True:
                    data = await reader.read(4096)
                    if not data:
                        return
                    writer.write(data)
                    await writer.drain()
            elif target.startswith("/chunked"):
                out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                for part in (b"hello ", b"chunked ", b"world"):
                    out += f"{len(part):x}\r\n".encode() + part + b"\r\n"
                out += b"0\r\n\r\n"
                writer.write(out)
                await writer.drain()
            elif target.startswith("/echo"):
                length = int(headers.get("content-length", "0"))
                body = await reader.readexactly(length) if length else b""
                payload = b"got:" + body
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload
                )
                await writer.drain()
            else:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nplain-ok")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
class ProxyEndToEndTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.upstream = _Upstream()
        self.up_port = await self.upstream.start()
        self.server, self.resolver = _make_server()
        self.ports = await self.server.start(proxy_only=True)
        self.proxy_port = self.ports["proxy"]
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
    async def _send(self, raw: bytes, *, expect_more: bool = False) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
        try:
            writer.write(raw)
            await writer.drain()
            if expect_more:
                return b""
            return await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    def _get(self, path: str, extra: bytes = b"") -> bytes:
        return (
            f"GET http://test.local:{self.up_port}{path} HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n".encode()
            + extra
            + b"\r\n"
        )
    async def test_plain_get_is_relayed(self) -> None:
        data = await self._send(self._get("/plain"))
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        self.assertTrue(data.endswith(b"plain-ok"))
        self.assertEqual(self.upstream.last[1], "/plain")
        self.assertGreater(self.server.stats.bytes_down, 0)
    async def test_chunked_response_is_reassembled(self) -> None:
        data = await self._send(self._get("/chunked"))
        self.assertIn(b"transfer-encoding: chunked", data.lower())
        body = data.split(b"\r\n\r\n", 1)[1]
        self.assertIn(b"hello ", body)
        self.assertIn(b"chunked ", body)
        self.assertTrue(body.endswith(b"0\r\n\r\n"))
        self.assertLess(body.index(b"hello"), body.index(b"chunked"))
    async def test_request_body_is_forwarded(self) -> None:
        body = b"payload"
        raw = (
            f"POST http://test.local:{self.up_port}/echo HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        data = await self._send(raw)
        self.assertTrue(data.endswith(b"got:payload"))
    async def test_expect_continue_is_answered_before_body(self) -> None:
        body = b"payload"
        raw = (
            f"POST http://test.local:{self.up_port}/echo HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\n"
            f"Content-Length: {len(body)}\r\nExpect: 100-continue\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + body
        data = await self._send(raw)
        self.assertIn(b"100 Continue", data)
        self.assertTrue(data.endswith(b"got:payload"))
    async def test_websocket_upgrade_is_tunnelled(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy_port)
        try:
            writer.write(
                f"GET http://test.local:{self.up_port}/ws HTTP/1.1\r\n"
                f"Host: test.local:{self.up_port}\r\n".encode()
                + b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + b"Sec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n\r\n"
            )
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            self.assertIn(b"101", head)
            writer.write(b"ping")
            await writer.drain()
            echoed = await asyncio.wait_for(reader.readexactly(4), timeout=5)
            self.assertEqual(echoed, b"ping")
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    async def test_foreign_host_is_refused(self) -> None:
        raw = (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Connection: close\r\n\r\n"
        )
        data = await self._send(raw)
        self.assertIn(b"403", data.split(b"\r\n", 1)[0])
    async def test_connect_to_foreign_host_is_refused(self) -> None:
        raw = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        data = await self._send(raw)
        self.assertIn(b"403", data.split(b"\r\n", 1)[0])
    async def test_pac_is_served(self) -> None:
        raw = b"GET /proxy.pac HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\n\r\n"
        data = await self._send(raw)
        self.assertIn(b"FindProxyForURL", data)
        self.assertIn(b"PROXY 127.0.0.1:", data)
    async def test_oversized_header_gets_431(self) -> None:
        filler = b"X-Pad: " + b"a" * (config.MAX_HEADER + 1024) + b"\r\n"
        raw = b"GET /plain HTTP/1.1\r\nHost: test.local\r\n" + filler + b"\r\n"
        data = await self._send(raw)
        self.assertIn(b"431", data.split(b"\r\n", 1)[0])
class _FlakyUpstream:
    def __init__(self) -> None:
        self.count = 0
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        self.count += 1
        try:
            await reader.readuntil(b"\r\n\r\n")
            if self.count == 1:
                return
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nretried"
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
class RetryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.upstream = _FlakyUpstream()
        self.up_port = await self.upstream.start()
        self.server, _resolver = _make_server()
        self.ports = await self.server.start(proxy_only=True)
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
    async def test_idempotent_request_is_retried_on_fresh_connection(self) -> None:
        raw = (
            f"GET http://test.local:{self.up_port}/retry HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        kicks: list[tuple[str, bool]] = []
        async def refresh(host, port=443, *, force=False):
            kicks.append((host, force))
            return ["127.0.0.1"]
        self.server.resolver.refresh = refresh
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["proxy"]
        )
        try:
            writer.write(raw)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        self.assertTrue(data.endswith(b"retried"))
        self.assertEqual(self.upstream.count, 2)
        self.assertEqual(self.server.stats.retries, 1)
        await asyncio.sleep(0.05)
        self.assertEqual(kicks, [("test.local", True)])
class _ResetUpstream:
    def __init__(self) -> None:
        self.conns = 0
        self.requests = 0
        self.reset_conns = 0
        self.interim_conns = 0
        self.bad_conns = 0
        self.partial_conns = 0
        self.delay_first = 0.0
        self.reset_second_on_first = False
        self.clean_after_first = False
        self.server: asyncio.AbstractServer | None = None
        self.port = 0
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        self.conns += 1
        conn_no = self.conns
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                self.requests += 1
                if conn_no <= self.interim_conns:
                    writer.write(
                        b"HTTP/1.1 103 Early Hints\r\n"
                        b"Link: </style.css>; rel=preload\r\n\r\n"
                    )
                    await writer.drain()
                    writer.transport.abort()
                    return
                if conn_no <= self.bad_conns:
                    writer.write(b"HTTP/1.1 nope\r\n\r\n")
                    await writer.drain()
                    return
                if conn_no <= self.reset_conns or (
                    self.reset_second_on_first and conn_no == 1 and self.requests >= 2
                ):
                    writer.transport.abort()
                    return
                if conn_no <= self.partial_conns:
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                        b"Connection: keep-alive\r\n\r\ngo"
                    )
                    await writer.drain()
                    await asyncio.sleep(0.05)
                    writer.transport.abort()
                    return
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                body = await reader.readexactly(length) if length else b""
                if self.delay_first and conn_no == 1:
                    await asyncio.sleep(self.delay_first)
                payload = b"got:" + body
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                    b"Connection: keep-alive\r\n\r\n" % len(payload) + payload
                )
                await writer.drain()
                if self.clean_after_first and conn_no == 1:
                    return
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
async def _read_message(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    body = await asyncio.wait_for(reader.readexactly(length), 5) if length else b""
    return head + body
class ResetRetryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._old = {
            name: getattr(config, name)
            for name in (
                "RETRY_ATTEMPTS",
                "RETRY_POOL_FREE",
                "POOL",
                "UPSTREAM_REUSE_PROBE_IDLE",
                "UPSTREAM_REUSE_PROBE_TIMEOUT",
                "POOL_MAX_REQUESTS",
                "POOL_MAX_AGE",
                "RETRY_BUDGET",
                "RETRY_NON_IDEMPOTENT_POOL",
                "HEDGE_RESPONSE",
                "HEDGE_RESPONSE_DELAY",
                "BUFFER_RESPONSE_MAX",
            )
        }
        config.RETRY_ATTEMPTS = 2
        config.RETRY_POOL_FREE = 2
        config.POOL = True
        config.RETRY_BUDGET = 20.0
        config.RETRY_NON_IDEMPOTENT_POOL = True
        config.HEDGE_RESPONSE = False
        config.HEDGE_RESPONSE_DELAY = 0.8
        config.BUFFER_RESPONSE_MAX = 64 * 1024
        self.upstream = _ResetUpstream()
        self.up_port = await self.upstream.start()
        self.server, _resolver = _make_server()
        self.ports = await self.server.start(proxy_only=True)
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
        for name, value in self._old.items():
            setattr(config, name, value)
    async def _send(self, raw: bytes, *, keep_open: bool = False):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["proxy"]
        )
        writer.write(raw)
        await writer.drain()
        if keep_open:
            return reader, writer
        try:
            data = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        return data
    async def test_get_recovers_after_repeated_upstream_resets(self) -> None:
        self.upstream.reset_conns = 2
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(self.upstream.conns, 3)
        self.assertGreaterEqual(self.server.stats.retries, 2)
    async def test_post_recovers_when_reused_upstream_resets(self) -> None:
        self.upstream.reset_second_on_first = True
        host = f"Host: test.local:{self.up_port}\r\n"
        first = (
            f"POST http://test.local:{self.up_port}/first HTTP/1.1\r\n{host}"
            "Content-Length: 3\r\nConnection: keep-alive\r\n\r\nabc"
        ).encode()
        second = (
            f"POST http://test.local:{self.up_port}/second HTTP/1.1\r\n{host}"
            "Content-Length: 7\r\nConnection: close\r\n\r\npayload"
        ).encode()
        reader, writer = await self._send(first, keep_open=True)
        try:
            first_reply = await _read_message(reader)
            self.assertTrue(first_reply.startswith(b"HTTP/1.1 200"))
            self.assertTrue(first_reply.endswith(b"got:abc"))
            writer.write(second)
            await writer.drain()
            second_reply = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.assertTrue(second_reply.startswith(b"HTTP/1.1 200"), second_reply[:80])
        self.assertTrue(second_reply.endswith(b"got:payload"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_interim_response_is_buffered_until_final(self) -> None:
        self.upstream.interim_conns = 1
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertNotIn(b"103", data)
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_bad_upstream_response_is_retried(self) -> None:
        self.upstream.bad_conns = 1
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_transient_open_failure_is_retried(self) -> None:
        real_open = self.server._open_upstream
        calls = {"n": 0}
        async def flaky(host, scheme, port, *, skip_pool=False):
            calls["n"] += 1
            if calls["n"] <= 2:
                raise ProxyError(502, "无法连接 test.local（连接重置）", retryable=True)
            return await real_open(host, scheme, port, skip_pool=skip_pool)
        self.server._open_upstream = flaky
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(calls["n"], 3)
        self.assertGreaterEqual(self.server.stats.retries, 2)
    async def test_non_retryable_open_failure_is_not_retried(self) -> None:
        real_open = self.server._open_upstream
        calls = {"n": 0}
        async def denied(host, scheme, port, *, skip_pool=False):
            calls["n"] += 1
            raise ProxyError(403, "test.local 不在加速范围内")
        self.server._open_upstream = denied
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 403"), data[:80])
        self.assertEqual(calls["n"], 1)
        self.server._open_upstream = real_open
    async def test_reused_connection_is_probed_before_request(self) -> None:
        config.UPSTREAM_REUSE_PROBE_IDLE = 0.0
        config.UPSTREAM_REUSE_PROBE_TIMEOUT = 0.02
        real_probe = self.server._probe_upstream_alive
        probes = {"n": 0}
        async def spy(upstream, timeout=None, *, reject_data=False):
            if reject_data:
                probes["n"] += 1
            return await real_probe(upstream, timeout, reject_data=reject_data)
        self.server._probe_upstream_alive = spy
        host = f"Host: test.local:{self.up_port}\r\n"
        reader, writer = await self._send(
            f"GET http://test.local:{self.up_port}/a HTTP/1.1\r\n{host}"
            "Connection: keep-alive\r\n\r\n".encode(),
            keep_open=True,
        )
        try:
            first_reply = await _read_message(reader)
            self.assertTrue(first_reply.startswith(b"HTTP/1.1 200"))
            writer.write(
                f"GET http://test.local:{self.up_port}/b HTTP/1.1\r\n{host}"
                "Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            second_reply = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.assertTrue(second_reply.startswith(b"HTTP/1.1 200"), second_reply[:80])
        self.assertGreaterEqual(probes["n"], 1)
    async def test_upstream_connection_rotates_at_request_limit(self) -> None:
        config.POOL_MAX_REQUESTS = 1
        host = f"Host: test.local:{self.up_port}\r\n"
        reader, writer = await self._send(
            f"GET http://test.local:{self.up_port}/a HTTP/1.1\r\n{host}"
            "Connection: keep-alive\r\n\r\n".encode(),
            keep_open=True,
        )
        try:
            first_reply = await _read_message(reader)
            self.assertTrue(first_reply.startswith(b"HTTP/1.1 200"))
            writer.write(
                f"GET http://test.local:{self.up_port}/b HTTP/1.1\r\n{host}"
                "Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            second_reply = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.assertTrue(second_reply.startswith(b"HTTP/1.1 200"), second_reply[:80])
        self.assertEqual(self.upstream.conns, 2)
    async def test_clean_idle_close_on_reused_connection_is_free_retry(self) -> None:
        config.RETRY_ATTEMPTS = 1
        config.RETRY_POOL_FREE = 0
        self.upstream.clean_after_first = True
        host = f"Host: test.local:{self.up_port}\r\n"
        reader, writer = await self._send(
            f"POST http://test.local:{self.up_port}/first HTTP/1.1\r\n{host}"
            "Content-Length: 3\r\nConnection: keep-alive\r\n\r\nabc".encode(),
            keep_open=True,
        )
        try:
            first_reply = await _read_message(reader)
            self.assertTrue(first_reply.startswith(b"HTTP/1.1 200"))
            writer.write(
                f"POST http://test.local:{self.up_port}/second HTTP/1.1\r\n{host}"
                "Content-Length: 7\r\nConnection: close\r\n\r\npayload".encode()
            )
            await writer.drain()
            second_reply = await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.assertTrue(second_reply.startswith(b"HTTP/1.1 200"), second_reply[:80])
        self.assertTrue(second_reply.endswith(b"got:payload"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_non_idempotent_post_retries_when_enabled(self) -> None:
        self.upstream.reset_conns = 1
        host = f"Host: test.local:{self.up_port}\r\n"
        raw = (
            f"POST http://test.local:{self.up_port}/submit HTTP/1.1\r\n{host}"
            "Content-Length: 7\r\nConnection: close\r\n\r\npayload"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:payload"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_non_idempotent_retry_can_be_disabled(self) -> None:
        config.RETRY_NON_IDEMPOTENT_POOL = False
        self.upstream.reset_conns = 1
        host = f"Host: test.local:{self.up_port}\r\n"
        raw = (
            f"POST http://test.local:{self.up_port}/submit HTTP/1.1\r\n{host}"
            "Content-Length: 7\r\nConnection: close\r\n\r\npayload"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 502"), data[:80])
        self.assertEqual(self.upstream.conns, 1)
    async def test_retry_budget_limits_retries(self) -> None:
        config.RETRY_BUDGET = 0.0001
        self.upstream.reset_conns = 1
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 502"), data[:80])
        self.assertEqual(self.upstream.conns, 1)
    async def test_small_response_buffer_retries_mid_body_reset(self) -> None:
        config.BUFFER_RESPONSE_MAX = 64 * 1024
        self.upstream.partial_conns = 1
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_hedged_response_uses_faster_second_line(self) -> None:
        config.HEDGE_RESPONSE = True
        config.HEDGE_RESPONSE_DELAY = 0.02
        self.upstream.delay_first = 0.2
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(self.upstream.conns, 2)
        self.assertGreaterEqual(self.server.stats.hedges, 1)
        await asyncio.sleep(0.25)
    async def test_final_error_reports_retry_count(self) -> None:
        config.RETRY_ATTEMPTS = 2
        config.RETRY_POOL_FREE = 1
        self.upstream.reset_conns = 99
        raw = (
            f"GET http://test.local:{self.up_port}/page HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 502"), data[:80])
        self.assertIn("已自动重试 2 次仍失败".encode("utf-8"), data)
        self.assertEqual(self.upstream.conns, 3)
class _EchoKeepAliveUpstream:
    def __init__(self) -> None:
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            body = await reader.readexactly(length) if length else b""
            payload = b"got:" + body
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
class _BlackHole:
    def __init__(self) -> None:
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._close, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _close(self, _reader, writer) -> None:
        writer.close()
class StalePoolRetryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.upstream = _EchoKeepAliveUpstream()
        self.up_port = await self.upstream.start()
        self.hole = _BlackHole()
        self.hole_port = await self.hole.start()
        self.server, _resolver = _make_server()
        self.ports = await self.server.start(proxy_only=True)
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
        await self.hole.stop()
    async def _dead_pooled_conn(self) -> server.Conn:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.hole_port)
        conn = server.Conn(reader, writer)
        conn.host, conn.port = "test.local", self.up_port
        conn.pooled = True
        return conn
    async def _post(self) -> bytes:
        body = b"payload"
        raw = (
            f"POST http://test.local:{self.up_port}/echo HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode() + body
        reader, writer = await asyncio.open_connection("127.0.0.1", self.ports["proxy"])
        try:
            writer.write(raw)
            await writer.drain()
            return await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    async def test_post_retries_when_pooled_connection_is_dead(self) -> None:
        dead = await self._dead_pooled_conn()
        calls = {"n": 0}
        real_open = self.server._open_upstream
        async def fake_open(host, scheme, port, *, skip_pool=False):
            calls["n"] += 1
            if calls["n"] == 1:
                self.assertFalse(skip_pool)
                return dead
            self.assertTrue(skip_pool)
            return await real_open(host, scheme, port, skip_pool=skip_pool)
        self.server._open_upstream = fake_open
        data = await self._post()
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        self.assertTrue(data.endswith(b"got:payload"))
        self.assertEqual(calls["n"], 2)
        self.assertGreaterEqual(self.server.stats.retries, 1)
    async def test_dead_pool_conn_drops_the_whole_key(self) -> None:
        key = ("test.local", self.up_port)
        dead = await self._dead_pooled_conn()
        self.server.pool._idle[key] = [(time.monotonic(), dead)]
        self.server.pool.drop_key(key)
        self.assertEqual(self.server.pool.count(key), 0)
        self.assertTrue(dead.closed)
class _UploadUpstream:
    def __init__(self) -> None:
        self.conns = 0
        self.close_after_head = 0
        self.eat_chunks = 0
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _read_chunked(self, reader) -> bytes:
        body = bytearray()
        chunks = 0
        while True:
            line = await reader.readuntil(b"\r\n")
            size = int(line.strip().split(b";")[0], 16)
            if size == 0:
                await reader.readuntil(b"\r\n")
                return bytes(body)
            body += await reader.readexactly(size)
            await reader.readexactly(2)
            chunks += 1
            if self.eat_chunks and chunks >= self.eat_chunks:
                raise ConnectionError("吃掉部分分块后断开")
    async def _handle(self, reader, writer) -> None:
        self.conns += 1
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            if self.conns <= self.close_after_head:
                return
            if b"chunked" in head.lower():
                body = await self._read_chunked(reader)
            else:
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                body = await reader.readexactly(length) if length else b""
            payload = b"got:" + body
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
class UploadRetryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.upstream = _UploadUpstream()
        self.up_port = await self.upstream.start()
        self.hole = _BlackHole()
        self.hole_port = await self.hole.start()
        self.server, _resolver = _make_server()
        self.ports = await self.server.start(proxy_only=True)
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
        await self.hole.stop()
    def _chunked_post(self) -> bytes:
        return (
            f"POST http://test.local:{self.up_port}/upload HTTP/1.1\r\n"
            f"Host: test.local:{self.up_port}\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n".encode()
            + b"4\r\npayl\r\n3\r\noad\r\n0\r\n\r\n"
        )
    async def _send(self, raw: bytes) -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.ports["proxy"])
        try:
            writer.write(raw)
            await writer.drain()
            return await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    async def test_chunked_post_retries_when_pooled_connection_is_dead(self) -> None:
        dead_reader, dead_writer = await asyncio.open_connection(
            "127.0.0.1", self.hole_port
        )
        dead = server.Conn(dead_reader, dead_writer)
        dead.host, dead.port = "test.local", self.up_port
        dead.pooled = True
        calls = {"n": 0}
        real_open = self.server._open_upstream
        async def fake_open(host, scheme, port, *, skip_pool=False):
            calls["n"] += 1
            if calls["n"] == 1:
                self.assertFalse(skip_pool)
                return dead
            self.assertTrue(skip_pool)
            return await real_open(host, scheme, port, skip_pool=skip_pool)
        self.server._open_upstream = fake_open
        data = await self._send(self._chunked_post())
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        self.assertTrue(data.endswith(b"got:payload"))
        self.assertEqual(calls["n"], 2)
    async def test_probe_catches_dead_conn_before_body_is_sent(self) -> None:
        self.upstream.close_after_head = 1
        data = await self._send(self._chunked_post())
        self.assertTrue(data.startswith(b"HTTP/1.1 200"))
        self.assertTrue(data.endswith(b"got:payload"))
        self.assertEqual(self.upstream.conns, 2)
    async def test_mid_body_failure_is_not_retried(self) -> None:
        self.upstream.eat_chunks = 1
        data = await self._send(self._chunked_post())
        self.assertIn(b"502", data.split(b"\r\n", 1)[0])
        self.assertEqual(self.upstream.conns, 1)
class PersistentDownloadRetryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._old = {
            name: getattr(config, name)
            for name in ("RETRY_ATTEMPTS", "RETRY_POOL_FREE", "RETRY_BUDGET")
        }
        config.RETRY_ATTEMPTS = 1
        config.RETRY_POOL_FREE = 0
        config.RETRY_BUDGET = 0.01
        self.host = "release-assets.githubusercontent.com"
        self.upstream = _EchoKeepAliveUpstream()
        self.up_port = await self.upstream.start()
        domain_set = config.DomainSet(
            {
                self.host: config.DomainConfig(),
                "github.com": config.DomainConfig(),
                "test.local": config.DomainConfig(),
            }
        )
        self.server = GhxServer(
            _FakeResolver("127.0.0.1"), _FakeCerts(), domain_set
        )
        self.ports = await self.server.start(proxy_only=True)

        async def fast_pause(*_args, **_kwargs):
            return None

        self.server._retry_pause = fast_pause

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        await self.upstream.stop()
        for name, value in self._old.items():
            setattr(config, name, value)

    async def _send(self, raw: bytes) -> bytes:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["proxy"]
        )
        try:
            writer.write(raw)
            await writer.drain()
            return await asyncio.wait_for(reader.read(-1), timeout=5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    def test_scope_only_covers_download_requests(self) -> None:
        self.assertTrue(server._is_persistent_download_host(self.host))
        self.assertFalse(server._is_persistent_download_host("raw.githubusercontent.com"))
        release = Request.parse(
            b"GET /o/r/releases/download/v1/a.zip HTTP/1.1\r\n"
            b"Host: github.com\r\n\r\n"
        )
        page = Request.parse(
            b"GET /o/r HTTP/1.1\r\nHost: github.com\r\n\r\n"
        )
        self.assertTrue(server._is_persistent_download_request(release, True))
        self.assertFalse(server._is_persistent_download_request(page, True))
        self.assertFalse(server._is_persistent_download_request(release, False))

    async def test_download_connect_failure_retries_until_success(self) -> None:
        real_open = self.server._open_upstream
        calls = {"n": 0}

        async def flaky(host, _scheme, _port, *, skip_pool=False):
            calls["n"] += 1
            if calls["n"] <= 6:
                raise ProxyError(
                    502,
                    f"无法连接 {host}（连接超时）",
                    retryable=calls["n"] % 2 == 0,
                )
            return await real_open(
                host, "http", self.up_port, skip_pool=skip_pool
            )

        self.server._open_upstream = flaky
        raw = (
            f"GET http://{self.host}:{self.up_port}/asset HTTP/1.1\r\n"
            f"Host: {self.host}:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:120])
        self.assertNotIn(b"ghx:", data)
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(calls["n"], 7)
        self.assertGreaterEqual(self.server.stats.retries, 6)

    async def test_download_pre_response_disconnect_keeps_retrying(self) -> None:
        real_relay = self.server._relay_response
        calls = {"n": 0}

        async def flaky_relay(client, upstream, request, state, head_timeout=None):
            calls["n"] += 1
            if calls["n"] <= 5:
                state.phase = "await_response"
                raise server.PeerClosedError("上游提前关闭")
            return await real_relay(
                client, upstream, request, state, head_timeout
            )

        self.server._relay_response = flaky_relay
        raw = (
            f"GET http://{self.host}:{self.up_port}/asset HTTP/1.1\r\n"
            f"Host: {self.host}:{self.up_port}\r\nConnection: close\r\n\r\n"
        ).encode()
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:120])
        self.assertTrue(data.endswith(b"got:"))
        self.assertEqual(calls["n"], 6)

    async def test_ordinary_page_still_obeys_retry_limits(self) -> None:
        calls = {"n": 0}

        async def denied(*_args, **_kwargs):
            calls["n"] += 1
            raise ProxyError(502, "无法连接 test.local（连接超时）", retryable=True)

        self.server._open_upstream = denied
        raw = (
            b"GET http://test.local/page HTTP/1.1\r\n"
            b"Host: test.local\r\nConnection: close\r\n\r\n"
        )
        data = await self._send(raw)
        self.assertTrue(data.startswith(b"HTTP/1.1 502"), data[:80])
        self.assertEqual(calls["n"], 1)

    async def test_connect_tunnel_retries_before_200(self) -> None:
        raw_server = None

        async def serve_blob(_reader, writer):
            writer.write(b"tunnel-payload")
            await writer.drain()
            writer.close()

        raw_server = await asyncio.start_server(serve_blob, "127.0.0.1", 0)
        raw_port = raw_server.sockets[0].getsockname()[1]
        real_open_stream = self.server._open_stream
        calls = {"n": 0}

        async def flaky_stream(host, port, *, tls=False):
            calls["n"] += 1
            if calls["n"] <= 5:
                raise ProxyError(502, f"无法连接 {host}（连接超时）", retryable=True)
            reader, writer = await asyncio.open_connection("127.0.0.1", raw_port)
            conn = server.Conn(reader, writer)
            conn.host, conn.port = host, port
            return conn

        self.server._open_stream = flaky_stream
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["proxy"]
        )
        try:
            writer.write(
                f"CONNECT {self.host}:443 HTTP/1.1\r\n"
                f"Host: {self.host}:443\r\n\r\n".encode()
            )
            await writer.drain()
            head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=5
            )
            self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
            payload = await asyncio.wait_for(reader.read(-1), timeout=5)
            self.assertEqual(payload, b"tunnel-payload")
            self.assertEqual(calls["n"], 6)
            self.assertEqual(self.server.stats.retries, 5)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            raw_server.close()
            await raw_server.wait_closed()
            self.server._open_stream = real_open_stream


class PacTextTest(unittest.TestCase):
    def test_patterns_become_sh_exp_match(self) -> None:
        server, _ = _make_server()
        server.ports = {"proxy": 12345}
        text = server.pac_text()
        self.assertIn("PROXY 127.0.0.1:12345", text)
        self.assertIn("shExpMatch(host, 'test.local')", text)
        self.assertIn("return 'DIRECT';", text)
if __name__ == "__main__":
    unittest.main()
class HttpToHttpsTest(unittest.TestCase):
    def _request(self) -> "server.Request":
        head = b"GET /owner/repo/info/refs HTTP/1.1\r\nHost: github.com\r\n\r\n"
        return server.Request.parse(head, default_scheme="http", default_port=80)
    def setUp(self) -> None:
        self._old = config.HTTP_TO_HTTPS
        self.domain_set = config.DomainSet({"github.com": config.DomainConfig()})
    def tearDown(self) -> None:
        config.HTTP_TO_HTTPS = self._old
    def test_upgrade_when_enabled(self) -> None:
        config.HTTP_TO_HTTPS = True
        request = self._request()
        self.assertTrue(server.upgrade_to_https(request, self.domain_set))
        self.assertEqual(request.scheme, "https")
        self.assertEqual(request.port, 443)
    def test_no_upgrade_when_disabled(self) -> None:
        config.HTTP_TO_HTTPS = False
        request = self._request()
        self.assertFalse(server.upgrade_to_https(request, self.domain_set))
        self.assertEqual(request.scheme, "http")
    def test_out_of_scope_domain_untouched(self) -> None:
        config.HTTP_TO_HTTPS = True
        head = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        request = server.Request.parse(head, default_scheme="http", default_port=80)
        self.assertFalse(server.upgrade_to_https(request, self.domain_set))
        self.assertEqual(request.scheme, "http")
    def test_https_request_untouched(self) -> None:
        config.HTTP_TO_HTTPS = True
        head = b"GET / HTTP/1.1\r\nHost: github.com\r\n\r\n"
        request = server.Request.parse(head, default_scheme="https", default_port=443)
        self.assertFalse(server.upgrade_to_https(request, self.domain_set))
        self.assertEqual(request.scheme, "https")
class ProxyPortPickTest(unittest.TestCase):
    def _ghx(self) -> "GhxServer":
        ghx = GhxServer.__new__(GhxServer)
        ghx._log = lambda *_a, **_k: None
        return ghx
    def test_fixed_port_wins_when_free(self) -> None:
        old = (config.PROXY_PORT, config.PROXY_PORT_BASE)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                free = probe.getsockname()[1]
            config.PROXY_PORT = free
            port = self._ghx()._pick_proxy_port(set())
            self.assertEqual(port, free)
        finally:
            config.PROXY_PORT, config.PROXY_PORT_BASE = old
    def test_busy_fixed_port_falls_back(self) -> None:
        old = (config.PROXY_PORT, config.PROXY_PORT_BASE)
        try:
            config.PROXY_PORT_BASE = 39457
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
                busy.bind(("127.0.0.1", 0))
                busy.listen(1)
                taken = busy.getsockname()[1]
                config.PROXY_PORT = taken
                port = self._ghx()._pick_proxy_port(set())
                self.assertNotEqual(port, taken)
        finally:
            config.PROXY_PORT, config.PROXY_PORT_BASE = old


class _DummyWriter:
    def __init__(self) -> None:
        self.closed = False

    def get_extra_info(self, _name):
        return None

    def close(self) -> None:
        self.closed = True


class _DialFallbackTest(unittest.IsolatedAsyncioTestCase):
    def _server(self, host: str) -> GhxServer:
        from unittest import mock
        certs = mock.Mock()
        certs.client_context.return_value = object()
        domain_set = config.DomainSet(
            {host: config.DomainConfig(tls_sni=False, tls_ignore_name_mismatch=True)}
        )
        return GhxServer(_FakeResolver("127.0.0.1"), certs, domain_set)

    async def test_dial_retries_domain_sni_after_no_sni_handshake_timeout(self) -> None:
        host = "release-assets.githubusercontent.com"
        proxy = self._server(host)
        writers: list[_DummyWriter] = []
        seen_sni: list[str | None] = []

        async def fake_open(*_args, **_kwargs):
            writer = _DummyWriter()
            writers.append(writer)
            return object(), writer

        class FakeTls:
            def __init__(self, *_args, server_hostname=None, **_kwargs) -> None:
                self.sni = server_hostname
                self.peer_cert = lambda: object()

            async def handshake(self, _timeout) -> None:
                seen_sni.append(self.sni)
                if self.sni is None:
                    raise asyncio.TimeoutError()

        from unittest import mock
        with (
            mock.patch("asyncio.open_connection", new=fake_open),
            mock.patch.object(server, "TlsStream", FakeTls),
            mock.patch.object(GhxServer, "_verify_peer", staticmethod(lambda *_a: None)),
        ):
            conn = await proxy._dial(host, "185.199.108.133", 443, True, proxy.domain_set.config_or_default(host))

        self.assertIsNotNone(conn)
        self.assertEqual(seen_sni, [None, host])
        self.assertTrue(writers[0].closed)
        self.assertFalse(writers[1].closed)

    async def test_dial_does_not_retry_sni_when_tcp_connect_fails(self) -> None:
        host = "release-assets.githubusercontent.com"
        proxy = self._server(host)
        calls = 0

        async def fake_open(*_args, **_kwargs):
            nonlocal calls
            calls += 1
            raise OSError("tcp connect failed")

        from unittest import mock
        with mock.patch("asyncio.open_connection", new=fake_open):
            with self.assertRaises(OSError):
                await proxy._dial(host, "185.199.108.133", 443, True, proxy.domain_set.config_or_default(host))
        self.assertEqual(calls, 1)

    async def test_open_stream_dials_fresh_candidates_after_first_round_budget_ran_out(self) -> None:
        host = "release-assets.githubusercontent.com"
        ipv6 = "2606:50c0:8001::154"
        cfg = config.DomainConfig(tls_sni=False)
        proxy = GhxServer(None, None, config.DomainSet({host: cfg}))

        class Resolver:
            async def resolve(self, _host, _port=443):
                yield "185.199.108.133"

            async def refresh(self, _host, _port=443, force=False):
                return [ipv6]

            def note_failure(self, *_args, **_kwargs):
                pass

        proxy.resolver = Resolver()
        calls: list[list[str]] = []
        sentinel = object()

        async def fake_race(_host, tries, _port, _tls, _cfg):
            calls.append(list(tries))
            if len(calls) == 1:
                await asyncio.sleep(30)
            return sentinel, []

        old_timeout = config.CONNECT_TIMEOUT
        config.CONNECT_TIMEOUT = 2.0
        from unittest import mock
        try:
            with mock.patch.object(proxy, "_race", new=fake_race):
                got = await proxy._open_stream(host, 443, tls=True)
        finally:
            config.CONNECT_TIMEOUT = old_timeout

        self.assertIs(got, sentinel)
        self.assertEqual(calls, [["185.199.108.133"], [ipv6]])


class _RaceOverflowTest(unittest.IsolatedAsyncioTestCase):
    async def test_race_escalates_beyond_width_when_first_two_stall(self) -> None:
        proxy = GhxServer(None, None, config.DomainSet({"unit.test": config.DomainConfig()}))
        started: list[str] = []
        sentinel = object()

        async def fake_dial(_host, ip, _port, _tls, _cfg):
            started.append(ip)
            if ip in ("10.0.0.1", "10.0.0.2"):
                await asyncio.sleep(30)
            return sentinel

        proxy._dial = fake_dial
        old_stagger = config.DIAL_STAGGER_TIMEOUT
        old_delay = config.HEDGE_DELAY
        config.DIAL_STAGGER_TIMEOUT = 0.15
        config.HEDGE_DELAY = 0.02
        try:
            conn, _errors = await asyncio.wait_for(
                proxy._race(
                    "unit.test",
                    ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                    443,
                    True,
                    config.DomainConfig(),
                ),
                timeout=3.0,
            )
        finally:
            config.DIAL_STAGGER_TIMEOUT = old_stagger
            config.HEDGE_DELAY = old_delay
        self.assertIs(conn, sentinel)
        self.assertIn("10.0.0.3", started)

    async def test_dial_prefers_known_sni_from_resolver(self) -> None:
        from unittest import mock
        host = "release-assets.githubusercontent.com"
        certs = mock.Mock()
        certs.client_context.return_value = object()

        class KnownSniResolver:
            def known_sni(self, _h, _ip):
                return True, host

        proxy = GhxServer(KnownSniResolver(), certs, config.DomainSet({host: config.DomainConfig(tls_sni=False)}))
        seen_sni: list[str | None] = []

        class FakeTls:
            def __init__(self, *_a, server_hostname=None, **_k):
                self.sni = server_hostname

            async def handshake(self, _t):
                seen_sni.append(self.sni)

        class W:
            def get_extra_info(self, _n):
                return None
            def close(self):
                pass

        async def fake_open(*_a, **_k):
            return object(), W()

        with (
            mock.patch("asyncio.open_connection", new=fake_open),
            mock.patch.object(server, "TlsStream", FakeTls),
            mock.patch.object(GhxServer, "_verify_peer", staticmethod(lambda *_a: None)),
            mock.patch.object(GhxServer, "_note_success", lambda *_a, **_k: None),
        ):
            conn = await proxy._dial(host, "2606:50c0:8001::154", 443, True, config.DomainConfig(tls_sni=False))
        self.assertIsNotNone(conn)
        self.assertEqual(seen_sni, [host])
