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
