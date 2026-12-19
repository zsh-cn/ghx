from __future__ import annotations
import asyncio
import contextlib
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import certs
import config
import server as srv
def _make_cert(directory: Path) -> tuple[str, str] | None:
    openssl = certs.find_openssl()
    if not openssl:
        return None
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    try:
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "2",
                "-subj",
                "/CN=test.local",
                "-addext",
                "subjectAltName=DNS:test.local",
            ],
            capture_output=True,
            timeout=60,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return str(cert), str(key)
class _FakeCerts:
    def __init__(self, cert: str, key: str) -> None:
        self._srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._srv.load_cert_chain(cert, key)
        with contextlib.suppress(NotImplementedError):
            self._srv.set_alpn_protocols(["http/1.1"])
        self._cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._cli.check_hostname = False
        self._cli.verify_mode = ssl.CERT_NONE
        with contextlib.suppress(NotImplementedError):
            self._cli.set_alpn_protocols(["http/1.1"])
    def prepare(self, name: str) -> None:
        pass
    def server_context(self) -> ssl.SSLContext:
        return self._srv
    def client_context(self) -> ssl.SSLContext:
        return self._cli
class _FakeResolver:
    def __init__(self, ip: str = "127.0.0.1") -> None:
        self.ip = ip
    async def resolve(self, host: str, port: int = 443):
        yield self.ip
    def invalidate(self, host: str) -> None:
        pass
    def note_success(self, *_args, **_kwargs) -> None:
        pass
    def note_failure(self, *_args, **_kwargs) -> None:
        pass
    async def refresh(self, host: str, port: int = 443, force: bool = False):
        return [self.ip]
class _Origin:
    def __init__(self) -> None:
        self.conns = 0
        self.requests = 0
        self.delay = 0.0
        self.server: asyncio.AbstractServer | None = None
        self.port = 0
    async def start(self, ctx: ssl.SSLContext) -> None:
        self.server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0, ssl=ctx
        )
        self.port = self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        self.conns += 1
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionResetError):
                    return
                if not head:
                    return
                self.requests += 1
                if self.delay:
                    await asyncio.sleep(self.delay)
                if head.startswith(b"GET /chunked"):
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                        b"Connection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                    )
                elif head.startswith(b"GET /eof"):
                    writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbye")
                    await writer.drain()
                    return
                else:
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                        b"Connection: keep-alive\r\n\r\nhello"
                    )
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.drain()
        finally:
            with contextlib.suppress(Exception):
                writer.close()
class _PlainOrigin:
    def __init__(self) -> None:
        self.conns = 0
        self.port = 0
        self.server: asyncio.AbstractServer | None = None
    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
    async def _handle(self, reader, writer) -> None:
        self.conns += 1
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
            with contextlib.suppress(Exception):
                await reader.read(1024)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
async def _read_response(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    text = head.decode("latin-1")
    length = 0
    for line in text.split("\r\n"):
        lower = line.lower()
        if lower.startswith("content-length:"):
            length = int(line.split(":", 1)[1])
        if lower.startswith("transfer-encoding:") and "chunked" in lower:
            body = b""
            while True:
                size_line = await reader.readuntil(b"\r\n")
                body += size_line
                size = int(size_line.strip().split(b";")[0], 16)
                if size == 0:
                    body += await reader.readuntil(b"\r\n")
                    return head + body
                body += await asyncio.wait_for(reader.readexactly(size + 2), 5)
    if length:
        return head + await asyncio.wait_for(reader.readexactly(length), 5)
    return head
class FlowTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        made = _make_cert(Path(cls._tmp.name))
        cls._cert = made
        if made is None:
            raise unittest.SkipTest("需要 openssl 生成测试证书")
    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()
    async def asyncSetUp(self) -> None:
        assert self._cert is not None
        self._original = {
            name: getattr(config, name)
            for name in (
                "POOL",
                "PREFETCH",
                "RESPONSE_HEAD_TIMEOUT",
                "RETRY_ATTEMPTS",
                "TLS_PROBE",
            )
        }
        config.POOL = True
        config.PREFETCH = False
        config.RESPONSE_HEAD_TIMEOUT = 30.0
        config.RETRY_ATTEMPTS = 2
        self._peer = srv.GhxServer._verify_peer
        srv.GhxServer._verify_peer = staticmethod(lambda *_a, **_k: None)
        self.certs = _FakeCerts(*self._cert)
        self.origin = _Origin()
        await self.origin.start(self.certs.server_context())
        self.domain_set = config.DomainSet(
            {"test.local": config.DomainConfig(tls_sni=True)}
        )
        self.proxy = srv.GhxServer(_FakeResolver(), self.certs, self.domain_set)
        self.ports = await self.proxy.start(strict=False)
    async def asyncTearDown(self) -> None:
        await self.proxy.stop()
        await self.origin.stop()
        srv.GhxServer._verify_peer = self._peer
        for name, value in self._original.items():
            setattr(config, name, value)
    def _host(self) -> str:
        return f"Host: test.local:{self.origin.port}\r\n"
    async def _session(self, count: int = 1, path: str = "/") -> list[bytes]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["https"], ssl=ctx, server_hostname="test.local"
        )
        try:
            out: list[bytes] = []
            for _ in range(count):
                writer.write(f"GET {path} HTTP/1.1\r\n{self._host()}\r\n".encode())
                await writer.drain()
                out.append(await _read_response(reader))
            return out
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                writer.transport.abort()
            await asyncio.sleep(0.05)
    async def test_forward_and_keepalive(self) -> None:
        responses = await self._session(3)
        self.assertTrue(all(b"200 OK" in item for item in responses))
        self.assertTrue(responses[0].endswith(b"hello"))
        self.assertEqual(self.origin.conns, 1, "同一客户端连接应复用同一条上游")
        self.assertEqual(self.origin.requests, 3)
    async def test_chunked_body_is_relayed(self) -> None:
        responses = await self._session(1, "/chunked")
        self.assertIn(b"Transfer-Encoding: chunked", responses[0])
        self.assertTrue(responses[0].endswith(b"0\r\n\r\n"))
    async def test_eof_body_finishes_cleanly(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.ports["https"], ssl=ctx, server_hostname="test.local"
        )
        try:
            writer.write(f"GET /eof HTTP/1.1\r\n{self._host()}\r\n".encode())
            await writer.drain()
            chunks: list[bytes] = []
            while True:
                try:
                    chunk = await asyncio.wait_for(reader.read(4096), 1)
                except asyncio.TimeoutError:
                    self.fail(f"timeout, got={b''.join(chunks)!r}")
                if not chunk:
                    break
                chunks.append(chunk)
            data = b"".join(chunks)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                writer.transport.abort()
            await asyncio.sleep(0.05)
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data)
        self.assertTrue(data.endswith(b"bye"), data)
    async def test_pool_reuses_upstream_between_clients(self) -> None:
        await self._session(1)
        for _ in range(50):
            if self.proxy.pool.count(("test.local", self.origin.port)):
                break
            await asyncio.sleep(0.02)
        self.assertGreaterEqual(self.proxy.stats.pool_hits, 0)
        await self._session(1)
        self.assertEqual(self.origin.conns, 1, "第二条客户端连接应复用池中连接")
        self.assertGreaterEqual(self.proxy.stats.pool_hits, 1)
    async def test_synthetic_response_skips_upstream(self) -> None:
        domain_set = config.DomainSet(
            {"test.local": config.DomainConfig(tls_sni=True, status=204)}
        )
        proxy = srv.GhxServer(_FakeResolver(), self.certs, domain_set)
        ports = await proxy.start(strict=False)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", ports["https"], ssl=ctx, server_hostname="test.local"
        )
        try:
            before = self.origin.conns
            writer.write(f"GET / HTTP/1.1\r\n{self._host()}\r\n".encode())
            await writer.drain()
            response = await _read_response(reader)
            self.assertTrue(response.startswith(b"HTTP/1.1 204"))
            self.assertEqual(self.origin.conns, before)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                writer.transport.abort()
            await asyncio.sleep(0.05)
            await proxy.stop()
    async def test_slow_upstream_times_out_and_retries(self) -> None:
        config.RESPONSE_HEAD_TIMEOUT = 0.3
        self.origin.delay = 1.5
        response = (await self._session(1, "/slow"))[0]
        self.assertTrue(
            response.startswith(b"HTTP/1.1 502")
            or response.startswith(b"HTTP/1.1 504"),
            response[:40],
        )
        self.assertGreaterEqual(self.proxy.stats.retries, 1)
class PassthroughTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.domain_set = config.DomainSet(
            {"test.local": config.DomainConfig(tls_sni=True)}
        )
        self.proxy = srv.GhxServer(_FakeResolver(), _FakeCerts.__new__(_FakeCerts), self.domain_set)
        self.proxy.certs = object()
        self.ports = await self.proxy.start(proxy_only=True)
        self.origin = _PlainOrigin()
        await self.origin.start()
    async def asyncTearDown(self) -> None:
        await self.proxy.stop()
        await self.origin.stop()
    async def _connect(self, allow: bool) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        self.proxy.allow_passthrough = allow
        reader, writer = await asyncio.open_connection("127.0.0.1", self.ports["proxy"])
        target = f"127.0.0.1:{self.origin.port}"
        writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        await writer.drain()
        return reader, writer
    async def test_other_host_is_tunneled_when_enabled(self) -> None:
        reader, writer = await self._connect(True)
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            self.assertIn(b"200", head)
            writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(200), 5)
            self.assertIn(b"ok", data)
            self.assertEqual(self.origin.conns, 1)
        finally:
            writer.close()
            await asyncio.sleep(0.05)
    async def test_other_host_is_refused_when_disabled(self) -> None:
        reader, writer = await self._connect(False)
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            self.assertIn(b"403", head)
            self.assertEqual(self.origin.conns, 0)
        finally:
            writer.close()
            await asyncio.sleep(0.05)
class _StubConn:
    def __init__(self, key: str = "a") -> None:
        self.tls = object()
        self.closed = False
        self._buf = b""
        self.buffered = 0
        self.host = "h"
        self.port = 443
        self.key = key
        self.aborted = False
    def abort(self) -> None:
        self.aborted = True
        self.closed = True
class PoolTest(unittest.TestCase):
    def setUp(self) -> None:
        self._ttl = config.POOL_TTL
        self._per_host = config.POOL_PER_HOST
        self._total = config.POOL_TOTAL
        self._pool = config.POOL
        config.POOL = True
    def tearDown(self) -> None:
        config.POOL_TTL = self._ttl
        config.POOL_PER_HOST = self._per_host
        config.POOL_TOTAL = self._total
        config.POOL = self._pool
    def test_release_and_take(self) -> None:
        pool = srv.UpstreamPool()
        conn = _StubConn()
        pool.release(("h", 443), conn)
        self.assertEqual(pool.count(("h", 443)), 1)
        taken = pool.take(("h", 443))
        self.assertIs(taken, conn)
        self.assertTrue(conn.pooled)
        self.assertEqual(pool.count(("h", 443)), 0)
    def test_expired_connection_is_dropped(self) -> None:
        config.POOL_TTL = 0.01
        pool = srv.UpstreamPool()
        conn = _StubConn()
        pool.release(("h", 443), conn)
        with mock.patch("server.time.monotonic", return_value=1e9):
            self.assertIsNone(pool.take(("h", 443)))
        self.assertTrue(conn.aborted)
    def test_per_host_limit(self) -> None:
        config.POOL_PER_HOST = 2
        pool = srv.UpstreamPool()
        conns = [_StubConn(str(index)) for index in range(4)]
        for conn in conns:
            pool.release(("h", 443), conn)
        self.assertEqual(pool.count(("h", 443)), 2)
        self.assertTrue(conns[0].aborted)
        self.assertTrue(conns[1].aborted)
    def test_total_limit(self) -> None:
        config.POOL_PER_HOST = 5
        config.POOL_TOTAL = 2
        pool = srv.UpstreamPool()
        for index in range(4):
            pool.release((f"h{index}", 443), _StubConn())
        total = sum(len(items) for items in pool._idle.values())
        self.assertLessEqual(total, 2)
    def test_disabled_pool_closes(self) -> None:
        config.POOL = False
        pool = srv.UpstreamPool()
        conn = _StubConn()
        pool.release(("h", 443), conn)
        self.assertEqual(pool.count(("h", 443)), 0)
        self.assertTrue(conn.aborted)
class SshReadyTest(unittest.IsolatedAsyncioTestCase):
    async def test_banner_is_recognized_and_kept(self) -> None:
        class FakeConn:
            def __init__(self, data: bytes) -> None:
                self.data = data
                self.fed = b""
            async def read_some(self, _size: int, _timeout: float) -> bytes:
                return self.data
            def feed(self, chunk: bytes) -> None:
                self.fed += chunk
        conn = FakeConn(b"SSH-2.0-babeld-abc\r\n")
        self.assertTrue(await srv.GhxServer._ssh_ready(conn))
        self.assertEqual(conn.fed, b"SSH-2.0-babeld-abc\r\n")
    async def test_http_page_is_not_accepted(self) -> None:
        class FakeConn:
            async def read_some(self, _size: int, _timeout: float) -> bytes:
                return b"HTTP/1.1 400 Bad Request\r\n\r\n"
            def feed(self, _chunk: bytes) -> None:
                pass
        self.assertFalse(await srv.GhxServer._ssh_ready(FakeConn()))
if __name__ == "__main__":
    unittest.main()
