from __future__ import annotations
import asyncio
import contextlib
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
import certs
import config
import tlsio
from server import GhxServer
class _FakeResolver:
    async def resolve(self, host: str, port: int = 443):
        yield "127.0.0.1"
    def invalidate(self, host: str) -> None:
        pass
def _client_hello(server_name: str) -> bytes:
    name = server_name.encode("ascii")
    entry = b"\x00" + len(name).to_bytes(2, "big") + name
    names = len(entry).to_bytes(2, "big") + entry
    ext = b"\x00\x00" + len(names).to_bytes(2, "big") + names
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + (2).to_bytes(2, "big")
        + b"\x13\x01"
        + b"\x01\x00"
        + len(ext).to_bytes(2, "big")
        + ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
class ClientHelloTest(unittest.TestCase):
    def test_sni_is_extracted(self) -> None:
        complete, sni = tlsio.parse_client_hello(_client_hello("gist.github.com"))
        self.assertTrue(complete)
        self.assertEqual(sni, "gist.github.com")
    def test_partial_record_is_incomplete(self) -> None:
        data = _client_hello("github.com")
        complete, sni = tlsio.parse_client_hello(data[:20])
        self.assertFalse(complete)
        self.assertEqual(sni, "")
    def test_plain_http_is_not_tls(self) -> None:
        with self.assertRaises(tlsio.NotTlsError):
            tlsio.parse_client_hello(b"GET / HTTP/1.1\r\n\r\n")
@unittest.skipUnless(certs.find_openssl(), "需要 openssl 才能签发测试证书")
@unittest.skipUnless(sys.platform == "win32", "接管端口的测试只在 Windows 上跑")
class SniHandshakeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name) / "cacert"
        self._patches = [
            mock.patch.object(config, "CA_DIR", root),
            mock.patch.object(config, "LEAF_DIR", root / "leaf"),
            mock.patch.object(config, "CA_CERT_FILE", root / "ghx.crt"),
            mock.patch.object(config, "CA_KEY_FILE", root / "ghx.key"),
        ]
        for patch in self._patches:
            patch.start()
        self.domain_set = config.DomainSet()
        self.certs = certs.CertService(self.domain_set)
        await asyncio.get_running_loop().run_in_executor(None, self.certs.ensure_ca)
        self.server = GhxServer(_FakeResolver(), self.certs, self.domain_set)
        ports = await self.server.start(strict=False)
        self.port = ports["https"]
    async def asyncTearDown(self) -> None:
        await self.server.stop()
        for patch in self._patches:
            patch.stop()
        self._tmp.cleanup()
    async def _presented(self, server_name: str) -> tuple[bytes, str | None]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.port, ssl=ctx, server_hostname=server_name
        )
        try:
            sslobj = writer.get_extra_info("ssl_object")
            return sslobj.getpeercert(binary_form=True), sslobj.selected_alpn_protocol()
        finally:
            writer.transport.abort()
            with contextlib.suppress(Exception):
                await reader.read()
    async def test_leaf_for_sni_and_http11_alpn(self) -> None:
        presented, alpn = await self._presented("gist.github.com")
        self.assertEqual(alpn, "http/1.1")
        fallback = ssl.PEM_cert_to_DER_cert(
            (config.LEAF_DIR / "ghx-local.crt").read_text("ascii")
        )
        self.assertEqual(
            presented, fallback, "首次连接不等签发，先用兜底证书把握手做完"
        )
        leaf = config.LEAF_DIR / "gist.github.com.crt"
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not leaf.is_file():
            await asyncio.sleep(0.1)
        self.assertTrue(leaf.is_file(), "后台应补签出 gist.github.com 的证书")
        expected = ssl.PEM_cert_to_DER_cert(leaf.read_text("ascii"))
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            presented, _alpn = await self._presented("gist.github.com")
            if presented == expected:
                return
            await asyncio.sleep(0.1)
        self.assertEqual(presented, expected, "补签完成后新连接应选中该域名自己的证书")
if __name__ == "__main__":
    unittest.main()
