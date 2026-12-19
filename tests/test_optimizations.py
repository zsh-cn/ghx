from __future__ import annotations
import asyncio
import contextlib
import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import certs
import config
import dnsclient
import dnsserver
import server as srv
import settings
import tlsio
from resolver import DomainResolver
from store import Endpoints
def _hello_payload(server_name: str) -> bytes:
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
    return b"\x01" + len(body).to_bytes(3, "big") + body
def _record(payload: bytes) -> bytes:
    return b"\x16\x03\x01" + len(payload).to_bytes(2, "big") + payload
class ClientHelloFragmentTest(unittest.TestCase):
    def test_hello_spanning_two_records_is_reassembled(self) -> None:
        handshake = _hello_payload("gist.github.com")
        data = _record(handshake[:20]) + _record(handshake[20:])
        self.assertEqual(tlsio.parse_client_hello(data), (True, "gist.github.com"))
    def test_second_record_partial_waits_for_more(self) -> None:
        handshake = _hello_payload("api.github.com")
        partial = _record(handshake[:30]) + _record(handshake[30:40])
        self.assertEqual(tlsio.parse_client_hello(partial), (False, ""))
        full = _record(handshake[:30]) + _record(handshake[30:])
        self.assertEqual(tlsio.parse_client_hello(full), (True, "api.github.com"))
    def test_unknown_record_type_is_rejected(self) -> None:
        with self.assertRaises(tlsio.NotTlsError):
            tlsio.parse_client_hello(b"\x17\x03\x03\x00\x02ab")
class _FakeDns:
    def __init__(self, addresses: list[str]) -> None:
        self.addresses = list(addresses)
    async def resolve(self, domain: str) -> list[str]:
        return list(self.addresses)
    def invalidate(self, domain: str) -> None:
        pass
class ResolverLimitTest(unittest.IsolatedAsyncioTestCase):
    async def test_candidate_limit_follows_setting(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        resolver = DomainResolver(
            Endpoints(Path(tmp.name) / "endpoints.json"),
            domain_set=config.DomainSet({"unit.test": config.DomainConfig()}),
        )
        ips = [f"10.0.0.{index}" for index in range(1, 15)]
        resolver.dns = _FakeDns(ips)
        async def measure(_host: str, ip: str, _port: int, **_kwargs) -> float:
            return float(int(ip.rsplit(".", 1)[1]))
        old = config.MAX_CANDIDATES
        config.MAX_CANDIDATES = 5
        try:
            with mock.patch.object(resolver, "_measure", new=measure):
                ordered = await resolver.refresh("unit.test", force=True)
            self.assertEqual(len(ordered), 5)
            self.assertEqual(ordered[0], "10.0.0.1")
            self.assertEqual(ordered[-1], "10.0.0.5")
        finally:
            config.MAX_CANDIDATES = old
    async def test_expired_previous_addresses_are_dropped(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        resolver = DomainResolver(
            Endpoints(Path(tmp.name) / "endpoints.json"),
            domain_set=config.DomainSet({"unit.test": config.DomainConfig()}),
        )
        dns = _FakeDns(["1.1.1.1"])
        resolver.dns = dns
        async def measure(_host: str, ip: str, _port: int, **_kwargs) -> float:
            return 20.0
        with mock.patch.object(resolver, "_measure", new=measure):
            await resolver.refresh("unit.test", force=True)
            for key in list(resolver._domain_address):
                resolver._domain_address[key] = 0.0
            dns.addresses = ["2.2.2.2"]
            ordered = await resolver.refresh("unit.test", force=True)
        self.assertEqual(ordered, ["2.2.2.2"])
class OverrideInheritanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "domains.json"
        self._patch = mock.patch.object(config, "HINTS_FILE", self.path)
        self._patch.start()
        config._hints_memo = None
    def tearDown(self) -> None:
        self._patch.stop()
        config._hints_memo = None
        self._tmp.cleanup()
    def test_unspecified_sni_keeps_builtin_policy(self) -> None:
        self.path.write_text(
            json.dumps(
                {
                    "github.com": {"status": 204},
                    "raw.githubusercontent.com": {"ignore_name_mismatch": "on"},
                    "api.github.com": {"sni": True},
                }
            ),
            encoding="utf-8",
        )
        domain_set = config.DomainSet()
        github = domain_set.config_or_default("github.com")
        self.assertFalse(github.tls_sni, "只改 status 不应把 github.com 的 SNI 打开")
        self.assertEqual(github.status, 204)
        raw = domain_set.config_or_default("raw.githubusercontent.com")
        self.assertFalse(raw.tls_sni)
        self.assertTrue(raw.tls_ignore_name_mismatch)
        self.assertTrue(domain_set.config_or_default("api.github.com").tls_sni)
class Ipv6EndpointTest(unittest.TestCase):
    def test_settings_accept_ipv6_dns(self) -> None:
        loaded = settings.from_mapping(
            {"dns_servers": ["2400:3200::1", "not a server", "223.5.5.5"]}
        )
        self.assertEqual(loaded.dns_servers, ["2400:3200::1", "223.5.5.5"])
    def test_dns_intercept_accepts_ipv6_upstream(self) -> None:
        clean = dnsserver.DnsInterceptor._clean_upstreams(
            ["2400:3200::1", "::1", "127.0.0.1", "192.168.1.1"]
        )
        self.assertEqual(clean[0], "2400:3200::1")
        self.assertNotIn("::1", clean)
        self.assertNotIn("127.0.0.1", clean)
class DnsResponseTest(unittest.TestCase):
    def test_nxdomain_is_empty_not_server_failure(self) -> None:
        tid, query = dnsclient._build_query("missing.example")
        packet = struct.pack(">HHHHHH", tid, 0x8183, 1, 0, 0, 0) + query[12:]
        addresses, ttl = dnsclient._parse_response(packet, tid, 1)
        self.assertEqual(addresses, [])
        self.assertGreater(ttl, 0)
    def test_non_response_packet_is_rejected(self) -> None:
        tid, query = dnsclient._build_query("github.com")
        packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + query[12:]
        with self.assertRaises(dnsclient.DnsError):
            dnsclient._parse_response(packet, tid, 1)
class DnsClientBehaviourTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._old = (config.DNS_SERVERS, config.DNS_FALLBACK_SYSTEM)
    async def asyncTearDown(self) -> None:
        config.DNS_SERVERS, config.DNS_FALLBACK_SYSTEM = self._old
    async def test_timeout_marks_server_unavailable(self) -> None:
        config.DNS_SERVERS = ("223.5.5.5",)
        config.DNS_FALLBACK_SYSTEM = False
        async def boom(*_args, **_kwargs):
            raise asyncio.TimeoutError
        client = dnsclient.DnsClient(timeout=0.3)
        with mock.patch.object(dnsclient, "_plain_query", new=boom):
            addresses = await client.resolve("unit.test")
        self.assertEqual(addresses, [])
        self.assertFalse(client._available("ali"))
    async def test_plain_query_splits_udp_and_tcp_budget(self) -> None:
        seen: dict[str, float] = {}
        async def udp(_server: str, _domain: str, timeout: float, _qtype: int = 1):
            seen["udp"] = timeout
            raise asyncio.TimeoutError
        async def tcp(_server: str, _domain: str, timeout: float, _qtype: int = 1):
            seen["tcp"] = timeout
            return ["1.2.3.4"], 30.0
        with mock.patch.object(dnsclient, "_udp_query", new=udp), \
                mock.patch.object(dnsclient, "_tcp_query", new=tcp):
            addresses, _ttl = await dnsclient._plain_query("223.5.5.5", "unit.test", 2.0)
        self.assertEqual(addresses, ["1.2.3.4"])
        self.assertLessEqual(seen["udp"], 1.0)
        self.assertGreater(seen["tcp"], 1.0)
class ProxyHandshakeTest(unittest.IsolatedAsyncioTestCase):
    async def _start(self, handler):
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]
    async def test_socks4a_sends_domain_for_non_ip_target(self) -> None:
        captured: dict[str, object] = {}
        async def handler(reader, writer):
            try:
                fixed = await reader.readexactly(8)
                user = await reader.readuntil(b"\x00")
                host = await reader.readuntil(b"\x00")
                captured["fixed"] = fixed
                captured["user"] = user
                captured["host"] = host
                writer.write(b"\x00\x5a" + b"\x00" * 6)
                await writer.drain()
            finally:
                writer.close()
        port = await self._start(handler)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        proxy = srv._UpstreamProxy(scheme="socks4", host="127.0.0.1", port=port)
        try:
            await srv._proxy_socks4(reader, writer, "github.com", 443, proxy, 2.0)
        finally:
            writer.close()
        self.assertEqual(captured["fixed"][4:8], b"\x00\x00\x00\x01")
        self.assertEqual(captured["host"], b"github.com\x00")
        self.assertEqual(captured["user"], b"\x00")
    async def test_socks5_accepts_no_auth_when_credentials_given(self) -> None:
        greeting: dict[str, object] = {}
        async def handler(reader, writer):
            try:
                head = await reader.readexactly(2)
                methods = await reader.readexactly(head[1])
                greeting["methods"] = methods
                writer.write(b"\x05\x00")
                await writer.drain()
                request = await reader.readexactly(4)
                greeting["atyp"] = request[3]
                size = await reader.readexactly(1)
                host = await reader.readexactly(size[0])
                port_bytes = await reader.readexactly(2)
                greeting["host"] = host.decode()
                greeting["port"] = int.from_bytes(port_bytes, "big")
                writer.write(b"\x05\x00\x00\x01" + b"\x00" * 6)
                await writer.drain()
            finally:
                writer.close()
        port = await self._start(handler)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        proxy = srv._UpstreamProxy(
            scheme="socks5", host="127.0.0.1", port=port, user="u", password="p"
        )
        try:
            await srv._proxy_socks5(reader, writer, "github.com", 443, proxy, 2.0)
        finally:
            writer.close()
        self.assertEqual(greeting["methods"], b"\x00\x02")
        self.assertEqual(greeting["atyp"], 3)
        self.assertEqual(greeting["host"], "github.com")
        self.assertEqual(greeting["port"], 443)
    async def test_upstream_proxy_connection_failure_becomes_proxy_error(self) -> None:
        ghx = srv.GhxServer.__new__(srv.GhxServer)
        ghx.certs = mock.Mock()
        ghx._log = lambda *_a, **_k: None
        proxy = srv._UpstreamProxy(scheme="http", host="127.0.0.1", port=1)
        with mock.patch.object(
            srv.asyncio, "open_connection", side_effect=ConnectionRefusedError()
        ):
            with self.assertRaises(srv.ProxyError) as ctx:
                await ghx._open_via_proxy(
                    "github.com",
                    443,
                    tls=False,
                    cfg=config.DomainConfig(),
                    proxy=proxy,
                )
        self.assertEqual(ctx.exception.status, 502)
class CertCoverageTest(unittest.TestCase):
    def test_custom_domain_is_covered_by_fallback(self) -> None:
        service = certs.CertService(
            config.DomainSet({"custom.example": config.DomainConfig()})
        )
        names = service._names_for(certs.FALLBACK_NAME)
        self.assertIn("custom.example", names)
        self.assertIn("github.com", names)
        self.assertIn("*.github.com", names)
        self.assertEqual(service._pick_name("custom.example"), "custom.example")
    def test_install_trust_stops_after_user_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ghx.crt"
            ca.write_text("not a pem", encoding="ascii")
            calls: list[list[str]] = []
            def run(args, **_kwargs):
                calls.append(list(args))
                return mock.Mock(returncode=0)
            service = certs.CertService.__new__(certs.CertService)
            service._thumbprint = ""
            with mock.patch.object(config, "CA_CERT_FILE", ca), \
                    mock.patch.object(
                        certs.shutil, "which", return_value="certutil"
                    ), \
                    mock.patch.object(certs.subprocess, "run", new=run):
                self.assertTrue(service.install_trust())
        self.assertEqual(len(calls), 1)
        self.assertIn("-user", calls[0])
@unittest.skipUnless(certs.find_openssl(), "需要 openssl 才能签发测试证书")
class CertSignatureTest(unittest.TestCase):
    def setUp(self) -> None:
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
    def tearDown(self) -> None:
        for patch in self._patches:
            patch.stop()
        self._tmp.cleanup()
    def test_names_change_and_ca_change_invalidate_cached_leaf(self) -> None:
        first = certs.CertService(
            config.DomainSet({"a.example": config.DomainConfig()})
        )
        first.ensure_ca()
        crt, key = first._ensure_leaf(certs.FALLBACK_NAME)
        meta = first._meta_path(certs.FALLBACK_NAME)
        self.assertTrue(meta.is_file())
        self.assertIn("a.example", meta.read_text(encoding="utf-8"))
        self.assertTrue(first._fresh(certs.FALLBACK_NAME))
        same_crt, _key = first._ensure_leaf(certs.FALLBACK_NAME)
        self.assertEqual(same_crt, crt)
        second = certs.CertService(
            config.DomainSet(
                {
                    "a.example": config.DomainConfig(),
                    "b.example": config.DomainConfig(),
                }
            )
        )
        self.assertFalse(second._meta_matches(certs.FALLBACK_NAME))
        second._ensure_leaf(certs.FALLBACK_NAME)
        self.assertIn("b.example", meta.read_text(encoding="utf-8"))
        for path in (config.CA_CERT_FILE, config.CA_KEY_FILE):
            with contextlib.suppress(OSError):
                path.unlink()
        second.ensure_ca()
        self.assertFalse(second._meta_matches(certs.FALLBACK_NAME))
        second._ensure_leaf(certs.FALLBACK_NAME)
        self.assertTrue(second._meta_matches(certs.FALLBACK_NAME))
        self.assertTrue(key.is_file())
if __name__ == "__main__":
    unittest.main()
