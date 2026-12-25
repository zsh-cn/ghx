from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from resolver import DomainResolver
from store import Endpoints
import config
class _FakeDns:
    def __init__(self, addresses: list[str]) -> None:
        self.addresses = addresses
        self.invalidated: list[str] = []
    async def resolve(self, domain: str) -> list[str]:
        return list(self.addresses)
    def invalidate(self, domain: str) -> None:
        self.invalidated.append(domain)
class ResolverTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.endpoints = Endpoints(Path(self._tmp.name) / "endpoints.json")
        self.logs: list[tuple[str, str]] = []
        def record(message: str, level: str = "Info", **_kwargs) -> None:
            self.logs.append((level, message))
        self.resolver = DomainResolver(
            self.endpoints,
            domain_set=config.DomainSet({"unit.test": config.DomainConfig()}),
            log=record,
        )
        self.resolver.dns = _FakeDns(["1.1.1.1", "2.2.2.2"])
    def tearDown(self) -> None:
        self._tmp.cleanup()
    async def _refresh(self, latency: dict[str, float | None]) -> list[str]:
        async def measure(_host: str, ip: str, _port: int, **_kwargs) -> float | None:
            return latency.get(ip)
        with mock.patch.object(self.resolver, "_measure", new=measure):
            return await self.resolver.refresh("unit.test", force=True)
    async def test_slower_address_goes_last(self) -> None:
        ordered = await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        self.assertEqual(ordered, ["2.2.2.2", "1.1.1.1"])
        self.assertEqual(self.resolver.addresses("unit.test"), ["2.2.2.2", "1.1.1.1"])
    async def test_hysteresis_keeps_the_previous_line(self) -> None:
        await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        ordered = await self._refresh({"1.1.1.1": 10.0, "2.2.2.2": 12.0})
        self.assertEqual(ordered[0], "2.2.2.2")
    async def test_failure_demotes_and_cools_down(self) -> None:
        await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        self.resolver.note_failure("unit.test", "2.2.2.2", "reset")
        self.assertEqual(self.resolver.addresses("unit.test"), ["1.1.1.1", "2.2.2.2"])
        self.assertGreater(self.resolver._health[("unit.test", "2.2.2.2")].cooldown, 0.0)
        yielded = [ip async for ip in self.resolver.resolve("unit.test")]
        self.assertEqual(yielded[0], "1.1.1.1")
    async def test_resolve_skips_cooled_addresses_when_alternatives_exist(self) -> None:
        await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        self.resolver.note_failure("unit.test", "1.1.1.1", "reset")
        yielded = [ip async for ip in self.resolver.resolve("unit.test")]
        self.assertEqual(yielded, ["2.2.2.2"])
    async def test_resolve_falls_back_when_every_address_is_cooled(self) -> None:
        await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        self.resolver.note_failure("unit.test", "1.1.1.1", "reset")
        self.resolver.note_failure("unit.test", "2.2.2.2", "reset")
        yielded = [ip async for ip in self.resolver.resolve("unit.test")]
        self.assertEqual(set(yielded), {"1.1.1.1", "2.2.2.2"})
    async def test_success_restores_health_and_snapshot(self) -> None:
        await self._refresh({"1.1.1.1": 50.0, "2.2.2.2": 10.0})
        self.resolver.note_failure("unit.test", "2.2.2.2", "reset")
        self.resolver.note_success("unit.test", "2.2.2.2", 8.0)
        rows = self.resolver.snapshot(["unit.test"])
        self.assertEqual(rows[0]["best"], "2.2.2.2")
        self.assertEqual(rows[0]["state"], "可用")
    async def test_check_reports_dns_availability(self) -> None:
        self.assertTrue(await self.resolver.check("unit.test"))
        self.resolver.dns = _FakeDns([])
        self.assertFalse(await self.resolver.check("unit.test"))
class _FakeDns6(_FakeDns):
    def __init__(self, addresses: list[str], v6: list[str]) -> None:
        super().__init__(addresses)
        self.v6 = v6
    async def resolve6(self, domain: str) -> list[str]:
        return list(self.v6)
    async def ipv6_supported(self, probe: str = "dns.google") -> bool:
        return bool(self.v6)
class IPv6Test(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.endpoints = Endpoints(Path(self._tmp.name) / "endpoints.json")
        self.resolver = DomainResolver(
            self.endpoints,
            domain_set=config.DomainSet({"unit.test": config.DomainConfig()}),
            log=lambda _m, **_k: None,
        )
    def tearDown(self) -> None:
        self._tmp.cleanup()
    async def test_ipv6_candidates_are_appended(self) -> None:
        old = config.IPV6
        config.IPV6 = "on"
        try:
            self.resolver.dns = _FakeDns6(
                ["1.1.1.1"], ["2606:4700:4700::1111"]
            )
            ordered = await self.resolver.refresh("unit.test", force=True)
            self.assertEqual(ordered[0], "1.1.1.1")
            self.assertIn("2606:4700:4700::1111", ordered)
        finally:
            config.IPV6 = old
    async def test_ipv6_off_keeps_ipv4_only(self) -> None:
        old = config.IPV6
        config.IPV6 = "off"
        try:
            self.resolver.dns = _FakeDns6(
                ["1.1.1.1"], ["2606:4700:4700::1111"]
            )
            ordered = await self.resolver.refresh("unit.test", force=True)
            self.assertEqual(ordered, ["1.1.1.1"])
        finally:
            config.IPV6 = old
class PortMapTest(unittest.TestCase):
    def test_project_port_wins(self) -> None:
        resolver = DomainResolver(
            domain_set=config.DomainSet({"ghcr.io": config.DomainConfig()}),
            port_map={"ghcr.io": 5000},
        )
        self.assertEqual(resolver.port_for("ghcr.io", 443), 5000)
        self.assertEqual(resolver.port_for("example.com", 443), 443)
    def test_wildcard_port_map(self) -> None:
        resolver = DomainResolver(
            domain_set=config.DomainSet({"*.github.io": config.DomainConfig()}),
            port_map={"*.github.io": 8443},
        )
        self.assertEqual(resolver.port_for("someone.github.io", 443), 8443)
if __name__ == "__main__":
    unittest.main()


class ReleaseAssetsCandidateTest(unittest.IsolatedAsyncioTestCase):
    def test_builtin_hints_provide_ipv6_when_dns_only_returns_ipv4(self) -> None:
        host = "release-assets.githubusercontent.com"
        resolver = DomainResolver(domain_set=config.DomainSet({host: config.DomainConfig()}))
        ordered = resolver._candidate_order(host, ["185.199.108.133", "185.199.109.133"])
        v6 = [ip for ip in ordered if ":" in ip]
        self.assertIn("2606:50c0:8001::154", v6)
        self.assertIn("2606:50c0:8002::154", v6)

    async def test_probe_tls_falls_back_to_sni_host_on_handshake_timeout(self) -> None:
        import asyncio
        import ssl
        from unittest import mock
        import resolver as resolver_mod

        host = "release-assets.githubusercontent.com"
        resolver = DomainResolver(
            domain_set=config.DomainSet(
                {host: config.DomainConfig(tls_sni=False, tls_ignore_name_mismatch=True)}
            ),
            tls_context=ssl.create_default_context(),
        )
        seen: list[str | None] = []
        closed = []

        class Writer:
            def close(self):
                closed.append(True)

        class FakeTls:
            def __init__(self, *_args, server_hostname=None, **_kwargs):
                self.sni = server_hostname
                self.peer_cert = lambda: {"subjectAltName": (("DNS", "*.githubusercontent.com"),)}

            async def handshake(self, _timeout):
                seen.append(self.sni)
                if self.sni is None:
                    raise asyncio.TimeoutError()

        async def fake_open(*_args, **_kwargs):
            return object(), Writer()

        with (
            mock.patch.object(resolver_mod.asyncio, "open_connection", new=fake_open),
            mock.patch.object(resolver_mod, "TlsStream", FakeTls),
        ):
            elapsed = await resolver._probe_tls(host, "185.199.108.133", 443)

        self.assertIsNotNone(elapsed)
        self.assertEqual(seen, [None, host])
        self.assertEqual(len(closed), 2)

    def test_probe_targets_include_both_ip_families(self) -> None:
        import ssl
        resolver = DomainResolver(tls_context=ssl.create_default_context())
        targets = resolver._probe_targets(
            "unit.test",
            ["1.1.1.1", "2.2.2.2", "2606:50c0:8001::154"],
            {"1.1.1.1": 10.0, "2.2.2.2": 20.0, "2606:50c0:8001::154": 300.0},
            443,
        )
        self.assertEqual(targets[:2], ["1.1.1.1", "2606:50c0:8001::154"])
