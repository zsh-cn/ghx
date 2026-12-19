from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
import config
import settings
_ATTRS = (
    "MODE",
    "DNS_SERVERS",
    "DNS_FALLBACK_SYSTEM",
    "DNS_CHECK",
    "MAX_CANDIDATES",
    "MEASURE_CONCURRENCY",
    "CONNECT_TIMEOUT",
    "SPEED_CONNECT_TIMEOUT",
    "REFRESH_INTERVAL",
    "RETRY_ATTEMPTS",
    "RETRY_NON_IDEMPOTENT_POOL",
    "RETRY_BUDGET",
    "HEDGE_RESPONSE",
    "BUFFER_RESPONSE_MAX",
    "HEDGE_DELAY",
    "HEDGE_WIDTH",
    "FAILURE_COOLDOWN",
    "MAX_REPLAY_BODY",
    "SOCKET_BUFFER",
    "RESPONSE_HEAD_TIMEOUT",
    "POOL",
    "SSH_FALLBACK",
    "TLS_PROBE",
    "LOG_LEVEL",
)
class SettingsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._original = {name: getattr(config, name) for name in _ATTRS}
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "settings.json"
    def tearDown(self) -> None:
        for name, value in self._original.items():
            setattr(config, name, value)
        self._tmp.cleanup()
    def test_missing_file_gives_defaults(self) -> None:
        loaded = settings.load(self.path)
        self.assertEqual(loaded.mode, settings.MODE_AUTO)
        self.assertEqual(loaded.max_candidates, 8)
        self.assertEqual(loaded.dns_servers, list(config.DEFAULT_DNS_SERVERS))
    def test_roundtrip(self) -> None:
        current = settings.defaults()
        current.mode = settings.MODE_PROXY
        current.max_candidates = 12
        current.connect_timeout = 6.5
        current.hedge = False
        current.dns_servers = ["https://doh.pub/dns-query", "223.5.5.5"]
        current.log_level = "Debug"
        self.assertTrue(settings.save(current, self.path))
        loaded = settings.load(self.path)
        self.assertEqual(loaded.mode, settings.MODE_PROXY)
        self.assertEqual(loaded.max_candidates, 12)
        self.assertEqual(loaded.connect_timeout, 6.5)
        self.assertFalse(loaded.hedge)
        self.assertEqual(loaded.dns_servers, ["https://doh.pub/dns-query", "223.5.5.5"])
        self.assertEqual(loaded.log_level, "Debug")
    def test_payload_is_valid_json(self) -> None:
        settings.save(settings.defaults(), self.path)
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], config.SETTINGS_VERSION)
        self.assertIn("dns_servers", payload)
    def test_values_are_clamped(self) -> None:
        loaded = settings.from_mapping(
            {
                "max_candidates": 999,
                "measure_concurrency": -5,
                "connect_timeout": "abc",
                "retry_attempts": 0,
                "refresh_interval": 1,
                "log_level": "Nope",
            }
        )
        self.assertEqual(loaded.max_candidates, 16)
        self.assertEqual(loaded.measure_concurrency, 1)
        self.assertEqual(loaded.connect_timeout, 8.0)
        self.assertEqual(loaded.retry_attempts, 1)
        self.assertEqual(loaded.refresh_interval, 10.0)
        self.assertEqual(loaded.log_level, "Info")
    def test_new_modes_roundtrip(self) -> None:
        for mode in (settings.MODE_DNS, settings.MODE_SYSTEM):
            self.assertEqual(settings.from_mapping({"mode": mode}).mode, mode)
    def test_invalid_mode_falls_back_to_auto(self) -> None:
        self.assertEqual(settings.from_mapping({"mode": "vpn"}).mode, settings.MODE_AUTO)
    def test_invalid_dns_entries_are_dropped(self) -> None:
        loaded = settings.from_mapping(
            {
                "dns_servers": [
                    "https://doh.pub/dns-query",
                    "not a server",
                    "system",
                    "223.5.5.5",
                    "223.5.5.5",
                ]
            }
        )
        self.assertEqual(
            loaded.dns_servers, ["https://doh.pub/dns-query", "system", "223.5.5.5"]
        )
    def test_string_booleans_are_understood(self) -> None:
        loaded = settings.from_mapping({"hedge": "false", "dns_check": "0"})
        self.assertFalse(loaded.hedge)
        self.assertFalse(loaded.dns_check)
    def test_apply_updates_runtime_config(self) -> None:
        current = settings.defaults()
        current.mode = settings.MODE_PAC
        current.max_candidates = 5
        current.connect_timeout = 7
        current.speed_timeout = 3
        current.retry_attempts = 3
        current.hedge = False
        current.refresh_interval = 45
        current.log_level = "Warn"
        current.dns_servers = ["223.5.5.5"]
        current.apply()
        self.assertEqual(config.MODE, settings.MODE_PAC)
        self.assertEqual(config.MAX_CANDIDATES, 5)
        self.assertEqual(config.CONNECT_TIMEOUT, 7.0)
        self.assertEqual(config.SPEED_CONNECT_TIMEOUT, 3.0)
        self.assertEqual(config.RETRY_ATTEMPTS, 3)
        self.assertEqual(config.HEDGE_WIDTH, 1)
        self.assertEqual(config.HEDGE_DELAY, 0.0)
        self.assertEqual(config.REFRESH_INTERVAL, 45.0)
        self.assertEqual(config.LOG_LEVEL, "Warn")
        self.assertEqual(config.DNS_SERVERS, ("223.5.5.5",))
    def test_new_toggles_apply(self) -> None:
        loaded = settings.from_mapping(
            {
                "response_timeout": 12,
                "pool": "false",
                "ssh_fallback": 0,
                "tls_probe": "off",
            }
        )
        loaded.apply()
        self.assertEqual(config.RESPONSE_HEAD_TIMEOUT, 12.0)
        self.assertFalse(config.POOL)
        self.assertFalse(config.SSH_FALLBACK)
        self.assertFalse(config.TLS_PROBE)
    def test_response_timeout_is_clamped(self) -> None:
        self.assertEqual(settings.from_mapping({"response_timeout": 999}).response_timeout, 120.0)
        self.assertEqual(settings.from_mapping({"response_timeout": 1}).response_timeout, 3.0)
    def test_reset_writes_defaults(self) -> None:
        current = settings.defaults()
        current.mode = settings.MODE_HOSTS
        settings.save(current, self.path)
        settings.reset(self.path)
        loaded = settings.load(self.path)
        self.assertEqual(loaded.mode, settings.MODE_AUTO)
    def test_auto_accelerate_roundtrip(self) -> None:
        candidate = settings.from_mapping({"auto_accelerate": True})
        self.assertTrue(candidate.auto_accelerate)
        settings.save(candidate, self.path)
        self.assertTrue(settings.load(self.path).auto_accelerate)
        self.assertFalse(settings.defaults().auto_accelerate)
    def test_upstream_proxy_cleaning(self) -> None:
        self.assertEqual(settings.from_mapping({"upstream_proxy": "socks5://127.0.0.1"}).upstream_proxy, "socks5://127.0.0.1")
        self.assertEqual(settings.from_mapping({"upstream_proxy": "ftp://x"}).upstream_proxy, "")
        self.assertEqual(settings.from_mapping({"upstream_proxy": " "}).upstream_proxy, "")
class RemoveTrustTest(unittest.TestCase):
    def test_missing_certutil_reports_failure(self) -> None:
        from certs import CertService
        from unittest import mock
        certs = CertService.__new__(CertService)
        with mock.patch("certs.shutil.which", return_value=None):
            self.assertFalse(certs.remove_trust())
if __name__ == "__main__":
    unittest.main()
class ProxyListenTest(unittest.TestCase):
    def test_proxy_host_normalization(self) -> None:
        self.assertEqual(settings.from_mapping({"proxy_host": "0.0.0.0"}).proxy_host, "0.0.0.0")
        self.assertEqual(settings.from_mapping({"proxy_host": "any"}).proxy_host, "0.0.0.0")
        self.assertEqual(
            settings.from_mapping({"proxy_host": "192.168.1.5"}).proxy_host, "127.0.0.1",
            "只允许 127.0.0.1 / 0.0.0.0 两档",
        )
    def test_proxy_port_normalization(self) -> None:
        self.assertEqual(settings.from_mapping({"proxy_port": 26561}).proxy_port, 26561)
        self.assertEqual(settings.from_mapping({"proxy_port": 0}).proxy_port, 0)
        self.assertEqual(
            settings.from_mapping({"proxy_port": 80}).proxy_port, 0,
            "低于 1024 的端口一律退回自动挑选",
        )
    def test_http_to_https_roundtrip(self) -> None:
        self.assertTrue(settings.from_mapping({"http_to_https": True}).http_to_https)
        self.assertFalse(settings.defaults().http_to_https)
    def test_retry_optimization_defaults(self) -> None:
        current = settings.defaults()
        self.assertTrue(current.retry_non_idempotent)
        self.assertEqual(current.retry_budget, 20.0)
        self.assertFalse(current.hedge_response)
        self.assertEqual(current.buffer_response_kb, 64)
    def test_retry_optimization_apply_and_clamp(self) -> None:
        loaded = settings.from_mapping(
            {
                "retry_non_idempotent": "false",
                "retry_budget": 999,
                "hedge_response": "true",
                "buffer_response_kb": -5,
            }
        )
        self.assertFalse(loaded.retry_non_idempotent)
        self.assertEqual(loaded.retry_budget, 120.0)
        self.assertTrue(loaded.hedge_response)
        self.assertEqual(loaded.buffer_response_kb, 0)
        loaded.apply()
        self.assertFalse(config.RETRY_NON_IDEMPOTENT_POOL)
        self.assertEqual(config.RETRY_BUDGET, 120.0)
        self.assertTrue(config.HEDGE_RESPONSE)
        self.assertEqual(config.BUFFER_RESPONSE_MAX, 0)
