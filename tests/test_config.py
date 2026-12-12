from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config


class DomainPatternTest(unittest.TestCase):
    def test_exact_match(self) -> None:
        pattern = config.DomainPattern("github.com")
        self.assertTrue(pattern.match("github.com"))
        self.assertTrue(pattern.match("GitHub.COM"))
        self.assertFalse(pattern.match("api.github.com"))

    def test_wildcard_matches_single_label(self) -> None:
        pattern = config.DomainPattern("*.github.com")
        self.assertTrue(pattern.match("api.github.com"))
        self.assertTrue(pattern.match("a.github.com"))
        self.assertFalse(pattern.match("a.b.github.com"))
        self.assertFalse(pattern.match("github.com"))

    def test_wildcard_does_not_cross_dot(self) -> None:
        pattern = config.DomainPattern("*.githubusercontent.com")
        self.assertTrue(pattern.match("raw.githubusercontent.com"))
        self.assertFalse(pattern.match("a.raw.githubusercontent.com"))

    def test_specific_pattern_wins(self) -> None:
        domain_set = config.DomainSet(
            {
                "*.github.com": config.DomainConfig(tls_ignore_name_mismatch=True),
                "gist.github.com": config.DomainConfig(tls_sni=True),
            }
        )
        self.assertTrue(domain_set.get("gist.github.com").tls_sni)
        self.assertTrue(domain_set.get("api.github.com").tls_ignore_name_mismatch)
        self.assertIsNone(domain_set.get("example.com"))

    def test_default_config_is_used_for_unknown(self) -> None:
        domain_set = config.DomainSet({})
        self.assertEqual(
            domain_set.config_or_default("x.github.com"), config.DEFAULT_DOMAIN_CONFIG
        )

    def test_patterns_are_stable(self) -> None:
        domain_set = config.DomainSet({"b.github.com": config.DomainConfig()})
        self.assertEqual(domain_set.patterns, ["b.github.com"])


class CoverageTest(unittest.TestCase):
    def test_github_ecosystem_is_covered(self) -> None:
        domain_set = config.DomainSet()
        for host in (
            "github.com",
            "alive.github.com",
            "api.githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
            "raw.githubusercontent.com",
            "someone.github.io",
            "x-8080.app.github.dev",
            "github-cloud.s3.amazonaws.com",
            "ghcr.io",
        ):
            self.assertTrue(domain_set.match(host), host)
        self.assertFalse(domain_set.match("example.com"))

    def test_hosts_list_covers_what_hosts_can_write(self) -> None:
        for host in ("alive.github.com", "api.githubcopilot.com", "ghcr.io"):
            self.assertIn(host, config.HOSTS_DOMAINS)
        self.assertNotIn("ssh.github.com", config.HOSTS_DOMAINS)


class SniTest(unittest.TestCase):
    def test_sni_disabled_returns_none(self) -> None:
        cfg = config.DomainConfig(tls_sni=False)
        self.assertIsNone(cfg.sni_for("a.github.com", "1.2.3.4"))

    def test_placeholders_are_substituted(self) -> None:
        cfg = config.DomainConfig(tls_sni=True, tls_sni_pattern="@ipaddress.example")
        self.assertEqual(cfg.sni_for("a.github.com", "1.2.3.4"), "1.2.3.4.example")

    def test_default_pattern_is_domain(self) -> None:
        cfg = config.DomainConfig(tls_sni=True)
        self.assertEqual(cfg.sni_for("a.github.com"), "a.github.com")


class HintTest(unittest.TestCase):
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

    def test_missing_file_falls_back_to_builtin(self) -> None:
        hints = config.hint_ips("raw.githubusercontent.com")
        self.assertIn("185.199.108.133", hints)

    def test_user_hints_come_first_and_merge(self) -> None:
        self.path.write_text(
            json.dumps({"raw.githubusercontent.com": {"ips": ["1.2.3.4"]}}),
            encoding="utf-8",
        )
        hints = config.hint_ips("raw.githubusercontent.com")
        self.assertEqual(hints[0], "1.2.3.4")
        self.assertIn("185.199.108.133", hints)

    def test_invalid_entries_are_ignored(self) -> None:
        self.path.write_text(
            json.dumps(
                {
                    "raw.githubusercontent.com": {"ips": ["not-an-ip", "5.6.7.8"]},
                    "bad": "oops",
                }
            ),
            encoding="utf-8",
        )
        hints = config.hint_ips("raw.githubusercontent.com")
        self.assertEqual(hints[0], "5.6.7.8")
        self.assertEqual(config.hint_ips("bad"), ())

    def test_broken_json_does_not_raise(self) -> None:
        self.path.write_text("{", encoding="utf-8")
        self.assertEqual(config.hint_ips("central.github.com"), ())

    def test_unknown_host_has_no_hints(self) -> None:
        self.assertEqual(config.hint_ips("example.com"), ())


class OverrideTest(unittest.TestCase):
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

    def test_status_and_content_override(self) -> None:
        self.path.write_text(
            json.dumps(
                {"collector.github.com": {"status": 204, "content": "bye"}},
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        domain_set = config.DomainSet()
        cfg = domain_set.config_or_default("collector.github.com")
        self.assertEqual(cfg.status, 204)
        self.assertEqual(cfg.content_value, "bye")

    def test_sni_and_ignore_mismatch_override(self) -> None:
        self.path.write_text(
            json.dumps(
                {
                    "github.com": {"ips": ["1.2.3.4"], "sni": False},
                    "raw.githubusercontent.com": {"ignore_name_mismatch": "on"},
                }
            ),
            encoding="utf-8",
        )
        domain_set = config.DomainSet()
        self.assertFalse(domain_set.config_or_default("github.com").tls_sni)
        self.assertTrue(
            domain_set.config_or_default("raw.githubusercontent.com").tls_ignore_name_mismatch
        )
        self.assertEqual(config.hint_ips("github.com")[0], "1.2.3.4")

    def test_ips_only_leaves_builtin_policy(self) -> None:
        self.path.write_text(
            json.dumps({"github.com": {"ips": ["1.2.3.4"]}}), encoding="utf-8"
        )
        cfg = config.DomainSet().config_or_default("github.com")
        self.assertFalse(cfg.tls_sni, "只写地址不应改掉 github.com 的既有策略")

    def test_explicit_configs_ignore_file(self) -> None:
        self.path.write_text(
            json.dumps({"unit.test": {"status": 204}}), encoding="utf-8"
        )
        domain_set = config.DomainSet({"unit.test": config.DomainConfig()})
        self.assertEqual(domain_set.config_or_default("unit.test").status, 0)

    def test_broken_file_keeps_builtins(self) -> None:
        self.path.write_text("{", encoding="utf-8")
        domain_set = config.DomainSet()
        self.assertTrue(domain_set.match("github.com"))


class PortTest(unittest.TestCase):
    def test_can_bind_free_port(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.assertTrue(config.can_bind(port))

    def test_can_bind_reports_occupied_port(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            port = busy.getsockname()[1]
            self.assertFalse(config.can_bind(port))

    def test_pick_port_skips_used(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            base = probe.getsockname()[1]
        port = config.pick_port(base, {base})
        self.assertGreater(port, base)


if __name__ == "__main__":
    unittest.main()
