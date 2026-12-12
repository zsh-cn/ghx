from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

import config
import projects
from projects import ProjectItem, Projects


class ProjectsDefaultTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "projects.json"
        self.proj = Projects(self.path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_defaults_cover_builtin_hosts(self) -> None:
        hosts = set(self.proj.hosts())
        for host in config.HOSTS_DOMAINS:
            self.assertIn(host, hosts)
        for pattern in config.WILDCARD_DOMAINS:
            self.assertNotIn(pattern, hosts)
            self.assertIn(pattern, self.proj.patterns())

    def test_domain_set_matches_github_ecosystem(self) -> None:
        domain_set = self.proj.domain_set()
        for host in (
            "github.com",
            "alive.github.com",
            "api.githubcopilot.com",
            "raw.githubusercontent.com",
            "someone.github.io",
            "github-cloud.s3.amazonaws.com",
            "ghcr.io",
        ):
            self.assertTrue(domain_set.match(host), host)
        self.assertFalse(domain_set.match("example.com"))

    def test_builtin_policy_is_carried(self) -> None:
        domain_set = self.proj.domain_set()
        self.assertFalse(domain_set.config_or_default("github.com").tls_sni)
        self.assertTrue(
            domain_set.config_or_default("raw.githubusercontent.com").tls_ignore_name_mismatch
        )

    def test_disable_item_removes_domain(self) -> None:
        self.assertTrue(self.proj.set_enabled("github.com", False))
        domain_set = self.proj.domain_set()
        self.assertFalse(domain_set.match("github.com"))
        self.assertNotIn("github.com", self.proj.hosts())

    def test_save_and_reload_roundtrip(self) -> None:
        self.proj.set_enabled("ghcr.io", False)
        again = Projects(self.path)
        self.assertFalse(again.find("ghcr.io").enabled)
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], projects.PROJECTS_VERSION)
        self.assertTrue(payload["groups"])

    def test_extra_ports_are_listed(self) -> None:
        item = self.proj.find("ghcr.io")
        item.port = 5000
        self.assertEqual(self.proj.ports(), [5000])
        self.assertEqual(self.proj.port_map().get("ghcr.io"), 5000)


class ProjectItemTest(unittest.TestCase):
    def test_accepts_steam_style_strings(self) -> None:
        item = ProjectItem.from_payload(
            {
                "name": "下载",
                "match": "raw.githubusercontent.com, codeload.github.com\nobjects.githubusercontent.com",
                "forward": "fastly.github.com",
                "ignore_cert": "on",
                "port": "443",
                "ip": "140.82.112.3",
            }
        )
        self.assertEqual(len(item.match), 3)
        self.assertEqual(item.forward, "fastly.github.com")
        self.assertTrue(item.ignore_cert)
        cfg = item.as_config()
        self.assertEqual(cfg.destination, "fastly.github.com")
        self.assertEqual(cfg.ip, "140.82.112.3")
        self.assertTrue(cfg.tls_ignore_name_mismatch)

    def test_sni_false_means_no_sni(self) -> None:
        item = ProjectItem(name="a", match=["a.example"], sni=False)
        self.assertIsNone(item.as_config().sni_for("a.example"))

    def test_sni_template_placeholders(self) -> None:
        item = ProjectItem(name="a", match=["a.example"], sni="@ipaddress.example")
        self.assertEqual(item.as_config().sni_for("a.example", "1.2.3.4"), "1.2.3.4.example")

    def test_plain_string_payload_creates_item(self) -> None:
        item = ProjectItem.from_payload("gist.github.com", order=3)
        self.assertEqual(item.name, "gist.github.com")
        self.assertEqual(item.match, ["gist.github.com"])
        self.assertEqual(item.order, 3)

    def test_wildcard_items_never_write_hosts(self) -> None:
        item = ProjectItem(name="*.github.io", match=["*.github.io"])
        self.assertEqual(item.hosts_domains(), [])


class UpstreamProxyParseTest(unittest.TestCase):
    def tearDown(self) -> None:
        config.UPSTREAM_PROXY = ""

    def test_empty_means_direct(self) -> None:
        config.UPSTREAM_PROXY = ""
        self.assertIsNone(__import__("server").upstream_proxy())

    def test_http_proxy_with_auth(self) -> None:
        import server

        config.UPSTREAM_PROXY = "http://user:pass@127.0.0.1:8080"
        proxy = server.upstream_proxy()
        self.assertIsNotNone(proxy)
        self.assertFalse(proxy.socks)
        self.assertEqual(proxy.host, "127.0.0.1")
        self.assertEqual(proxy.port, 8080)
        self.assertEqual(proxy.user, "user")

    def test_socks5_default_port(self) -> None:
        import server

        config.UPSTREAM_PROXY = "socks5://10.0.0.1"
        proxy = server.upstream_proxy()
        self.assertTrue(proxy.socks)
        self.assertEqual(proxy.port, 1080)

    def test_unknown_scheme_is_ignored(self) -> None:
        import server

        config.UPSTREAM_PROXY = "ftp://example.com"
        self.assertIsNone(server.upstream_proxy())


class PoolLifetimeTest(unittest.TestCase):

    class _StubConn:

        def __init__(self, uses: int = 0, created: float = 0.0) -> None:
            self.tls = object()
            self.closed = False
            self._buf = bytearray()
            self.buffered = 0
            self.uses = uses
            self.created = created
            self.aborted = False

        def abort(self) -> None:
            self.aborted = True

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.pool = __import__("server").UpstreamPool()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_too_many_requests_is_not_reused(self) -> None:
        old = (config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE)
        config.POOL_MAX_REQUESTS = 2
        config.POOL_MAX_AGE = 300.0
        try:
            conn = self._StubConn(uses=2)
            self.pool.release(("github.com", 443), conn)
            self.assertTrue(conn.aborted)
            self.assertIsNone(self.pool.take(("github.com", 443)))
        finally:
            config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE = old

    def test_too_old_is_not_reused(self) -> None:
        old = (config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE)
        config.POOL_MAX_REQUESTS = 100
        config.POOL_MAX_AGE = 300.0
        try:
            conn = self._StubConn(created=time.monotonic() - 400.0)
            self.pool.release(("github.com", 443), conn)
            self.assertTrue(conn.aborted)
        finally:
            config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE = old

    def test_fresh_connection_is_reused(self) -> None:
        old = (config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE)
        config.POOL_MAX_REQUESTS = 100
        config.POOL_MAX_AGE = 300.0
        try:
            conn = self._StubConn(created=time.monotonic())
            self.pool.release(("github.com", 443), conn)
            self.assertFalse(conn.aborted)
            self.assertIsNotNone(self.pool.take(("github.com", 443)))
        finally:
            config.POOL_MAX_REQUESTS, config.POOL_MAX_AGE = old


if __name__ == "__main__":
    unittest.main()
