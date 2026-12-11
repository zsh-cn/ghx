from __future__ import annotations

import time
import unittest

import config
from dnsclient import DnsClient, is_public_ipv4


class PublicAddressTest(unittest.TestCase):
    def test_public(self) -> None:
        self.assertTrue(is_public_ipv4("8.8.8.8"))
        self.assertTrue(is_public_ipv4("185.199.108.133"))

    def test_private_and_loopback(self) -> None:
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1"):
            self.assertFalse(is_public_ipv4(ip), ip)

    def test_garbage(self) -> None:
        self.assertFalse(is_public_ipv4("github.com"))
        self.assertFalse(is_public_ipv4(""))
        self.assertFalse(is_public_ipv4("2001:db8::1"))


class HealthMarkTest(unittest.TestCase):
    def test_failure_cools_down_shorter_than_success(self) -> None:
        client = DnsClient()
        client._mark("doh.pub", False)
        ok, expires = client._state["doh.pub"]
        self.assertFalse(ok)
        self.assertLessEqual(expires - time.monotonic(), config.STATE_TTL_BAD + 1)
        self.assertFalse(client._available("doh.pub"))

        client._mark("doh.pub", True)
        ok, expires = client._state["doh.pub"]
        self.assertTrue(ok)
        self.assertGreater(expires - time.monotonic(), config.STATE_TTL_BAD)
        self.assertTrue(client._available("doh.pub"))

    def test_expired_mark_is_forgotten(self) -> None:
        client = DnsClient()
        client._state["doh.pub"] = (False, time.monotonic() - 1)
        self.assertTrue(client._available("doh.pub"))
        self.assertNotIn("doh.pub", client._state)


class InvalidateTest(unittest.TestCase):
    def test_only_the_failing_domain_is_dropped(self) -> None:
        client = DnsClient()
        now = time.monotonic() + 60
        client._lookups[("doh.pub", "a.github.com")] = (["1.1.1.1"], now)
        client._lookups[("doh.pub", "b.github.com")] = (["2.2.2.2"], now)
        client.invalidate("a.github.com")
        self.assertNotIn(("doh.pub", "a.github.com"), client._lookups)
        self.assertIn(("doh.pub", "b.github.com"), client._lookups)

    def test_invalidate_empty_is_noop(self) -> None:
        client = DnsClient()
        client._lookups[("doh.pub", "a.github.com")] = (["1.1.1.1"], 0)
        client.invalidate("")
        self.assertEqual(len(client._lookups), 1)


class ServerListTest(unittest.TestCase):
    def test_system_resolver_is_last(self) -> None:
        servers = DnsClient().servers()
        self.assertEqual(servers[-1], "system")
        self.assertIn("doh.pub", servers)


if __name__ == "__main__":
    unittest.main()
