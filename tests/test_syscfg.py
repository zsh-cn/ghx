from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config
import syscfg

ORIGINAL = (
    "# 本地 hosts\n"
    "127.0.0.1 localhost\n"
    "140.82.112.3 github.com\n"
    "10.0.0.5 intranet.corp\n"
)


class StripBlockTest(unittest.TestCase):
    def test_block_is_removed(self) -> None:
        lines = ["a", syscfg.BEGIN_MARK, "127.0.0.1 github.com", syscfg.END_MARK, "b"]
        kept, found = syscfg._strip_block(lines)
        self.assertTrue(found)
        self.assertEqual(kept, ["a", "b"])

    def test_no_block(self) -> None:
        kept, found = syscfg._strip_block(["a", "b"])
        self.assertFalse(found)
        self.assertEqual(kept, ["a", "b"])


@unittest.skipUnless(syscfg.supported(), "hosts 接管只在 Windows 上实现")
class HostsRoundTripTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.hosts = Path(self._tmp.name) / "hosts"
        self.hosts.write_bytes(ORIGINAL.encode("utf-8"))
        self._patches = [
            mock.patch.object(syscfg, "HOSTS_PATH", self.hosts),
            mock.patch.object(syscfg, "flush_dns", lambda: None),
        ]
        for patch in self._patches:
            patch.start()
        self.domain_set = config.DomainSet()

    def tearDown(self) -> None:
        for patch in self._patches:
            patch.stop()
        self._tmp.cleanup()

    def test_apply_then_restore_returns_original(self) -> None:
        self.assertTrue(syscfg.apply_hosts(("github.com", "api.github.com"), self.domain_set))
        text = self.hosts.read_text("utf-8")
        self.assertIn(syscfg.BEGIN_MARK, text)
        self.assertIn("127.0.0.1 github.com", text)
        self.assertIn("127.0.0.1 api.github.com", text)
        self.assertIn(syscfg.CONFLICT_MARK + "140.82.112.3 github.com", text)
        self.assertIn("10.0.0.5 intranet.corp", text)

        self.assertTrue(syscfg.restore_hosts())
        self.assertEqual(self.hosts.read_text("utf-8"), ORIGINAL)

    def test_lf_file_stays_lf(self) -> None:
        self.hosts.write_bytes(b"127.0.0.1 localhost\n")
        syscfg.apply_hosts(("github.com",), self.domain_set)
        raw = self.hosts.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        syscfg.restore_hosts()
        self.assertEqual(self.hosts.read_bytes(), b"127.0.0.1 localhost\n")

    def test_apply_is_idempotent(self) -> None:
        syscfg.apply_hosts(("github.com",), self.domain_set)
        once = self.hosts.read_text("utf-8")
        syscfg.apply_hosts(("github.com",), self.domain_set)
        self.assertEqual(self.hosts.read_text("utf-8"), once)
        self.assertEqual(once.count(syscfg.BEGIN_MARK), 1)

    def test_restore_without_block_is_noop(self) -> None:
        self.assertFalse(syscfg.restore_hosts())
        self.assertEqual(self.hosts.read_text("utf-8"), ORIGINAL)


class DnsScriptTest(unittest.TestCase):
    def test_apply_points_to_loopback_with_backup(self) -> None:
        snapshot = [{"index": 4, "dhcp": True, "servers": ["192.168.1.1"]}]
        script = syscfg._set_dns_script(snapshot, ("127.0.0.1", "223.5.5.5"))
        self.assertIn("InterfaceIndex 4", script)
        self.assertIn("'127.0.0.1'", script)
        self.assertIn("'223.5.5.5'", script)

    def test_restore_uses_original_servers_or_reset(self) -> None:
        snapshot = [
            {"index": 4, "dhcp": True, "servers": ["192.168.1.1"]},
            {"index": 18, "dhcp": True, "servers": []},
        ]
        script = syscfg._set_dns_script(snapshot, None)
        self.assertIn("'192.168.1.1'", script)
        self.assertIn("InterfaceIndex 18 -ResetServerAddresses", script)
        self.assertNotIn("127.0.0.1", script)

    def test_snapshot_parses_powershell_json(self) -> None:
        payload = (
            '[{"InterfaceIndex":4,"DHCPEnabled":true,"DNSServerSearchOrder":["192.168.1.1"]},'
            '{"InterfaceIndex":9,"DHCPEnabled":true,"DNSServerSearchOrder":null}]'
        )
        with mock.patch.object(syscfg, "_run_powershell", return_value=(True, payload)):
            snapshot = syscfg.dns_snapshot()
        self.assertIsNotNone(snapshot)
        assert snapshot is not None
        self.assertEqual(snapshot[0]["index"], 4)
        self.assertEqual(snapshot[0]["servers"], ["192.168.1.1"])
        self.assertEqual(snapshot[1]["servers"], [])

    def test_snapshot_reports_failure(self) -> None:
        with mock.patch.object(syscfg, "_run_powershell", return_value=(False, "")):
            self.assertIsNone(syscfg.dns_snapshot())
        with mock.patch.object(syscfg, "_run_powershell", return_value=(True, "")):
            self.assertEqual(syscfg.dns_snapshot(), [])

    def test_apply_and_restore_call_flush_only_on_success(self) -> None:
        snapshot = [{"index": 4, "dhcp": True, "servers": ["192.168.1.1"]}]
        with mock.patch.object(syscfg, "_run_powershell", return_value=(True, "")), mock.patch.object(
            syscfg, "flush_dns"
        ) as flush:
            self.assertTrue(syscfg.dns_apply(snapshot))
            flush.assert_called_once()
        with mock.patch.object(syscfg, "_run_powershell", return_value=(False, "")), mock.patch.object(
            syscfg, "flush_dns"
        ) as flush:
            self.assertFalse(syscfg.dns_apply(snapshot))
            flush.assert_not_called()

    def test_empty_snapshot_is_not_applied(self) -> None:
        self.assertFalse(syscfg.dns_apply([]))
        self.assertFalse(syscfg.dns_restore([]))


if __name__ == "__main__":
    unittest.main()
