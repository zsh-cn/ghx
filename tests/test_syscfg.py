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


if __name__ == "__main__":
    unittest.main()
