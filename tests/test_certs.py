from __future__ import annotations
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import config
import certs
class NameMatchTest(unittest.TestCase):
    def test_exact(self) -> None:
        self.assertTrue(certs.name_matches(["github.com"], "github.com"))
    def test_wildcard_one_label(self) -> None:
        names = ["*.github.com"]
        self.assertTrue(certs.name_matches(names, "api.github.com"))
        self.assertFalse(certs.name_matches(names, "a.b.github.com"))
        self.assertFalse(certs.name_matches(names, "github.com"))
    def test_case_and_trailing_dot(self) -> None:
        self.assertTrue(certs.name_matches(["GitHub.com"], "github.com."))
    def test_cert_names_collects_san_and_cn(self) -> None:
        cert = {
            "subjectAltName": (("DNS", "a.github.com"), ("IP Address", "127.0.0.1")),
            "subject": ((("commonName", "ghx-local"),),),
        }
        names = certs.cert_names(cert)
        self.assertIn("a.github.com", names)
        self.assertIn("127.0.0.1", names)
        self.assertIn("ghx-local", names)
    def test_cert_names_handles_empty(self) -> None:
        self.assertEqual(certs.cert_names(None), [])
        self.assertEqual(certs.cert_names({}), [])
class PickNameTest(unittest.TestCase):
    def setUp(self) -> None:
        self.service = certs.CertService(config.DomainSet())
    def test_wildcard_covers_one_label(self) -> None:
        self.assertEqual(self.service._pick_name("a.github.com"), "*.github.com")
    def test_deep_subdomain_is_not_covered_by_shallow_wildcard(self) -> None:
        self.assertEqual(self.service._pick_name("a.b.github.com"), certs.FALLBACK_NAME)
    def test_multi_label_wildcard_is_honoured(self) -> None:
        self.assertEqual(
            self.service._pick_name("x-8080.app.github.dev"), "*.app.github.dev"
        )
        self.assertEqual(
            self.service._pick_name("api.githubcopilot.com"), "api.githubcopilot.com"
        )
    def test_exact_host_is_kept(self) -> None:
        self.assertEqual(self.service._pick_name("gist.github.com"), "gist.github.com")
        self.assertEqual(
            self.service._pick_name("pipelines.actions.githubusercontent.com"),
            "pipelines.actions.githubusercontent.com",
        )
class CertFamilyTest(unittest.TestCase):
    def test_same_site_is_accepted_when_relaxed(self) -> None:
        self.assertTrue(
            certs.verify_peer(["*.githubusercontent.com"], "raw.githubusercontent.com", True)
        )
        self.assertTrue(certs.verify_peer(["*.github.io"], "someone.github.io", True))
    def test_other_site_is_still_rejected(self) -> None:
        self.assertFalse(
            certs.verify_peer(["evil.example"], "raw.githubusercontent.com", True)
        )
        self.assertFalse(
            certs.verify_peer(
                ["*.githubusercontent.com"], "a.raw.githubusercontent.com", False
            )
        )
        self.assertTrue(
            certs.verify_peer(
                ["*.githubusercontent.com"], "a.raw.githubusercontent.com", True
            )
        )
    def test_exact_name_wins_even_without_relax(self) -> None:
        self.assertTrue(certs.verify_peer(["gist.github.com"], "gist.github.com", False))
class SafeNameTest(unittest.TestCase):
    def test_wildcard_is_flattened(self) -> None:
        self.assertEqual(certs._safe_name("*.github.com"), "wildcard.github.com")
    def test_illegal_characters(self) -> None:
        self.assertEqual(certs._safe_name("a:b*c"), "a_b_c")
    def test_empty_falls_back(self) -> None:
        self.assertEqual(certs._safe_name("..."), certs.FALLBACK_NAME)
@unittest.skipUnless(certs.find_openssl(), "需要 openssl 才能签发测试证书")
class PermissionTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "仅 Windows 的 ACL")
    def test_current_user_sid_is_available(self) -> None:
        sid = certs._current_user_sid()
        self.assertTrue(sid and sid.startswith("S-1-"), sid)
    @unittest.skipUnless(sys.platform == "win32", "仅 Windows 的 ACL")
    def test_harden_survives_wrong_username_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.pem"
            path.write_text("secret", encoding="ascii")
            with mock.patch.dict("os.environ", {"USERNAME": "WrongUserNameForTest"}):
                certs._harden(path)
            self.assertTrue(certs._readable(path))
            self.assertEqual(path.read_text(encoding="ascii"), "secret")
    @unittest.skipUnless(sys.platform == "win32", "仅 Windows 的 ACL")
    def test_repair_access_recovers_locked_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.pem"
            path.write_text("secret", encoding="ascii")
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", "SYSTEM:F"],
                capture_output=True,
                timeout=15,
            )
            self.assertTrue(certs._repair_access(path))
            self.assertTrue(certs._readable(path))


@unittest.skipUnless(certs.find_openssl(), "需要 openssl 才能签发测试证书")
class IssuanceTest(unittest.TestCase):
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
    def test_ca_and_leaf_are_created_once(self) -> None:
        service = certs.CertService(config.DomainSet())
        self.assertTrue(service.ensure_ca())
        self.assertFalse(service.ensure_ca(), "第二次不应重建根证书")
        self.assertTrue(config.CA_CERT_FILE.is_file())
        self.assertTrue(config.CA_KEY_FILE.is_file())
        ctx = service.context_for("gist.github.com")
        self.assertIsNotNone(ctx)
        leaf = config.LEAF_DIR / "gist.github.com.crt"
        self.assertTrue(leaf.is_file())
        self.assertTrue((config.LEAF_DIR / "gist.github.com.key").is_file())
        mtime = leaf.stat().st_mtime
        self.assertIs(service.context_for("gist.github.com"), ctx)
        self.assertEqual(leaf.stat().st_mtime, mtime)
    def test_thumbprint_is_sha1_hex(self) -> None:
        service = certs.CertService(config.DomainSet())
        service.ensure_ca()
        thumb = service.thumbprint()
        self.assertEqual(len(thumb), 40)
        self.assertTrue(all(ch in "0123456789ABCDEF" for ch in thumb))
if __name__ == "__main__":
    unittest.main()
