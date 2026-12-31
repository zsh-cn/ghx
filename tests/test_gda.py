from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import config
from gda import __version__, parser
from gda.downloader import unique_file_path
from gda.gitclone import parse_git_progress
from gda.optimizer import mirror_url
from gda.settings import GdaSettings, clean_mirrors, load

class GdaVersionTests(unittest.TestCase):
    def test_shared_version(self):
        self.assertEqual(__version__, config.VERSION)

class GdaParserTests(unittest.TestCase):
    def test_release_download_url(self):
        p = parser.parse_input("https://github.com/cli/cli/releases/download/v2.60.0/gh_2.60.0_windows_amd64.zip")
        self.assertEqual(p.kind, "release_asset")
        self.assertEqual(p.owner, "cli")
        self.assertEqual(p.repo, "cli")
        self.assertEqual(p.tag, "v2.60.0")
        self.assertEqual(p.filename, "gh_2.60.0_windows_amd64.zip")

    def test_release_tag_and_latest(self):
        p1 = parser.parse_input("https://github.com/owner/repo/releases/tag/v1.0.0")
        self.assertEqual(p1.kind, "release_page")
        self.assertEqual(p1.tag, "v1.0.0")
        p2 = parser.parse_input("https://github.com/owner/repo/releases/latest")
        self.assertEqual(p2.kind, "release_page")
        self.assertEqual(p2.tag, "latest")

    def test_blob_to_raw(self):
        p = parser.parse_input("https://github.com/owner/repo/blob/main/docs/a%20b.txt")
        self.assertEqual(p.kind, "raw")
        self.assertEqual(p.ref, "main")
        self.assertEqual(p.path, "docs/a b.txt")
        self.assertEqual(p.url, "https://raw.githubusercontent.com/owner/repo/main/docs/a%20b.txt")
        self.assertEqual(p.filename, "a b.txt")

    def test_raw_direct(self):
        p = parser.parse_input("https://raw.githubusercontent.com/o/r/v1/src/main.py")
        self.assertEqual(p.kind, "raw")
        self.assertEqual(p.ref, "v1")
        self.assertEqual(p.filename, "main.py")

    def test_branch_archive_and_short_repo(self):
        p = parser.parse_input("https://github.com/owner/repo/archive/refs/heads/dev.zip")
        self.assertEqual(p.kind, "source_zip")
        self.assertEqual(p.ref, "dev")
        self.assertIn("/owner/repo/zip/dev", p.url)

        p2 = parser.parse_input("owner/repo@feature/x", kind_hint="source_zip")
        self.assertEqual(p2.kind, "source_zip")
        self.assertEqual(p2.ref, "feature/x")
        self.assertIn("/zip/feature%2Fx", p2.url)

    def test_git_ssh_and_tree(self):
        p = parser.parse_input("git@github.com:owner/repo.git")
        self.assertEqual(p.kind, "git")
        self.assertEqual(p.url, "https://github.com/owner/repo.git")
        p2 = parser.parse_input("https://github.com/owner/repo/tree/dev")
        self.assertEqual(p2.ref, "dev")
        p3 = parser.parse_input("owner/repo", kind_hint="git")
        self.assertEqual(p3.kind, "git")

    def test_invalid_input(self):
        for bad in ("", "not a url at all", "https://github.com/onlyowner"):
            with self.assertRaises(ValueError):
                parser.parse_input(bad)

    def test_filename_sanitize_and_cd(self):
        self.assertEqual(parser.sanitize_filename('a<b>:"c".zip'), "a_b___c_.zip")
        self.assertEqual(
            parser.content_disposition_filename("attachment; filename*=UTF-8''%E6%96%87%E4%BB%B6.zip"),
            "文件.zip",
        )
        self.assertEqual(
            parser.content_disposition_filename('attachment; filename="hello world.tar.gz"'),
            "hello world.tar.gz",
        )

class GdaSettingsAndMirrorTests(unittest.TestCase):
    def test_mirror_url_and_clean(self):
        self.assertEqual(
            mirror_url("https://gh.example/", "https://github.com/a/b.zip"),
            "https://gh.example/https://github.com/a/b.zip",
        )
        self.assertEqual(
            mirror_url("https://m.example/?u={url}", "https://github.com/a"),
            "https://m.example/?u=https://github.com/a",
        )
        cleaned = clean_mirrors("gh1.top\nhttps://gh2.top/\ngh1.top")
        self.assertEqual(cleaned, ["https://gh1.top/", "https://gh2.top/"])

    def test_settings_clamp_and_proxy(self):
        s = GdaSettings(threads=999, chunk_mb=0, timeout=-2, proxy="127.0.0.1:7890").clean()
        self.assertEqual(s.threads, 64)
        self.assertEqual(s.chunk_mb, 1)
        self.assertEqual(s.timeout, 3.0)
        self.assertEqual(s.proxy, "http://127.0.0.1:7890")
        s2 = GdaSettings(proxy="socks5://127.0.0.1:1080").clean()
        self.assertEqual(s2.proxy, "")

    def test_settings_save_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gda_settings.json"
            original = GdaSettings(threads=24, github_token="tok", mirrors=["https://x.top/"])
            original.save(path)
            loaded = load(path)
            self.assertEqual(loaded.threads, 24)
            self.assertEqual(loaded.github_token, "tok")
            self.assertEqual(loaded.mirrors, ["https://x.top/"])

    def test_unique_file_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.zip").write_bytes(b"1")
            chosen = unique_file_path(base, "a.zip")
            self.assertEqual(chosen.name, "a (1).zip")

class GitProgressTests(unittest.TestCase):
    def test_parse_receiving_objects(self):
        info = parse_git_progress("Receiving objects:  42% (512/1234), 12.34 MiB | 5.67 MiB/s")
        self.assertIsNotNone(info)
        self.assertEqual(info["stage"], "接收对象")
        self.assertEqual(info["percent"], 42.0)
        self.assertEqual(info["speed_text"], "5.67 MiB/s")

    def test_parse_deltas_and_other(self):
        info = parse_git_progress("Resolving deltas: 100% (100/100), done.")
        self.assertEqual(info["percent"], 100.0)
        self.assertIsNone(parse_git_progress("Cloning into 'foo'..."))

if __name__ == "__main__":
    unittest.main()
