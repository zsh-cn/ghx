from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import config
from gda import __version__, parser
from gda.downloader import unique_file_path
from gda.gitclone import parse_git_progress
from gda.optimizer import (
    Candidate,
    IpSelector,
    LineOptimizer,
    ProbeResult,
    build_candidates,
    mirror_url,
    probe_candidate,
)
from gda import transport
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

class _FakeProbeResp:
    def __init__(self, chunks, headers=None, status=206, content_length=1024 * 1024):
        self._chunks = list(chunks)
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.status = status
        self.content_length = content_length
        self.redirect_headers = []
        self.url = "https://example.test/file.zip"
        self.closed = False

    def header(self, name, default=None):
        return self.headers.get(name.lower(), default)

    def set_read_deadline(self, _deadline):
        pass

    def read1(self, _size):
        item = self._chunks.pop(0) if self._chunks else b""
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self.closed = True


class GdaLineOptimizerTests(unittest.TestCase):
    def test_connect_ip_overrides_ip_map_and_redirect_uses_host_map(self):
        first_resp = mock.Mock()
        second_resp = mock.Mock()
        calls = []

        def fake_open(url, method, headers, timeout, proxy, hop_ip, pool, ctx, deadline=None):
            calls.append((url, hop_ip))
            if len(calls) == 1:
                return None, ("https://release-assets.githubusercontent.com/a.bin", {})
            return second_resp, None

        with mock.patch("gda.transport._open_once", side_effect=fake_open):
            got = transport.request(
                "https://github.com/a/b/releases/download/v1/a.zip",
                connect_ip="20.1.2.3",
                ip_map={
                    "github.com": "20.9.9.9",
                    "release-assets.githubusercontent.com": "20.8.8.8",
                },
                proxy="",
            )
        self.assertIs(got, second_resp)
        self.assertEqual(calls[0][1], "20.1.2.3")
        self.assertEqual(calls[1][1], "20.8.8.8")

    def test_probe_keeps_measured_speed_on_partial_read_and_rejects_html(self):
        cand = Candidate("mirror", "m.example", "https://m.example/https://github.com/a/f.zip", proxy="")
        partial = _FakeProbeResp(
            [b"x" * 65536] * 4 + [TimeoutError("connection reset")],
            headers={"Content-Type": "application/octet-stream"},
        )
        with mock.patch("gda.optimizer.transport.request", return_value=partial):
            result = probe_candidate(cand, timeout=3.0)
        self.assertTrue(result.ok)
        self.assertGreater(result.bps, 0)
        self.assertTrue(partial.closed)

        empty_timeout = _FakeProbeResp([TimeoutError("read timed out")])
        with mock.patch("gda.optimizer.transport.request", return_value=empty_timeout):
            failed = probe_candidate(cand, timeout=3.0)
        self.assertFalse(failed.ok)
        self.assertEqual(failed.bps, 0.0)

        html = _FakeProbeResp([b"<html>ok</html>"], headers={"Content-Type": "text/html"}, status=200)
        with mock.patch("gda.optimizer.transport.request", return_value=html):
            html_result = probe_candidate(cand, timeout=3.0)
        self.assertFalse(html_result.ok)
        self.assertIn("网页", html_result.error)

    def test_rank_waits_for_slower_fast_mirror_and_caches_complete_results(self):
        direct = Candidate("direct", "direct", "https://example.test/d")
        mirror = Candidate("mirror", "fast-mirror", "https://mirror.test/m")
        settings = GdaSettings(probe_timeout=3.0, use_system_proxy=False)

        def fake_probe(cand, **_kwargs):
            if cand.kind == "mirror":
                time.sleep(2.3)
                return ProbeResult(cand, True, 1.0, 0.2, 8 * 1024 * 1024, True)
            time.sleep(0.05)
            return ProbeResult(cand, True, 10.0, 0.05, 1024 * 1024, True)

        with mock.patch("gda.optimizer.build_candidates", return_value=[direct, mirror]), \
                mock.patch("gda.optimizer.probe_candidate", side_effect=fake_probe) as mocked:
            opt = LineOptimizer(ttl=120.0)
            ranked = opt.rank("https://example.test/d", settings, proxy="", force_probe=True)
            self.assertEqual(ranked[0].candidate, mirror)
            self.assertFalse(any(r.error == "本轮测速未返回（保底）" for r in ranked))
            cached = opt.rank("https://example.test/d", settings, proxy="")
            self.assertEqual(cached[0].candidate, mirror)
            self.assertEqual(mocked.call_count, 2)

    def test_rank_does_not_long_cache_all_failed_results(self):
        direct = Candidate("direct", "direct", "https://example.test/d")
        settings = GdaSettings(use_system_proxy=False)
        bad = ProbeResult(direct, False, 1e6, 0.0, 0.0, False, error="timed out")
        with mock.patch("gda.optimizer.build_candidates", return_value=[direct]), \
                mock.patch("gda.optimizer.probe_candidate", return_value=bad) as mocked:
            opt = LineOptimizer(ttl=120.0)
            opt.rank("https://example.test/d", settings, proxy="", force_probe=True)
            opt.rank("https://example.test/d", settings, proxy="")
            self.assertEqual(mocked.call_count, 2)

    def test_probe_selection_reserves_mirrors_and_builds_proxy_mirror_fallback(self):
        cands = [Candidate("ip", f"ip-{i}", "https://example.test") for i in range(12)]
        cands += [Candidate("mirror", f"m-{i}", f"https://m{i}.test") for i in range(4)]
        chosen, extra = LineOptimizer._select_probe_candidates(cands, 8)
        self.assertEqual(len(chosen), 8)
        self.assertGreaterEqual(sum(1 for c in chosen if c.kind == "mirror"), 2)
        self.assertEqual(len(extra), 8)

        mapping = {"github.com": "20.0.0.1"}
        with mock.patch("gda.optimizer.GLOBAL_IP_SELECTOR.ip_map_for", return_value=mapping), \
                mock.patch("gda.optimizer.GLOBAL_IP_SELECTOR.rank_ips", return_value=["20.0.0.1", "20.0.0.2", "20.0.0.3"]):
            built = build_candidates(
                "https://github.com/a/b/releases/download/v1/a.zip",
                GdaSettings(proxy="http://127.0.0.1:7890", use_system_proxy=False),
            )
        labels = [c.label for c in built]
        self.assertIn("GitHub 直连", labels)
        ip_cands = [c for c in built if c.kind == "ip"]
        self.assertTrue(ip_cands and all(c.connect_ip for c in ip_cands))
        self.assertTrue(any(c.kind == "mirror" and c.proxy == "" for c in built))
        self.assertTrue(any(c.kind == "mirror" and c.proxy == "http://127.0.0.1:7890" for c in built))

    def test_ip_selector_bandwidth_first_and_periodic_refresh(self):
        sel = IpSelector(ttl=5.0, refresh_interval=0.05, auto_refresh=False)
        self.addCleanup(sel.close)
        ips = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
        lat = {"1.1.1.1": 0.01, "2.2.2.2": 0.20, "3.3.3.3": 0.05}
        bw = {"1.1.1.1": 1.0, "2.2.2.2": 10.0, "3.3.3.3": 5.0}
        with mock.patch.object(sel, "resolve", return_value=ips), \
                mock.patch.object(sel, "tcp_latency", side_effect=lambda ip, _port: lat[ip]), \
                mock.patch.object(sel, "measure_bandwidth", side_effect=lambda _h, ip, _p: bw[ip]):
            self.assertEqual(sel.rank_ips("github.com", 3), ["2.2.2.2", "3.3.3.3", "1.1.1.1"])
            bw["1.1.1.1"] = 20.0
            self.assertEqual(sel.rank_ips("github.com", 3), ["2.2.2.2", "3.3.3.3", "1.1.1.1"])
            self.assertEqual(sel.rank_ips("github.com", 3, force_refresh=True), ["1.1.1.1", "2.2.2.2", "3.3.3.3"])

        bg = IpSelector(ttl=5.0, refresh_interval=0.05, auto_refresh=False)
        self.addCleanup(bg.close)
        bg._best_cache["github.com"] = (time.monotonic() - 10.0, ["9.9.9.9"])
        bg._tracked_hosts["github.com"] = time.monotonic()
        refreshed = []
        bg.rank_ips = lambda host, limit=4, force_refresh=False: refreshed.append((host, force_refresh))
        with mock.patch.object(bg._stop_event, "wait", side_effect=[False, True]):
            bg._refresh_loop()
        self.assertEqual(refreshed, [("github.com", True)])

if __name__ == "__main__":
    unittest.main()
