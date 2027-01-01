from __future__ import annotations

import hashlib
import http.server
import json
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from gda.downloader import DownloadTask
from gda.optimizer import Candidate
from gda.settings import GdaSettings

PAYLOAD = bytes((i * 37 + 11) % 251 for i in range(5 * 1024 * 1024 + 12345))
PAYLOAD_SHA256 = hashlib.sha256(PAYLOAD).hexdigest()
SMALL_PAYLOAD = b"small-readme-content\n" * 800

class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):
        pass

class MockFileServer:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []
        self.max_source_concurrency = 0
        self.active_sources: dict[str, int] = {}
        self.source_hits: dict[str, int] = {}
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                with outer.lock:
                    outer.requests.append((path, self.headers.get("Range", "")))
                if path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/file.bin")
                    self.send_header("Content-Disposition", 'attachment; filename="redirected.bin"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "/fail500":
                    body = b"internal error"
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path == "/missing":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                data = SMALL_PAYLOAD if path.startswith("/small") else PAYLOAD
                range_header = self.headers.get("Range")
                if range_header and path != "/norange":
                    spec = range_header[len("bytes="):] if range_header.startswith("bytes=") else range_header
                    start_s, end_s = spec.split("-", 1)
                    start = int(start_s)
                    end = int(end_s) if end_s else len(data) - 1
                    end = min(end, len(data) - 1)
                    if start >= len(data):
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{len(data)}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    chunk = data[start : end + 1]
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
                else:
                    chunk = data
                    self.send_response(200)

                self.send_header("Content-Length", str(len(chunk)))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("ETag", '"gda-test-etag-v1"')
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                tracked_source = path.startswith("/source-") and range_header != "bytes=0-0"
                if tracked_source:
                    with outer.lock:
                        outer.active_sources[path] = outer.active_sources.get(path, 0) + 1
                        outer.source_hits[path] = outer.source_hits.get(path, 0) + 1
                        outer.max_source_concurrency = max(
                            outer.max_source_concurrency, sum(outer.active_sources.values())
                        )
                try:
                    view = memoryview(chunk)
                    if path == "/trickle" and (not range_header or range_header != "bytes=0-0"):
                        for pos in range(0, len(view), 8192):
                            self.wfile.write(view[pos : pos + 8192])
                            self.wfile.flush()
                            time.sleep(0.25)
                    elif path == "/pausable":
                        for pos in range(0, len(view), 64 * 1024):
                            self.wfile.write(view[pos : pos + 64 * 1024])
                            self.wfile.flush()
                            time.sleep(0.2)
                    else:
                        for pos in range(0, len(view), 256 * 1024):
                            self.wfile.write(view[pos : pos + 256 * 1024])
                            self.wfile.flush()
                            time.sleep(0.005)
                except OSError:
                    self.close_connection = True
                finally:
                    if tracked_source:
                        with outer.lock:
                            outer.active_sources[path] -= 1

        self.httpd = _QuietServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.url_base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

class DownloaderIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = MockFileServer()
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def make_settings(self, **overrides) -> GdaSettings:
        base = dict(
            threads=8,
            chunk_mb=1,
            timeout=10.0,
            retries=4,
            use_direct=True,
            use_ip_opt=False,
            use_mirrors=False,
            use_system_proxy=False,
            probe_timeout=5.0,
            probe_bytes_kb=128,
        )
        base.update(overrides)
        return GdaSettings(**base).clean()

    def _run_and_wait(self, task: DownloadTask, timeout: float = 40.0) -> None:
        try:
            task.start()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if task.stats.state in ("completed", "error", "cancelled"):
                    return
                time.sleep(0.1)
            self.fail(f"下载超时，当前状态 {task.stats.state}: {task.stats.message}")
        finally:
            task.close()

    def test_multithread_range_download_and_hash(self):
        with TemporaryDirectory() as tmp:
            url = f"{self.server.url_base}/file.bin"
            task = DownloadTask(
                url,
                tmp,
                settings=self.make_settings(),
                expected_sha256=PAYLOAD_SHA256,
            )
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            out = Path(tmp) / "file.bin"
            self.assertEqual(out.read_bytes(), PAYLOAD)
            self.assertFalse(Path(str(out) + ".part").exists())
            self.assertFalse(Path(str(out) + ".part.json").exists())

    def test_redirect_filename_and_sha_mismatch(self):
        with TemporaryDirectory() as tmp:
            url = f"{self.server.url_base}/redirect"
            task = DownloadTask(url, tmp, settings=self.make_settings())
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual(task.dest_path.name, "redirected.bin")
            self.assertEqual(task.dest_path.read_bytes(), PAYLOAD)

        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/file.bin",
                tmp,
                settings=self.make_settings(),
                expected_sha256="0" * 64,
            )
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "error")
            self.assertIn("SHA-256", task.stats.message)
            self.assertFalse((Path(tmp) / "file.bin").exists())

    def test_single_stream_fallback_when_no_range(self):
        with TemporaryDirectory() as tmp:
            url = f"{self.server.url_base}/norange"
            task = DownloadTask(
                url, tmp, filename="single.bin", settings=self.make_settings(threads=4)
            )
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual((Path(tmp) / "single.bin").read_bytes(), PAYLOAD)

    def test_failover_from_broken_mirror(self):
        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/file.bin",
                tmp,
                settings=self.make_settings(threads=4),
            )
            candidates = [
                Candidate("mirror", "broken-mirror", f"{self.server.url_base}/fail500"),
                Candidate("direct", "good-local", f"{self.server.url_base}/file.bin"),
            ]
            task._candidates = lambda: candidates
            self._run_and_wait(task, timeout=60.0)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual(task.dest_path.read_bytes(), PAYLOAD)

    def test_pause_resume(self):
        url = f"{self.server.url_base}/pausable"
        with TemporaryDirectory() as tmp:
            settings = self.make_settings(threads=6, chunk_mb=1)
            task1 = DownloadTask(url, tmp, filename="file.bin", settings=settings)
            task1.start()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if task1.stats.state == "running" and task1.stats.done >= 256 * 1024:
                    break
                time.sleep(0.02)
            task1.pause()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and task1.stats.state != "paused":
                time.sleep(0.05)
            self.assertEqual(task1.stats.state, "paused")
            task1.resume()
            self._run_and_wait(task1)
            self.assertEqual(task1.stats.state, "completed", task1.stats.message)
            self.assertEqual((Path(tmp) / "file.bin").read_bytes(), PAYLOAD)

    def test_cross_instance_resume_uses_partial_segments(self):
        url = f"{self.server.url_base}/file.bin"
        with TemporaryDirectory() as tmp:
            size = len(PAYLOAD)
            split = 3 * 1024 * 1024 + 12345
            dest = Path(tmp) / "file.bin"
            part = Path(str(dest) + ".part")
            part.write_bytes(PAYLOAD[:split])
            meta_payload = {
                "version": 1,
                "url": url,
                "size": size,
                "etag": '"gda-test-etag-v1"',
                "last_modified": "",
                "saved_at": time.time(),
                "segments": [
                    [0, 2 * 1024 * 1024 - 1, 2 * 1024 * 1024],
                    [2 * 1024 * 1024, size - 1, split],
                ],
            }
            Path(str(part) + ".json").write_text(json.dumps(meta_payload), encoding="utf-8")

            with self.server.lock:
                self.server.requests.clear()
            task = DownloadTask(url, tmp, settings=self.make_settings(threads=4))
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual(dest.read_bytes(), PAYLOAD)
            with self.server.lock:
                ranges = [r for p, r in self.server.requests if p == "/file.bin" and r]
            self.assertIn(f"bytes={split}-{size - 1}", ranges, ranges)

    def test_small_file_uses_single_stream_full_get(self):
        with TemporaryDirectory() as tmp:
            url = f"{self.server.url_base}/small_readme.txt"
            with self.server.lock:
                self.server.requests.clear()
            task = DownloadTask(url, tmp, settings=self.make_settings(threads=8))
            self._run_and_wait(task)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual((Path(tmp) / "small_readme.txt").read_bytes(), SMALL_PAYLOAD)
            with self.server.lock:
                no_range_gets = [
                    1 for p, r in self.server.requests
                    if p == "/small_readme.txt" and not r
                ]
            self.assertGreaterEqual(len(no_range_gets), 1, "小文件应直接发普通 GET 而非分片")

    def test_single_stream_rotates_broken_candidates(self):
        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/norange",
                tmp,
                filename="rotated.bin",
                settings=self.make_settings(threads=4, retries=2),
            )
            candidates = [
                Candidate("mirror", "bad1", f"{self.server.url_base}/fail500"),
                Candidate("mirror", "bad2", f"{self.server.url_base}/missing"),
                Candidate("direct", "good", f"{self.server.url_base}/norange"),
            ]
            task._candidates = lambda: candidates
            with self.server.lock:
                self.server.requests.clear()
            self._run_and_wait(task, timeout=40)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual(task.dest_path.read_bytes(), PAYLOAD)
            with self.server.lock:
                bad1_hits = sum(1 for p, _ in self.server.requests if p == "/fail500")
            self.assertLessEqual(bad1_hits, 8, f"坏线路不应被反复死磕（命中 {bad1_hits} 次）")

    def test_slow_line_eviction_migrates_to_fast_line(self):
        with TemporaryDirectory() as tmp:
            url = f"{self.server.url_base}/trickle"
            settings = self.make_settings(threads=4, chunk_mb=1, timeout=8.0)
            task = DownloadTask(url, tmp, filename="evict_test.bin", settings=settings)
            candidates = [
                Candidate("ip", "slow-line", f"{self.server.url_base}/trickle"),
                Candidate("direct", "fast-line", f"{self.server.url_base}/file.bin"),
            ]
            task._candidates = lambda: candidates
            t0 = time.monotonic()
            try:
                task.start()
                deadline = time.monotonic() + 45.0
                while time.monotonic() < deadline:
                    if task.stats.state in ("completed", "error", "cancelled"):
                        break
                    time.sleep(0.1)
                task.wait(timeout=10)
                elapsed = time.monotonic() - t0
                self.assertEqual(task.stats.state, "completed", task.stats.message)
                self.assertEqual(task.dest_path.read_bytes(), PAYLOAD)
                self.assertLess(elapsed, 40.0, f"慢线换线耗时过长：{elapsed:.1f}s")
            finally:
                task.close()

    def test_weighted_selection_and_lane_assignment(self):
        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/file.bin",
                tmp,
                settings=self.make_settings(threads=8),
            )
            fast = Candidate("mirror", "fast", f"{self.server.url_base}/file.bin")
            medium = Candidate("direct", "medium", f"{self.server.url_base}/file.bin")
            slow_range_free = Candidate("mirror", "no-range", f"{self.server.url_base}/file.bin")
            candidates = [fast, medium, slow_range_free]
            task._candidate_weights = {fast.label: 3.0, medium.label: 1.0, slow_range_free.label: 10.0}
            task._candidate_range_ok = {fast.label: True, medium.label: True, slow_range_free.label: False}

            picks = [task._next_candidate(candidates, for_range=True).label for _ in range(24)]
            self.assertEqual(picks.count(fast.label), 18)
            self.assertEqual(picks.count(medium.label), 6)
            self.assertNotIn(slow_range_free.label, picks)

            lanes = task._lane_assignments(candidates, 8, for_range=True)
            labels = [c.label for c in lanes if c is not None]
            self.assertEqual(len(labels), 8)
            self.assertEqual(labels.count(fast.label), 6)
            self.assertEqual(labels.count(medium.label), 2)
            self.assertNotEqual(lanes[0].label, lanes[1].label)

            task._mark_candidate_failed(fast, cooldown=30.0)
            self.assertIs(task._next_candidate(candidates, for_range=True), medium)
            task._mark_candidate_failed(fast, cooldown=0.0)
            self.assertIs(task._next_candidate(candidates, fast, for_range=True), fast)

    def test_multi_source_weighted_download_runs_simultaneously(self):
        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/source-a",
                tmp,
                settings=self.make_settings(threads=8, chunk_mb=1),
            )
            cand_a = Candidate("mirror", "source-a", f"{self.server.url_base}/source-a")
            cand_b = Candidate("mirror", "source-b", f"{self.server.url_base}/source-b")
            candidates = [cand_a, cand_b]
            task._candidates = lambda: candidates
            task._candidate_weights = {cand_a.label: 2.0, cand_b.label: 1.0}
            task._candidate_range_ok = {cand_a.label: True, cand_b.label: True}
            with self.server.lock:
                self.server.max_source_concurrency = 0
                self.server.source_hits.clear()
            self._run_and_wait(task, timeout=40.0)
            self.assertEqual(task.stats.state, "completed", task.stats.message)
            self.assertEqual((Path(tmp) / "source-a").read_bytes(), PAYLOAD)
            with self.server.lock:
                self.assertGreaterEqual(self.server.max_source_concurrency, 2)
                self.assertGreater(self.server.source_hits.get("/source-a", 0), 0)
                self.assertGreater(self.server.source_hits.get("/source-b", 0), 0)

    def test_404_reports_error(self):
        with TemporaryDirectory() as tmp:
            task = DownloadTask(
                f"{self.server.url_base}/missing",
                tmp,
                settings=self.make_settings(use_direct=True, retries=0),
            )
            self._run_and_wait(task, timeout=20)
            self.assertEqual(task.stats.state, "error")
            self.assertIn("HTTP 404", task.stats.message)

if __name__ == "__main__":
    unittest.main()
