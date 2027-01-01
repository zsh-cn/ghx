from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import parser, transport
from .optimizer import Candidate, LineOptimizer
from .settings import GdaSettings

MIN_STEAL_REMAINING = 512 * 1024
MAX_WEIGHTED_SOURCES = 8
MULTI_MIN_BYTES = 512 * 1024
SPEED_WINDOW = 4.0
READ_CHUNK = 64 * 1024
WRITE_FLUSH_BYTES = 64 * 1024

class DownloadError(RuntimeError):
    pass

class _RetryableSegmentError(RuntimeError):
    pass

class _SlowLineError(_RetryableSegmentError):
    pass

def unique_file_path(directory: str | Path, filename: str) -> Path:
    directory = Path(directory)
    safe_name = parser.sanitize_filename(filename)
    candidate = directory / safe_name
    stem, dot, ext = safe_name.rpartition(".")
    if not dot:
        stem, ext = safe_name, ""
    else:
        ext = "." + ext
    index = 1
    while candidate.exists() or Path(str(candidate) + ".part").exists():
        candidate = directory / f"{stem} ({index}){ext}"
        index += 1
        if index > 10000:
            break
    return candidate

def sha256_file(path: str | Path, cancel: threading.Event | None = None) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            if cancel is not None and cancel.is_set():
                raise InterruptedError("已取消")
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()

@dataclass
class Segment:
    start: int
    end: int
    pos: int
    active: bool = False

@dataclass
class TaskStats:
    state: str = "pending"
    done: int = 0
    total: int = 0
    speed: float = 0.0
    threads_active: int = 0
    line_label: str = ""
    message: str = ""
    eta: float | None = None
    filename: str = ""
    path: str = ""

    @property
    def percent(self) -> float | None:
        if self.total > 0:
            return min(100.0, max(0.0, self.done * 100.0 / self.total))
        return None

@dataclass
class _Meta:
    size: int
    supports_range: bool
    etag: str = ""
    last_modified: str = ""
    final_url: str = ""
    filename: str = ""
    content_type: str = ""

def _segs_snapshot(segments: list[Segment]) -> list[Segment]:
    return [Segment(s.start, s.end, s.pos, False) for s in segments]

class DownloadTask:

    _id_lock = threading.Lock()
    _next_id = 1

    def __init__(
        self,
        url: str,
        dest_dir: str | Path,
        *,
        filename: str | None = None,
        settings: GdaSettings | None = None,
        proxy: str | None = None,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
        headers: dict[str, str] | None = None,
        optimizer: LineOptimizer | None = None,
        progress_cb: Callable[["DownloadTask"], None] | None = None,
        unique_name: bool = False,
    ):
        with self._id_lock:
            self.id = DownloadTask._next_id
            DownloadTask._next_id += 1
        self.kind = "file"
        self.url = url
        self.dest_dir = Path(dest_dir)
        self.filename = parser.sanitize_filename(filename) if filename else parser.filename_from_url(url)
        self.dest_path = (
            unique_file_path(self.dest_dir, self.filename)
            if unique_name
            else self.dest_dir / self.filename
        )
        self.settings = (settings or GdaSettings()).clean()
        self.proxy = proxy if proxy is not None else self.settings.effective_proxy()
        self.expected_sha256 = (expected_sha256 or "").lower() or None
        self.expected_size = expected_size if expected_size and expected_size > 0 else None
        self.headers = dict(headers or {})
        self.optimizer = optimizer or LineOptimizer()
        self.progress_cb = progress_cb

        self.stats = TaskStats(filename=self.dest_path.name, path=str(self.dest_path))
        self._lock = threading.Lock()
        self._seg_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._active_lock = threading.Lock()
        self._active_resps: set[transport.HttpResponse] = set()
        self._active_cands: Counter[str] = Counter()

        self._pause_req = threading.Event()
        self._cancel = threading.Event()
        self._resume_cond = threading.Condition()
        self._thread: threading.Thread | None = None
        self._pool = transport.ConnectionPool(ttl=60.0)
        self._cand_fail_until: dict[str, float] = {}
        self._cand_cursor = 0
        self._weight_current: dict[str, float] = {}
        self._candidate_weights: dict[str, float] = {}
        self._candidate_range_ok: dict[str, bool] = {}
        self._top_probe_bps = 0.0
        self.segments: list[Segment] = []
        self._fatal_error: str | None = None
        self._last_meta: _Meta | None = None
        self._retry_token = 0

        self.part_path = Path(str(self.dest_path) + ".part")
        self.meta_path = Path(str(self.part_path) + ".json")

    @property
    def title(self) -> str:
        return self.dest_path.name

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._cancel.clear()
            self._pause_req.clear()
            self._fatal_error = None
            self.stats.state = "probing"
            self.stats.message = "正在优选线路"
            self._thread = threading.Thread(
                target=self._run_safe, name=f"gda-dl-{self.id}", daemon=True
            )
            self._thread.start()
        self._notify()

    def pause(self) -> None:
        if self.stats.state not in ("running", "probing"):
            return
        self._pause_req.set()
        with self._resume_cond:
            self._resume_cond.notify_all()
        self._abort_active()
        self.stats.message = "正在暂停…"
        self._notify()

    def resume(self) -> None:
        if self.stats.state != "paused":
            return
        self._pause_req.clear()
        with self._resume_cond:
            self._resume_cond.notify_all()
        thread = self._thread
        if thread is None or not thread.is_alive():
            self.start()
            return
        self.stats.message = "继续下载中"
        self._notify()

    def cancel(self) -> None:
        self._retry_token += 1
        if self.stats.state in ("completed", "error", "cancelled"):
            return
        self._cancel.set()
        self._pause_req.set()
        with self._resume_cond:
            self._resume_cond.notify_all()
        self._abort_active()
        self._save_meta_safe()
        self.stats.state = "cancelled"
        self.stats.message = "已取消"
        self.stats.speed = 0.0
        self._notify()

    def retry(self) -> None:
        if self.stats.state not in ("error", "cancelled"):
            return
        old_thread = self._thread
        self._retry_token += 1
        token = self._retry_token
        self._cancel.set()
        self._pause_req.clear()
        with self._resume_cond:
            self._resume_cond.notify_all()
        if old_thread is not None and old_thread.is_alive():
            self.stats.state = "pending"
            self.stats.message = "正在准备重试…"
            self.stats.speed = 0.0
            self._notify()

            def _restart() -> None:
                old_thread.join(timeout=15.0)
                if self._retry_token != token or self.stats.state not in ("pending", "cancelled", "error"):
                    return
                self.start()

            threading.Thread(target=_restart, name=f"gda-retry-{self.id}", daemon=True).start()
            return
        self._pause_req.clear()
        self.start()

    def wait(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)

    def snapshot(self) -> TaskStats:
        s = self.stats
        running = s.state == "running"
        return TaskStats(
            state=s.state,
            done=s.done,
            total=s.total,
            speed=s.speed if running else 0.0,
            threads_active=s.threads_active if running else 0,
            line_label=s.line_label,
            message=s.message,
            eta=s.eta if running else None,
            filename=s.filename,
            path=s.path,
        )

    def close(self) -> None:
        self.cancel()
        self.wait(timeout=3.0)
        self._pool.close_all()

    def _notify(self) -> None:
        cb = self.progress_cb
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(self)

    def _abort_active(self) -> None:
        with self._active_lock:
            resps = list(self._active_resps)
        for resp in resps:
            resp.abort()

    def _track_resp(self, resp: transport.HttpResponse, label: str = "") -> None:
        with self._active_lock:
            self._active_resps.add(resp)
            if label:
                self._active_cands[label] += 1

    def _untrack_resp(self, resp: transport.HttpResponse, label: str = "") -> None:
        with self._active_lock:
            self._active_resps.discard(resp)
            if label:
                self._active_cands[label] -= 1
                if self._active_cands[label] <= 0:
                    self._active_cands.pop(label, None)

    def _set_state(self, state: str, message: str = "") -> None:
        self.stats.state = state
        self.stats.message = message
        if state in ("paused", "completed", "error", "cancelled"):
            self.stats.speed = 0.0
            self.stats.threads_active = 0
            self.stats.eta = None
        self._notify()

    def _wait_if_paused(self) -> bool:
        if not self._pause_req.is_set():
            return self._cancel.is_set()
        self._save_meta_safe()
        self._set_state("paused", message="已暂停（点击继续可断点续传）")
        with self._resume_cond:
            while self._pause_req.is_set() and not self._cancel.is_set():
                self._resume_cond.wait(timeout=1.0)
        if self._cancel.is_set():
            self._set_state("cancelled", message="已取消（已保留进度）")
            return True
        self.stats.state = "running"
        return False

    def _candidates(self) -> list[Candidate]:
        ranked = self.optimizer.rank(
            self.url,
            self.settings,
            proxy=self.proxy,
            force_probe=False,
            cancel_event=self._cancel,
            headers=self.headers,
        )
        self._top_probe_bps = max((r.bps for r in ranked if r.ok), default=0.0)
        self._candidate_weights = {
            r.candidate.label: float(r.bps)
            for r in ranked
            if r.ok and r.bps > 0
        }
        self._candidate_range_ok = {
            r.candidate.label: bool(r.supports_range) for r in ranked
        }
        return [r.candidate for r in ranked]

    def _resolve_meta_filename(self, resp: transport.HttpResponse, cand: Candidate) -> str:
        filename = parser.content_disposition_filename(resp.header("Content-Disposition"))
        if not filename:
            for rh in reversed(resp.redirect_headers):
                filename = parser.content_disposition_filename(rh.get("content-disposition"))
                if filename:
                    break
        if filename:
            return filename
        url_basename = parser.filename_from_url(self.url)
        if self.filename and self.filename != url_basename and self.filename != "download.bin":
            return self.filename
        if cand.kind == "mirror":
            return self.filename
        guessed = parser.filename_from_url(resp.url)
        return guessed if guessed != "download.bin" else self.filename

    def _probe_meta(self, candidates: list[Candidate]) -> _Meta:
        if not candidates:
            candidates = [Candidate("direct", "GitHub 直连", self.url)]
        import queue as _queue

        race_pool = candidates[: min(len(candidates), 8)]
        if len(candidates) > len(race_pool):
            mirrors = [c for c in candidates if c.kind == "mirror"]
            for mirror in mirrors[:2]:
                if mirror not in race_pool:
                    for idx in range(len(race_pool) - 1, -1, -1):
                        if race_pool[idx].kind != "mirror":
                            race_pool[idx] = mirror
                            break
        race_deadline = time.monotonic() + self.settings.timeout + 3.0
        results_q: "_queue.Queue[tuple[str, object]]" = _queue.Queue()
        stop_race = threading.Event()
        active: list[transport.HttpResponse] = []
        active_lock = threading.Lock()

        def worker(cand: Candidate) -> None:
            if stop_race.is_set() or self._cancel.is_set():
                return
            resp = None
            try:
                req_headers = dict(self.headers)
                req_headers["Range"] = "bytes=0-0"
                resp = transport.request(
                    cand.url,
                    method="GET",
                    headers=req_headers,
                    timeout=self.settings.timeout,
                    proxy=cand.proxy if cand.proxy is not None else self.proxy,
                    connect_ip=cand.connect_ip,
                    ip_map=cand.ip_map,
                    deadline=race_deadline,
                )
                with active_lock:
                    active.append(resp)
                if stop_race.is_set() or self._cancel.is_set():
                    resp.close()
                    return
                if resp.status not in (200, 206):
                    results_q.put(("err", f"{cand.label}: HTTP {resp.status}"))
                    return
                content_type = str(resp.header("Content-Type") or "")
                if "text/html" in content_type.lower() and parser.is_github_related_url(self.url):
                    results_q.put(("err", f"{cand.label}: 返回了网页而非文件"))
                    return
                etag = str(resp.header("ETag") or "")
                last_mod = str(resp.header("Last-Modified") or "")
                filename = parser.sanitize_filename(
                    self._resolve_meta_filename(resp, cand) or self.filename
                )
                if resp.status == 206 and resp.header("Content-Range"):
                    crange = str(resp.header("Content-Range"))
                    tail = crange.rsplit("/", 1)[-1].strip() if "/" in crange else ""
                    size = int(tail) if tail.isdigit() else (self.expected_size or 0)
                    meta = _Meta(size, True, etag, last_mod, resp.url, filename, content_type)
                else:
                    size = resp.content_length or self.expected_size or 0
                    meta = _Meta(size, False, etag, last_mod, resp.url, filename, content_type)
                results_q.put(("ok", (cand, meta)))
            except Exception as exc:
                results_q.put(("err", f"{cand.label}: {exc}"))
            finally:
                if resp is not None:
                    with active_lock:
                        if resp in active:
                            active.remove(resp)
                    resp.close()

        self.stats.line_label = "并发探测中"
        self.stats.message = f"正在并发竞速探测 {len(race_pool)} 条线路…"
        self._notify()
        for cand in race_pool:
            threading.Thread(target=worker, args=(cand,), daemon=True).start()

        deadline = race_deadline
        errors: list[str] = []
        winner: tuple[Candidate, _Meta] | None = None
        while len(errors) < len(race_pool):
            if self._cancel.is_set() or self._pause_req.is_set():
                stop_race.set()
                raise InterruptedError("已暂停或取消")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                errors.append("整体探测超时")
                break
            try:
                kind, payload = results_q.get(timeout=min(0.2, max(0.05, remaining)))
            except _queue.Empty:
                continue
            if kind == "ok":
                winner = payload
                break
            errors.append(str(payload))

        stop_race.set()
        with active_lock:
            for r in list(active):
                r.abort()

        if winner is None:
            last = errors[-1] if errors else "无响应"
            raise DownloadError(f"无法连接任何下载线路：{last or '请检查网络或代理设置'}")
        cand, meta = winner
        self._note_meta_filename(meta.filename, meta.size)
        self.stats.line_label = cand.label
        self._meta_best_index = candidates.index(cand) if cand in candidates else 0
        candidates.remove(cand)
        candidates.insert(0, cand)
        return meta

    def _note_meta_filename(self, filename: str, size: int) -> None:
        filename = parser.sanitize_filename(filename or self.filename)
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        desired = self.dest_dir / filename
        if desired != self.dest_path:
            old_part_exists = self.part_path.exists() and not self.dest_path.exists()
            if old_part_exists:
                new_part = Path(str(desired) + ".part")
                new_meta = Path(str(new_part) + ".json")
                if not new_part.exists():
                    with contextlib.suppress(OSError):
                        os.replace(self.part_path, new_part)
                    with contextlib.suppress(OSError):
                        os.replace(self.meta_path, new_meta)
            if not desired.exists() or old_part_exists:
                self.dest_path = desired
        self.filename = self.dest_path.name
        self.part_path = Path(str(self.dest_path) + ".part")
        self.meta_path = Path(str(self.part_path) + ".json")
        self.stats.filename = self.filename
        self.stats.path = str(self.dest_path)
        if size > 0:
            self.stats.total = size

    def _mark_candidate_failed(self, cand: Candidate, cooldown: float = 30.0) -> None:
        with self._seg_lock:
            self._cand_fail_until[cand.label] = time.monotonic() + cooldown

    def _weighted_pool_locked(
        self,
        candidates: list[Candidate],
        *,
        for_range: bool = False,
        healthy_only: bool = True,
        now: float | None = None,
    ) -> tuple[list[Candidate], bool]:
        now = time.monotonic() if now is None else now
        pool = [
            c
            for c in candidates
            if not healthy_only or self._cand_fail_until.get(c.label, 0.0) <= now
        ]
        if for_range:
            ranged = [c for c in pool if self._candidate_range_ok.get(c.label) is not False]
            if ranged:
                pool = ranged
        preferred_pool = [
            c for c in pool if self._candidate_weights.get(c.label, 0.0) > 0
        ]
        if preferred_pool and healthy_only:
            return preferred_pool, True
        return pool, False

    def _pool_weight(self, cand: Candidate, *, primary: bool) -> float:
        if primary:
            return max(1.0, self._candidate_weights.get(cand.label, 0.0))
        return 1.0

    def _next_candidate(
        self,
        candidates: list[Candidate],
        preferred: Candidate | None = None,
        *,
        for_range: bool = False,
    ) -> Candidate:
        if not candidates:
            raise DownloadError("没有可用的下载线路")
        with self._seg_lock:
            now = time.monotonic()
            pool, primary = self._weighted_pool_locked(
                candidates, for_range=for_range, healthy_only=True, now=now
            )
            if preferred is not None and any(c.label == preferred.label for c in pool):
                self._cand_cursor = candidates.index(preferred)
                return preferred
            if not pool:
                return min(candidates, key=lambda c: self._cand_fail_until.get(c.label, 0.0))
            if len(pool) == 1:
                chosen = pool[0]
            else:
                weights = [self._pool_weight(c, primary=primary) for c in pool]
                total = sum(weights)
                labels = {c.label for c in pool}
                for key in list(self._weight_current):
                    if key not in labels:
                        self._weight_current[key] *= 0.5
                chosen = pool[0]
                best_cur = float("-inf")
                for cand, weight in zip(pool, weights):
                    cur = self._weight_current.get(cand.label, 0.0) + weight
                    self._weight_current[cand.label] = cur
                    if cur > best_cur:
                        best_cur = cur
                        chosen = cand
                self._weight_current[chosen.label] -= total
            self._cand_cursor = candidates.index(chosen)
            return chosen

    @staticmethod
    def _apportion_workers(weights: list[float], total: int) -> list[int]:
        if total <= 0 or not weights:
            return []
        clean = [max(0.0, float(w)) for w in weights]
        weight_sum = sum(clean)
        if weight_sum <= 0:
            clean = [1.0] * len(weights)
            weight_sum = float(len(weights))
        raw = [total * w / weight_sum for w in clean]
        quotas = [int(x) for x in raw]
        left = total - sum(quotas)
        order = sorted(range(len(raw)), key=lambda i: (-(raw[i] - quotas[i]), i))
        for idx in order[:left]:
            quotas[idx] += 1
        return quotas

    def _lane_assignments(
        self,
        candidates: list[Candidate],
        workers_count: int,
        *,
        for_range: bool = True,
    ) -> list[Candidate | None]:
        with self._seg_lock:
            now = time.monotonic()
            pool, primary = self._weighted_pool_locked(
                candidates, for_range=for_range, healthy_only=True, now=now
            )
            if not pool:
                pool, primary = self._weighted_pool_locked(
                    candidates, for_range=False, healthy_only=True, now=now
                )
            if not pool:
                return [None] * max(1, workers_count)
            pool = sorted(
                enumerate(pool),
                key=lambda item: (-self._pool_weight(item[1], primary=primary), item[0]),
            )
            worker_total = max(1, workers_count)
            lane_limit = min(worker_total, MAX_WEIGHTED_SOURCES, len(pool))
            selected = [c for _, c in pool[:lane_limit]]
            weights = [self._pool_weight(c, primary=primary) for c in selected]
            quotas = self._apportion_workers(weights, worker_total)
            while any(q == 0 for q in quotas) and len(selected) > 1:
                kept = [(c, w) for c, w, q in zip(selected, weights, quotas) if q > 0]
                selected = [c for c, _ in kept]
                weights = [w for _, w in kept]
                quotas = self._apportion_workers(weights, worker_total)
            lanes: list[Candidate | None] = []
            while len(lanes) < max(1, workers_count) and any(quotas):
                for idx, quota in enumerate(list(quotas)):
                    if quota > 0:
                        lanes.append(selected[idx])
                        quotas[idx] -= 1
            return (lanes + [selected[0]] * worker_total)[:worker_total]

    def _rotate_candidate(self, candidates: list[Candidate]) -> None:
        with self._seg_lock:
            self._cand_cursor = 0

    def _read_saved_meta(self) -> dict | None:
        try:
            data = json.loads(self.meta_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) and isinstance(data.get("segments"), list) else None
        except (OSError, ValueError):
            return None

    def _save_meta(self, segments: list[Segment], meta: _Meta) -> None:
        payload = {
            "version": 1,
            "url": self.url,
            "size": meta.size,
            "etag": meta.etag,
            "last_modified": meta.last_modified,
            "saved_at": time.time(),
            "segments": [[s.start, s.end, s.pos] for s in segments],
        }
        self.meta_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.meta_path.with_name(
            f"{self.meta_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            os.replace(tmp, self.meta_path)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp)

    def _save_meta_safe(self) -> None:
        meta = self._last_meta
        with self._seg_lock:
            snapshot = _segs_snapshot(self.segments)
        if meta is not None and snapshot and meta.size > 0 and self.part_path.exists():
            with contextlib.suppress(Exception):
                self._save_meta(snapshot, meta)

    def _clear_meta(self) -> None:
        with contextlib.suppress(OSError):
            self.meta_path.unlink()

    def _restore_or_init_segments(self, meta: _Meta) -> list[Segment]:
        saved = self._read_saved_meta()
        self.part_path.parent.mkdir(parents=True, exist_ok=True)
        if (
            saved
            and self.part_path.exists()
            and int(saved.get("size") or 0) == meta.size
            and saved.get("url") == self.url
            and (not meta.etag or not saved.get("etag") or saved.get("etag") == meta.etag)
        ):
            segs: list[Segment] = []
            valid = True
            for item in saved["segments"]:
                try:
                    st, en, ps = int(item[0]), int(item[1]), int(item[2])
                except (TypeError, ValueError, IndexError):
                    valid = False
                    break
                ps = max(st, min(en + 1, ps))
                segs.append(Segment(st, en, ps, False))
            if valid and segs:
                total_span = sum(s.end - s.start + 1 for s in segs)
                contiguous = all(segs[i].end + 1 == segs[i + 1].start for i in range(len(segs) - 1))
                if (
                    contiguous
                    and segs[0].start == 0
                    and segs[-1].end == meta.size - 1
                    and total_span == meta.size
                ):
                    self.part_path.touch()
                    return segs

        block_bytes = max(1, self.settings.chunk_mb) * 1024 * 1024
        seg_size = max(128 * 1024, min(block_bytes, meta.size // max(1, self.settings.threads * 2)))
        count = max(1, math.ceil(meta.size / seg_size))
        seg_size = max(1, math.ceil(meta.size / min(count, 2048)))
        segments: list[Segment] = []
        pos = 0
        while pos < meta.size:
            end = min(meta.size - 1, pos + seg_size - 1)
            segments.append(Segment(pos, end, pos, False))
            pos = end + 1
        return segments

    def _run_safe(self) -> None:
        try:
            self._run()
        except InterruptedError:
            if self._cancel.is_set():
                self._set_state("cancelled", message="已取消")
            elif self._pause_req.is_set():
                self._set_state("paused", message="已暂停（点击继续可断点续传）")
            else:
                self._set_state("cancelled", message="已停止")
        except Exception as exc:
            self._save_meta_safe()
            self._set_state("error", message=str(exc) or repr(exc))

    def _run(self) -> None:
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        candidates = self._candidates()
        if self._cancel.is_set():
            raise InterruptedError("已取消")
        meta = self._probe_meta(candidates)
        self._last_meta = meta
        self.stats.total = meta.size or self.stats.total
        self.stats.line_label = candidates[0].label if candidates else ""

        with self._seg_lock:
            self.segments = self._restore_or_init_segments(meta)
        self._min_steal_bytes = MIN_STEAL_REMAINING
        self._max_attempts = min(
            max(1, len(candidates)) * 2,
            max(6, self.settings.retries * 2 + 2),
        )

        pass_failures = 0
        last_pass_error = ""
        while True:
            if self._cancel.is_set():
                self._set_state("cancelled", message="已取消")
                return
            if self._wait_if_paused():
                return

            use_multi = (
                meta.supports_range
                and meta.size >= MULTI_MIN_BYTES
                and self.settings.threads > 1
            )
            completed = False
            try:
                if use_multi:
                    completed = self._run_multi_pass(meta, candidates)
                else:
                    completed = self._run_single_pass(meta, candidates)
            except InterruptedError:
                raise
            except Exception as exc:
                if self._cancel.is_set() or self._pause_req.is_set():
                    continue
                pass_failures += 1
                last_pass_error = str(exc)
                self._rotate_candidate(candidates)
                limit = min(max(1, len(candidates)), 6) + max(1, min(self.settings.retries, 5))
                if pass_failures > limit:
                    raise DownloadError(f"下载失败（已重试 {pass_failures} 次）：{last_pass_error}") from exc
                self.stats.message = f"连接中断，正在换线重试（第 {pass_failures} 次）…"
                self._notify()
                time.sleep(min(3.0, 0.5 * pass_failures))
                continue

            if self._cancel.is_set():
                self._set_state("cancelled", message="已取消（已保留进度可断点续传）")
                return
            if self._pause_req.is_set():
                if self._wait_if_paused():
                    return
                continue
            if completed:
                self._finalize(meta)
                return
            if self._fatal_error:
                raise DownloadError(self._fatal_error)
            time.sleep(1.0)

    def _run_multi_pass(self, meta: _Meta, candidates: list[Candidate]) -> bool:
        fd = os.open(str(self.part_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0))
        try:
            os.ftruncate(fd, meta.size)
            stop_gen = threading.Event()
            self._fatal_error = None
            workers_count = max(1, min(self.settings.threads, len(self.segments)))
            lane_choices = self._lane_assignments(candidates, workers_count, for_range=True)
            lane_count = len({c.label for c in lane_choices if c is not None})
            workers: list[threading.Thread] = []
            for idx in range(workers_count):
                t = threading.Thread(
                    target=self._worker_loop,
                    args=(fd, stop_gen, candidates, meta, idx, lane_choices[idx]),
                    daemon=True,
                    name=f"gda-w{self.id}-{idx}",
                )
                workers.append(t)
                t.start()

            self._set_state(
                "running",
                message=f"{workers_count} 线程在 {lane_count} 条线路间按权重混合下载",
            )
            samples: deque[tuple[float, int]] = deque()
            samples.append((time.monotonic(), self._done_bytes()))
            last_meta_save = time.monotonic()
            last_notify = 0.0
            while True:
                now = time.monotonic()
                done = self._done_bytes()
                samples.append((now, done))
                while len(samples) > 2 and now - samples[0][0] > SPEED_WINDOW:
                    samples.popleft()
                span = now - samples[0][0]
                speed = max(0.0, (done - samples[0][1]) / span) if span > 0.3 else 0.0
                self.stats.done = done
                self.stats.speed = speed
                self.stats.threads_active = sum(1 for t in workers if t.is_alive())
                self.stats.eta = (meta.size - done) / speed if speed > 1024 and meta.size > done else None

                with self._active_lock:
                    if self._active_cands:
                        labels = sorted(self._active_cands.items(), key=lambda kv: -kv[1])
                        self.stats.line_label = labels[0][0] + (
                            f" 等 {len(labels)} 线" if len(labels) > 1 else ""
                        )
                if now - last_meta_save >= 2.0:
                    with self._seg_lock:
                        snap = _segs_snapshot(self.segments)
                    self._save_meta(snap, meta)
                    last_meta_save = now
                if now - last_notify >= 0.3:
                    self._notify()
                    last_notify = now

                if self._cancel.is_set() or self._pause_req.is_set():
                    stop_gen.set()
                    self._abort_active()
                if not any(t.is_alive() for t in workers):
                    break
                time.sleep(0.2)

            for t in workers:
                t.join(timeout=2.0)
            self.stats.threads_active = 0
            with self._seg_lock:
                unfinished = any(s.pos <= s.end for s in self.segments)
                done = sum(s.pos - s.start for s in self.segments)
            self.stats.done = done
            self._save_meta(_segs_snapshot(self.segments), meta)
            with contextlib.suppress(OSError):
                os.fsync(fd)
            return not unfinished and not self._cancel.is_set() and not self._pause_req.is_set()
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _done_bytes(self) -> int:
        with self._seg_lock:
            return sum(s.pos - s.start for s in self.segments)

    def _claim_or_steal(self) -> Segment | None:
        with self._seg_lock:
            for seg in self.segments:
                if not seg.active and seg.pos <= seg.end:
                    seg.active = True
                    return seg
            candidates = [
                s
                for s in self.segments
                if s.active and (s.end - s.pos + 1) >= self._min_steal_bytes
            ]
            if not candidates:
                return None
            target = max(candidates, key=lambda s: s.end - s.pos)
            mid = target.pos + (target.end - target.pos) // 2
            old_end = target.end
            target.end = mid
            new_seg = Segment(mid + 1, old_end, mid + 1, True)
            for idx, item in enumerate(self.segments):
                if item is target:
                    self.segments.insert(idx + 1, new_seg)
                    break
            return new_seg

    def _worker_loop(
        self,
        fd: int,
        stop_gen: threading.Event,
        candidates: list[Candidate],
        meta: _Meta,
        worker_idx: int,
        preferred_cand: Candidate | None = None,
    ) -> None:
        while not stop_gen.is_set() and not self._cancel.is_set() and not self._pause_req.is_set():
            seg = self._claim_or_steal()
            if seg is None:
                with self._seg_lock:
                    has_unfinished = any(s.pos <= s.end for s in self.segments)
                    has_active = any(s.active for s in self.segments)
                if not has_unfinished or not has_active:
                    return
                stop_gen.wait(0.1)
                continue
            try:
                self._download_segment(fd, seg, candidates, meta, stop_gen, preferred_cand)
            except InterruptedError:
                return
            except Exception as exc:
                if stop_gen.is_set() or self._cancel.is_set() or self._pause_req.is_set():
                    return
                self._fatal_error = f"分片 {seg.start}-{seg.end} 下载失败：{exc}"
                stop_gen.set()
                self._abort_active()
                return
            finally:
                with self._seg_lock:
                    seg.active = False

    def _download_segment(
        self,
        fd: int,
        seg: Segment,
        candidates: list[Candidate],
        meta: _Meta,
        stop_gen: threading.Event,
        preferred_cand: Candidate | None = None,
    ) -> None:
        attempt = 0
        cand = self._next_candidate(candidates, preferred_cand, for_range=True)
        while True:
            if stop_gen.is_set() or self._cancel.is_set() or self._pause_req.is_set():
                raise InterruptedError("已暂停或取消")
            with self._seg_lock:
                if seg.pos > seg.end:
                    return
                start_pos = seg.pos
                req_end = seg.end
            attempt += 1
            if attempt > self._max_attempts:
                raise DownloadError(
                    f"已达到最大重试次数（{self._max_attempts} 次），最后线路：{cand.label}"
                )

            resp = None
            label = cand.label
            tracked = False
            use_proxy = cand.proxy if cand.proxy is not None else self.proxy
            seg_timeout = min(self.settings.timeout, 10.0)
            try:
                req_headers = dict(self.headers)
                req_headers["Range"] = f"bytes={start_pos}-{req_end}"
                resp = transport.request(
                    cand.url,
                    method="GET",
                    headers=req_headers,
                    timeout=seg_timeout,
                    proxy=use_proxy,
                    connect_ip=cand.connect_ip,
                    ip_map=cand.ip_map,
                    pool=self._pool,
                )
                if resp.status != 206:
                    raise _RetryableSegmentError(f"HTTP {resp.status} 未按 Range 分片响应")
                crange = str(resp.header("Content-Range") or "")
                if "/" in crange:
                    head = crange.split("/", 1)[0].strip()
                    try:
                        c_start = int(head.split()[1].split("-")[0])
                        if c_start != start_pos:
                            raise _RetryableSegmentError(f"起始偏移不符：{c_start} != {start_pos}")
                    except (ValueError, IndexError):
                        pass

                self._track_resp(resp, label)
                tracked = True
                pos_local = start_pos
                win_t = time.monotonic()
                win_pos = start_pos
                slow_threshold = min(2 * 1024 * 1024, max(160 * 1024, self._top_probe_bps * 0.3))
                write_buf = bytearray()
                try:
                    while True:
                        with self._seg_lock:
                            end_now = seg.end
                        if pos_local > end_now:
                            break
                        if stop_gen.is_set() or self._cancel.is_set() or self._pause_req.is_set():
                            raise InterruptedError("已暂停或取消")
                        want = min(READ_CHUNK, end_now - pos_local + 1)
                        chunk = resp.read1(want)
                        if not chunk:
                            if pos_local <= end_now:
                                raise _RetryableSegmentError("连接提前断开，分片未下完")
                            break
                        write_buf.extend(chunk)
                        pos_local += len(chunk)
                        if len(write_buf) >= WRITE_FLUSH_BYTES:
                            self._write_at(fd, seg, write_buf, pos_local - len(write_buf))
                            write_buf.clear()
                        now = time.monotonic()
                        win_span = now - win_t
                        if win_span >= 3.0:
                            remaining = end_now - pos_local + 1
                            inst_speed = (pos_local - win_pos) / win_span
                            if (
                                remaining > 256 * 1024
                                and inst_speed < slow_threshold
                                and len(candidates) > 1
                            ):
                                raise _SlowLineError(
                                    f"{label} 速度仅 {int(inst_speed) // 1024} KB/s，换用更快线路"
                                )
                            win_t = now
                            win_pos = pos_local
                finally:
                    if write_buf:
                        with contextlib.suppress(OSError):
                            self._write_at(
                                fd, seg, write_buf, pos_local - len(write_buf)
                            )
                        write_buf.clear()

                with self._seg_lock:
                    if seg.pos > seg.end:
                        return
            except InterruptedError:
                raise
            except Exception as exc:
                if stop_gen.is_set() or self._cancel.is_set() or self._pause_req.is_set():
                    raise InterruptedError("已暂停或取消")
                is_slow = isinstance(exc, _SlowLineError)
                self._mark_candidate_failed(cand, cooldown=18.0 if is_slow else 15.0)
                self._rotate_candidate(candidates)
                cand = self._next_candidate(candidates, for_range=True)
                preferred_cand = None
                if not is_slow:
                    stop_gen.wait(min(1.5, 0.2 * attempt))
            finally:
                if tracked:
                    self._untrack_resp(resp, label)
                if resp is not None:
                    resp.close()

    def _write_at(self, fd: int, seg: Segment, data: bytes | bytearray, start_offset: int) -> None:
        if not data:
            return
        with self._write_lock:
            os.lseek(fd, start_offset, os.SEEK_SET)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("磁盘写入失败（空间不足或被占用）")
                written += n
        with self._seg_lock:
            seg.pos = max(seg.pos, start_offset + len(view))

    def _run_single_pass(self, meta: _Meta, candidates: list[Candidate]) -> bool:
        if not candidates:
            candidates = [Candidate("direct", "GitHub 直连", self.url)]
        cand = self._next_candidate(candidates)
        use_proxy = cand.proxy if cand.proxy is not None else self.proxy
        self._set_state("running", message=f"通过 {cand.label} 下载中")
        self.stats.line_label = cand.label
        resp = None
        got = 0
        try:
            resp = transport.request(
                cand.url,
                method="GET",
                headers=dict(self.headers),
                timeout=self.settings.timeout,
                proxy=use_proxy,
                connect_ip=cand.connect_ip,
                ip_map=cand.ip_map,
                pool=self._pool,
            )
            if not resp.ok:
                raise _RetryableSegmentError(f"{cand.label} 返回 HTTP {resp.status}")
            content_type = str(resp.header("Content-Type") or "").lower()
            if "text/html" in content_type and parser.is_github_related_url(self.url):
                raise _RetryableSegmentError(f"{cand.label} 返回了网页而非文件内容")
            got = 0
            samples: deque[tuple[float, int]] = deque()
            samples.append((time.monotonic(), 0))
            last_notify = 0.0
            slow_threshold = min(2 * 1024 * 1024, max(160 * 1024, self._top_probe_bps * 0.3))
            self._track_resp(resp, cand.label)
            try:
                with open(self.part_path, "wb") as handle:
                    while True:
                        if self._cancel.is_set() or self._pause_req.is_set():
                            raise InterruptedError("已暂停或取消")
                        chunk = resp.read1(READ_CHUNK)
                        if not chunk:
                            break
                        handle.write(chunk)
                        got += len(chunk)
                        now = time.monotonic()
                        samples.append((now, got))
                        while len(samples) > 2 and now - samples[0][0] > SPEED_WINDOW:
                            samples.popleft()
                        span = now - samples[0][0]
                        inst_speed = (got - samples[0][1]) / span if span > 0.3 else 0.0
                        self.stats.done = got
                        self.stats.total = meta.size or got
                        self.stats.speed = inst_speed
                        self.stats.line_label = cand.label
                        if (
                            span >= 3.0
                            and got >= 512 * 1024
                            and inst_speed < slow_threshold
                            and len(candidates) > 1
                            and (not meta.size or meta.size - got > 256 * 1024)
                        ):
                            raise _SlowLineError(
                                f"{cand.label} 速度仅 {int(inst_speed) // 1024} KB/s，换用更快线路"
                            )
                        if now - last_notify >= 0.25:
                            self._notify()
                            last_notify = now
                    handle.flush()
            finally:
                self._untrack_resp(resp, cand.label)
            expected = meta.size if meta.size > 0 else (self.expected_size or 0)
            if expected and got != expected:
                raise _RetryableSegmentError(f"下载大小不符：{got}/{expected}")
            self.stats.done = got
            self.stats.speed = 0.0
            meta.size = got or meta.size
            return True
        except InterruptedError:
            raise
        except Exception as exc:
            self._mark_candidate_failed(cand, cooldown=18.0 if isinstance(exc, _SlowLineError) else 45.0)
            self._rotate_candidate(candidates)
            raise
        finally:
            if resp is not None:
                resp.close()

    def _finalize(self, meta: _Meta) -> None:
        part = self.part_path
        if not part.exists():
            raise DownloadError("临时文件不存在，下载未完成")
        actual_size = part.stat().st_size
        if meta.size > 0 and actual_size != meta.size:
            raise DownloadError(f"文件大小异常：{actual_size} != {meta.size}")

        if self.expected_sha256 and self.settings.verify_sha256:
            actual_hash = sha256_file(part, self._cancel)
            if actual_hash.lower() != self.expected_sha256.lower():
                with contextlib.suppress(OSError):
                    os.unlink(part)
                self._clear_meta()
                raise DownloadError(
                    f"SHA-256 校验不匹配！期望 {self.expected_sha256[:16]}…，"
                    f"实际 {actual_hash[:16]}…（已删除损坏临时文件）"
                )

        os.replace(part, self.dest_path)
        self.stats.path = str(self.dest_path)
        self.stats.filename = self.dest_path.name
        self.stats.done = meta.size or self.dest_path.stat().st_size
        self.stats.total = self.stats.done
        self._clear_meta()
        self.stats.line_label = "已完成"
        self._set_state("completed", message="下载完成")
