from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import parser
from .downloader import DownloadError, TaskStats
from .optimizer import mirror_label, mirror_url
from .settings import GdaSettings

PROGRESS_RE = re.compile(
    r"(Enumerating objects|Counting objects|Compressing objects|Receiving objects|"
    r"Resolving deltas|Checking out files):\s+(\d+)%\s+\((\d+)/(\d+)\)"
    r"(?:,\s*([\d.]+\s*\w+))?(?:\s*\|\s*([\d.]+\s*\w+/s))?"
)

STAGE_NAMES = {
    "Enumerating objects": "枚举对象",
    "Counting objects": "统计对象",
    "Compressing objects": "压缩对象",
    "Receiving objects": "接收对象",
    "Resolving deltas": "解析增量",
    "Checking out files": "检出文件",
}

def find_git() -> str | None:
    which = shutil.which("git")
    if which:
        return which
    if sys.platform == "win32":
        local = os.path.expandvars(r"%LOCALAPPDATA%")
        for candidate in (
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Git\bin\git.exe",
            r"C:\Program Files (x86)\Git\cmd\git.exe",
            os.path.join(local, r"Programs\Git\cmd\git.exe"),
        ):
            if candidate and os.path.isfile(candidate):
                return candidate
    return None

def git_available() -> bool:
    return find_git() is not None

def parse_git_progress(text: str) -> dict | None:
    match = PROGRESS_RE.search(text)
    if not match:
        return None
    raw_stage, pct, done, total, size_text, speed_text = match.groups()
    return {
        "stage": STAGE_NAMES.get(raw_stage, raw_stage),
        "percent": float(pct),
        "done": int(done),
        "total": int(total),
        "size_text": (size_text or "").strip(),
        "speed_text": (speed_text or "").strip(),
    }

def mirror_insteadof(mirror: str) -> str | None:
    if "{url}" in mirror:
        return None
    return mirror.rstrip("/") + "/"

@dataclass
class GitCandidate:
    label: str
    remote_url: str
    proxy: str | None = None
    mirror_base: str | None = None

def build_git_candidates(
    git_url: str,
    settings: GdaSettings,
    *,
    proxy: str | None = None,
) -> list[GitCandidate]:
    cands: list[GitCandidate] = []
    effective_proxy = proxy if proxy is not None else settings.effective_proxy()
    if settings.use_mirrors and git_url.startswith("https://github.com/"):
        for mirror in settings.mirrors:
            base = mirror_insteadof(mirror)
            cands.append(
                GitCandidate(
                    label=mirror_label(mirror),
                    remote_url=mirror_url(mirror, git_url),
                    proxy=effective_proxy,
                    mirror_base=base,
                )
            )

    if settings.use_direct:
        cands.append(
            GitCandidate(label="GitHub 直连", remote_url=git_url, proxy=effective_proxy)
        )
    if effective_proxy:
        cands.append(
            GitCandidate(label=f"代理直连 ({_short_proxy(effective_proxy)})", remote_url=git_url, proxy=effective_proxy)
        )
    if not cands:
        cands.append(GitCandidate(label="GitHub 直连", remote_url=git_url, proxy=None))
    return cands

def _short_proxy(proxy: str) -> str:
    parts = urlsplit(proxy)
    return f"{parts.hostname}:{parts.port or 80}" if parts.hostname else proxy[:20]

def unique_dir_path(directory: str | Path, name: str) -> Path:
    base = Path(directory) / parser.sanitize_filename(name, "repo")
    candidate = base
    index = 1
    while candidate.exists():
        candidate = Path(directory) / f"{base.name}-{index}"
        index += 1
        if index > 10000:
            break
    return candidate

def _terminate_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        with contextlib.suppress(Exception):
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return
    with contextlib.suppress(Exception):
        proc.terminate()

class GitCloneTask:

    _id_lock = threading.Lock()
    _next_id = 1

    def __init__(
        self,
        git_url: str,
        dest_dir: str | Path,
        *,
        branch: str | None = None,
        depth: int = 0,
        submodules: bool = False,
        settings: GdaSettings | None = None,
        proxy: str | None = None,
        progress_cb=None,
    ):
        with self._id_lock:
            self.id = GitCloneTask._next_id
            GitCloneTask._next_id += 1
        self.kind = "clone"
        self.git_url = git_url
        self.settings = (settings or GdaSettings()).clean()
        self.branch = (branch or "").strip() or None
        self.depth = int(depth if depth is not None else self.settings.clone_depth)
        self.submodules = bool(submodules or self.settings.clone_submodules)
        self.proxy = proxy if proxy is not None else self.settings.effective_proxy()
        self.progress_cb = progress_cb

        repo_name = self.git_url.rstrip("/").rsplit("/", 1)[-1]
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]
        folder_name = f"{repo_name}-{self.branch}" if self.branch else repo_name
        self.dest_dir = Path(dest_dir)
        self.target_dir = unique_dir_path(self.dest_dir, folder_name)
        self.staging_dir = Path(
            str(self.target_dir) + f".gda-tmp-{os.getpid()}-{self.id}"
        )
        self.title = f"git clone {repo_name}" + (f" ({self.branch})" if self.branch else "")
        self.stats = TaskStats(filename=self.target_dir.name, path=str(self.target_dir))
        self._cancel = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._proc_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._retry_token = 0

    def start(self) -> None:
        with self._proc_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._cancel.clear()
            self.stats.state = "probing"
            self.stats.message = "正在优选 Git 线路"
            self._thread = threading.Thread(
                target=self._run_safe, name=f"gda-git-{self.id}", daemon=True
            )
            self._thread.start()
        self._notify()

    def pause(self) -> None:
        pass

    def resume(self) -> None:
        pass

    def retry(self) -> None:
        if self.stats.state not in ("error", "cancelled"):
            return
        old_thread = self._thread
        self._retry_token += 1
        token = self._retry_token
        self._cancel.set()
        if old_thread is not None and old_thread.is_alive():
            self.stats.state = "pending"
            self.stats.message = "正在准备重新克隆…"
            self.stats.speed = 0.0
            self._notify()

            def _restart() -> None:
                old_thread.join(timeout=15.0)
                if self._retry_token != token or self.stats.state not in ("pending", "cancelled", "error"):
                    return
                self._prepare_retry_dirs()
                self.start()

            threading.Thread(target=_restart, name=f"gda-git-retry-{self.id}", daemon=True).start()
            return
        self._prepare_retry_dirs()
        self.start()

    def _prepare_retry_dirs(self) -> None:
        self.target_dir = unique_dir_path(self.dest_dir, self.target_dir.name)
        self.staging_dir = Path(
            str(self.target_dir) + f".gda-tmp-{os.getpid()}-{self.id}"
        )
        self.stats.path = str(self.target_dir)
        self.stats.filename = self.target_dir.name

    def cancel(self) -> None:
        self._retry_token += 1
        if self.stats.state == "completed":
            return
        self._cancel.set()
        with self._proc_lock:
            proc = self._proc
        if proc is not None:
            _terminate_process(proc)
        self.stats.state = "cancelled"
        self.stats.speed = 0.0
        self.stats.message = "已取消克隆"
        self._notify()

    def wait(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout=timeout)

    def snapshot(self) -> TaskStats:
        s = self.stats
        return TaskStats(
            state=s.state,
            done=s.done,
            total=s.total,
            speed=s.speed if s.state == "running" else 0.0,
            threads_active=1 if s.state in ("running", "probing") else 0,
            line_label=s.line_label,
            message=s.message,
            eta=None,
            filename=s.filename,
            path=s.path,
        )

    def close(self) -> None:
        self.cancel()
        self.wait(timeout=5.0)

    def _notify(self) -> None:
        if self.progress_cb is not None:
            with contextlib.suppress(Exception):
                self.progress_cb(self)

    def _run_safe(self) -> None:
        try:
            self._run()
        except InterruptedError:
            self._cleanup_staging()
            self.stats.state = "cancelled"
            self.stats.message = "已取消克隆"
            self._notify()
        except Exception as exc:
            self._cleanup_staging()
            self.stats.state = "error"
            self.stats.message = str(exc) or repr(exc)
            self._notify()

    def _cleanup_staging(self) -> None:
        for _ in range(3):
            if not self.staging_dir.exists():
                return
            shutil.rmtree(self.staging_dir, ignore_errors=True)
            if not self.staging_dir.exists():
                return
            time.sleep(0.3)

    def _run(self) -> None:
        git_bin = find_git()
        if not git_bin:
            raise DownloadError("找不到 git 命令。请安装 Git for Windows 并加入 PATH。")
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        candidates = build_git_candidates(self.git_url, self.settings, proxy=self.proxy)
        errors: list[str] = []
        stall_seconds = max(45.0, self.settings.timeout * 4)

        for cand in candidates:
            if self._cancel.is_set():
                raise InterruptedError("已取消")
            self._cleanup_staging()
            self.stats.state = "running"
            self.stats.done = 0
            self.stats.total = 0
            self.stats.line_label = cand.label
            self.stats.message = f"正在通过 {cand.label} 克隆…"
            self._notify()

            cmd = [git_bin, "-c", "core.askpass=", "-c", "credential.interactive=false"]
            if cand.proxy:
                cmd += ["-c", f"http.proxy={cand.proxy}"]
            if cand.mirror_base and self.submodules:
                mirror_prefix = cand.mirror_base.rstrip("/") + "/https://github.com/"
                cmd += ["-c", f"url.{mirror_prefix}.insteadOf=https://github.com/"]
            cmd += ["clone", "--progress"]
            if self.depth and self.depth > 0:
                cmd += ["--no-tags"]
                cmd += ["--depth", str(self.depth)]
            if self.branch:
                cmd += ["--branch", self.branch, "--single-branch"]
            if self.submodules:
                cmd += ["--recurse-submodules"]
            cmd += [cand.remote_url, str(self.staging_dir)]

            env = dict(os.environ)
            env["GIT_TERMINAL_PROMPT"] = "0"
            env["GCM_INTERACTIVE"] = "Never"
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

            started = time.monotonic()
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    env=env,
                    creationflags=creationflags,
                )
            except OSError as exc:
                errors.append(f"{cand.label}: 启动 git 失败（{exc}）")
                continue

            with self._proc_lock:
                self._proc = proc
            last_output = time.monotonic()
            last_line = ""
            last_notify = 0.0
            buffer = b""
            try:
                assert proc.stdout is not None
                fd_out = proc.stdout.fileno()
                while True:
                    if self._cancel.is_set():
                        _terminate_process(proc)
                        raise InterruptedError("已取消")
                    now = time.monotonic()
                    if now - last_output > stall_seconds:
                        _terminate_process(proc)
                        errors.append(f"{cand.label}: 超过 {int(stall_seconds)} 秒无进度响应")
                        break

                    try:
                        chunk = os.read(fd_out, 8192)
                    except OSError:
                        chunk = b""
                    if chunk:
                        last_output = time.monotonic()
                        buffer += chunk
                        parts = re.split(rb"[\r\n]+", buffer)
                        buffer = parts.pop() if parts else b""
                        if len(buffer) > 65536:
                            buffer = b""
                        for raw_line in parts:
                            line = raw_line.decode("utf-8", "replace").strip()
                            if not line:
                                continue
                            last_line = line
                            info = parse_git_progress(line)
                            if info is not None:
                                pct = info["percent"]
                                if info["stage"] == "接收对象":
                                    overall = pct * 0.85
                                elif info["stage"] == "解析增量":
                                    overall = 85.0 + pct * 0.10
                                elif info["stage"] == "检出文件":
                                    overall = 95.0 + pct * 0.05
                                else:
                                    overall = min(5.0, pct * 0.05)
                                self.stats.done = int(overall * 10000)
                                self.stats.total = 1000000
                                self.stats.message = (
                                    f"{info['stage']} {pct:.0f}% ({info['done']}/{info['total']})"
                                    + (f" · {info['size_text']}" if info["size_text"] else "")
                                )
                            else:
                                self.stats.message = line[:90]
                            if now - last_notify >= 0.2:
                                self._notify()
                                last_notify = now
                    else:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.1)

                code = proc.wait(timeout=5)
            finally:
                with self._proc_lock:
                    self._proc = None
                if proc.stdout is not None:
                    with contextlib.suppress(Exception):
                        proc.stdout.close()

            if self._cancel.is_set():
                raise InterruptedError("已取消")
            if code == 0 and self.staging_dir.is_dir():
                os.replace(self.staging_dir, self.target_dir)
                self.stats.done = 1000000 if self.stats.total else 0
                self.stats.total = 1000000 if self.stats.total else 0
                self.stats.line_label = "已完成"
                self.stats.state = "completed"
                self.stats.message = f"克隆完成（耗时 {time.monotonic() - started:.1f}s，线路：{cand.label}）"
                self._notify()
                return
            detail = last_line or f"退出码 {code}"
            errors.append(f"{cand.label}: {detail}")
            self._cleanup_staging()

        raise DownloadError("所有 Git 克隆线路均失败：\n" + "\n".join(errors[-6:]))
