from __future__ import annotations

import contextlib
import threading
from pathlib import Path
from typing import Callable

from .downloader import DownloadTask
from .gitclone import GitCloneTask
from .optimizer import LineOptimizer
from .settings import GdaSettings

Listener = Callable[[], None]

class DownloadManager:

    def __init__(self, settings: GdaSettings | None = None):
        self.settings = settings or GdaSettings().clean()
        self.optimizer = LineOptimizer()
        self._lock = threading.Lock()
        self._tasks: list = []
        self._listeners: list[Listener] = []

    def add_listener(self, callback: Listener) -> None:
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def remove_listener(self, callback: Listener) -> None:
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def _notify_listeners(self) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for cb in listeners:
            with contextlib.suppress(Exception):
                cb()

    def _register(self, task):
        with self._lock:
            self._tasks.append(task)
        task.progress_cb = lambda _t: self._notify_listeners()
        self._notify_listeners()
        return task

    def add_file_task(
        self,
        url: str,
        *,
        dest_dir: str | Path | None = None,
        filename: str | None = None,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
        headers: dict | None = None,
        start_now: bool = True,
    ) -> DownloadTask:
        directory = Path(dest_dir or self.settings.download_dir)
        for existing in self.tasks():
            if (
                isinstance(existing, DownloadTask)
                and existing.url == url
                and existing.dest_dir.resolve() == directory.resolve()
                and existing.stats.state in ("pending", "probing", "running", "paused")
            ):
                return existing
        task = DownloadTask(
            url,
            directory,
            filename=filename,
            settings=self.settings,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
            headers=headers,
            optimizer=self.optimizer,
            unique_name=False,
        )
        self._register(task)
        if start_now:
            task.start()
        return task

    def add_git_task(
        self,
        git_url: str,
        *,
        dest_dir: str | Path | None = None,
        branch: str | None = None,
        depth: int = 0,
        submodules: bool = False,
        start_now: bool = True,
    ) -> GitCloneTask:
        directory = Path(dest_dir or self.settings.download_dir)
        task = GitCloneTask(
            git_url,
            directory,
            branch=branch,
            depth=depth,
            submodules=submodules,
            settings=self.settings,
            proxy=self.settings.effective_proxy(),
        )
        self._register(task)
        if start_now:
            task.start()
        return task

    def tasks(self) -> list:
        with self._lock:
            return list(self._tasks)

    def has_running(self) -> bool:
        with self._lock:
            return any(t.stats.state in ("probing", "running", "pending") for t in self._tasks)

    def clear_finished(self) -> int:
        removed = 0
        with self._lock:
            keep = []
            for task in self._tasks:
                if task.stats.state in ("completed", "error", "cancelled"):
                    removed += 1
                    with contextlib.suppress(Exception):
                        task.close()
                else:
                    keep.append(task)
            self._tasks = keep
        self._notify_listeners()
        return removed

    def cancel_all(self) -> None:
        for task in self.tasks():
            with contextlib.suppress(Exception):
                task.cancel()

    def close_all(self) -> None:
        for task in self.tasks():
            with contextlib.suppress(Exception):
                task.close()
