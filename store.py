from __future__ import annotations
import json
import os
import time
from pathlib import Path
import config


class _JsonFile:

    interval = 5.0

    def __init__(self, path: Path | None, default_path: Path) -> None:
        self.path = Path(path) if path is not None else default_path
        self._dirty = False
        self._last_save = 0.0

    def _read(self) -> dict | None:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None
        return payload if isinstance(payload, dict) else None

    def _write(self, payload: dict, *, force: bool = False) -> bool:
        if not self._dirty:
            return False
        now = time.time()
        if not force and now - self._last_save < self.interval:
            return False
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
            self._dirty = False
            self._last_save = now
            return True
        except OSError:
            return False


ENDPOINTS_VERSION = 1
ENDPOINTS_SAVE_INTERVAL = 5.0


class Endpoints(_JsonFile):

    interval = ENDPOINTS_SAVE_INTERVAL

    def __init__(self, path: Path | None = None) -> None:
        super().__init__(path, config.ENDPOINTS_FILE)
        self._hosts: dict[str, None] = {}
        self.load()

    def load(self) -> None:
        payload = self._read()
        if not payload:
            return
        for host in payload.get("hosts") or []:
            name = str(host).strip().lower().rstrip(".")
            if name:
                self._hosts.setdefault(name, None)

    def save(self, *, force: bool = False) -> None:
        if not self._dirty:
            return
        self._write(
            {"version": ENDPOINTS_VERSION, "hosts": list(self._hosts)},
            force=force,
        )

    def hosts(self) -> list[str]:
        return list(self._hosts)

    def add(self, host: str) -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host or host in self._hosts:
            return
        self._hosts[host] = None
        self._dirty = True
        self.save()


USAGE_VERSION = 1
USAGE_SAVE_INTERVAL = 5.0


class Usage(_JsonFile):

    interval = USAGE_SAVE_INTERVAL

    def __init__(self, path: Path | None = None) -> None:
        super().__init__(path, config.USAGE_FILE)
        self.requests = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.seconds = 0.0
        self.since = 0.0
        self.updated = 0.0
        self.load()

    def load(self) -> None:
        data = self._read()
        if not data:
            return
        try:
            self.requests = max(0, int(data.get("requests") or 0))
            self.bytes_up = max(0, int(data.get("bytes_up") or 0))
            self.bytes_down = max(0, int(data.get("bytes_down") or 0))
            self.seconds = max(0.0, float(data.get("seconds") or 0.0))
            self.since = float(data.get("since") or 0.0)
            self.updated = float(data.get("updated") or 0.0)
        except (TypeError, ValueError):
            self.requests = self.bytes_up = self.bytes_down = 0
            self.seconds = 0.0
            self.since = self.updated = 0.0

    def save(self, *, force: bool = False) -> None:
        if not self._dirty:
            return
        now = time.time()
        written = self._write(
            {
                "version": USAGE_VERSION,
                "requests": self.requests,
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "seconds": round(self.seconds, 1),
                "since": self.since,
                "updated": now,
            },
            force=force,
        )
        if written:
            self.updated = now

    def add(self, requests: int = 0, bytes_up: int = 0, bytes_down: int = 0) -> None:
        requests = max(0, int(requests))
        bytes_up = max(0, int(bytes_up))
        bytes_down = max(0, int(bytes_down))
        if not (requests or bytes_up or bytes_down):
            return
        if self.since <= 0:
            self.since = time.time()
        self.requests += requests
        self.bytes_up += bytes_up
        self.bytes_down += bytes_down
        self._dirty = True
        self.save()

    @property
    def total_bytes(self) -> int:
        return self.bytes_up + self.bytes_down

    def add_duration(self, seconds: float) -> None:
        seconds = max(0.0, float(seconds))
        if seconds <= 0:
            return
        if self.since <= 0:
            self.since = time.time()
        self.seconds += seconds
        self._dirty = True
        self.save()


STATE_VERSION = 1


class AppState(_JsonFile):

    def __init__(self, path: Path | None = None) -> None:
        super().__init__(path, config.STATE_FILE)
        self.tray_hint_shown = False
        self.load()

    def load(self) -> None:
        data = self._read()
        if not data:
            return
        self.tray_hint_shown = bool(data.get("tray_hint_shown"))

    def save(self, *, force: bool = False) -> None:
        self._write(
            {"version": STATE_VERSION, "tray_hint_shown": self.tray_hint_shown},
            force=force,
        )

    def mark_tray_hint(self) -> None:
        if self.tray_hint_shown:
            return
        self.tray_hint_shown = True
        self._dirty = True
        self.save(force=True)
