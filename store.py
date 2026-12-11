from __future__ import annotations
import json
import os
import time
from pathlib import Path
import config
ENDPOINTS_VERSION = 1
ENDPOINTS_SAVE_INTERVAL = 5.0


class Endpoints:

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else config.ENDPOINTS_FILE
        self._hosts: dict[str, None] = {}
        self._dirty = False
        self._last_save = 0.0
        self.load()

    def load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return
        if not isinstance(payload, dict):
            return
        for host in payload.get("hosts") or []:
            name = str(host).strip().lower().rstrip(".")
            if name:
                self._hosts.setdefault(name, None)

    def save(self, *, force: bool = False) -> None:
        if not self._dirty:
            return
        now = time.time()
        if not force and now - self._last_save < ENDPOINTS_SAVE_INTERVAL:
            return
        payload = {"version": ENDPOINTS_VERSION, "hosts": list(self._hosts)}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
            self._dirty = False
            self._last_save = now
        except OSError:
            pass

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


class Usage:

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else config.USAGE_FILE
        self.requests = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.seconds = 0.0
        self.since = 0.0
        self.updated = 0.0
        self._dirty = False
        self._last_save = 0.0
        self.load()

    def load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return
        if not isinstance(data, dict):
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
        if not force and now - self._last_save < USAGE_SAVE_INTERVAL:
            return
        payload = {
            "version": USAGE_VERSION,
            "requests": self.requests,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "seconds": round(self.seconds, 1),
            "since": self.since,
            "updated": now,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
            self.updated = now
            self._last_save = now
            self._dirty = False
        except OSError:
            pass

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
