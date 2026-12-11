from __future__ import annotations

import contextlib
import os
import threading
import time

import config

LOG_PATH = config.LOG_FILE
MAX_BYTES = 512 * 1024
_lock = threading.Lock()


def _rotate_if_needed() -> None:
    try:
        if not LOG_PATH.exists() or LOG_PATH.stat().st_size <= MAX_BYTES:
            return
        backup = LOG_PATH.with_name(LOG_PATH.name + ".1")
        with contextlib.suppress(OSError):
            os.replace(LOG_PATH, backup)
    except OSError:
        pass


def write(message: str) -> None:
    text = str(message)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    block = "".join(f"{stamp}  {line}\n" for line in text.splitlines() or [""])
    with _lock:
        _rotate_if_needed()
        try:
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(block)
        except OSError:
            pass


def ensure() -> str:
    with contextlib.suppress(OSError):
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not LOG_PATH.exists():
            LOG_PATH.touch()
    return str(LOG_PATH)


def open_in_shell() -> bool:
    path = ensure()
    try:
        if hasattr(os, "startfile"):
            os.startfile(path)
            return True
    except OSError:
        pass
    return False
