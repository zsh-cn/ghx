from __future__ import annotations

import contextlib
import os
import threading
import time
import traceback

import config

LOG_PATH = config.LOG_FILE
MAX_BYTES = 1024 * 1024
BACKUPS = 3
DEFAULT_CATEGORY = "GHX"
LEVELS: tuple[str, ...] = ("Trace", "Debug", "Info", "Warn", "Error", "Fatal")
_LEVEL_INDEX = {name.lower(): index for index, name in enumerate(LEVELS)}
_lock = threading.Lock()


def _threshold() -> int:
    name = str(config.LOG_LEVEL or "Info").strip().lower()
    return _LEVEL_INDEX.get(name, _LEVEL_INDEX["info"])


def level_enabled(level: str) -> bool:
    index = _LEVEL_INDEX.get(str(level or "Info").strip().lower())
    return index is not None and index >= _threshold()


def _stamp() -> str:
    now_ns = time.time_ns()
    seconds = now_ns // 1_000_000_000
    millis = (now_ns // 1_000_000) % 1000
    return f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(seconds))}.{millis:03d}"


def _indent(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    return text.replace("\n", "\n    ")


def _rotate_if_needed() -> None:
    limit = int(config.LOG_MAX_BYTES or MAX_BYTES)
    try:
        if not LOG_PATH.exists() or LOG_PATH.stat().st_size <= limit:
            return
        with contextlib.suppress(OSError):
            oldest = LOG_PATH.with_name(f"{LOG_PATH.name}.{BACKUPS}")
            if oldest.exists():
                oldest.unlink()
            for index in range(BACKUPS - 1, 0, -1):
                src = LOG_PATH.with_name(f"{LOG_PATH.name}.{index}")
                if src.exists():
                    os.replace(src, LOG_PATH.with_name(f"{LOG_PATH.name}.{index + 1}"))
            os.replace(LOG_PATH, LOG_PATH.with_name(f"{LOG_PATH.name}.1"))
    except OSError:
        pass


def write(
    message: str,
    *,
    level: str = "Info",
    category: str | None = None,
    exc: BaseException | None = None,
) -> None:
    level = str(level or "Info")
    if not level_enabled(level):
        return
    detail = ""
    if exc is not None:
        with contextlib.suppress(Exception):
            detail = _indent(
                "".join(
                    traceback.format_exception(type(exc), exc, exc.__traceback__)
                )
            )
        if not detail:
            detail = _indent(str(exc))
    block = (
        f"{_stamp()}|{level}|{category or DEFAULT_CATEGORY}|"
        f"{_indent(str(message))}| {detail}\n"
    )
    with _lock:
        _rotate_if_needed()
        try:
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(block)
        except OSError:
            pass


def trace(message: str, *, category: str | None = None) -> None:
    write(message, level="Trace", category=category)


def debug(message: str, *, category: str | None = None) -> None:
    write(message, level="Debug", category=category)


def info(message: str, *, category: str | None = None) -> None:
    write(message, level="Info", category=category)


def warn(message: str, *, category: str | None = None) -> None:
    write(message, level="Warn", category=category)


def error(message: str, *, category: str | None = None, exc: BaseException | None = None) -> None:
    write(message, level="Error", category=category, exc=exc)


def fatal(message: str, *, category: str | None = None, exc: BaseException | None = None) -> None:
    write(message, level="Fatal", category=category, exc=exc)


def exception(message: str, exc: BaseException, *, category: str | None = None) -> None:
    error(message, category=category, exc=exc)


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
