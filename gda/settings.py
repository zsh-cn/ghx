from __future__ import annotations

import contextlib
import json
import os
import tempfile
import urllib.request
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

import config

DEFAULT_MIRRORS: tuple[str, ...] = (
    "https://ghfast.top/",
    "https://gh-proxy.com/",
    "https://ghproxy.net/",
    "https://github.moeyy.xyz/",
    "https://mirror.ghproxy.com/",
    "https://ghp.ci/",
)

def _default_download_dir() -> str:
    home = Path.home()
    downloads = home / "Downloads"
    try:
        if downloads.is_dir():
            return str(downloads / "GDA")
    except OSError:
        pass
    return str(config.app_dir() / "downloads")

def settings_path() -> Path:
    return config.HOME_DIR / "gda_settings.json"

def clamp(value: object, low: float, high: float, fallback: float, *, integer: bool = False):
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = float(fallback)
    if number != number:
        number = float(fallback)
    number = max(low, min(high, number))
    return int(round(number)) if integer else float(number)

def clean_proxy(raw: object) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    if value.lower() in ("auto", "system"):
        return "auto"
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https"):
        return ""
    if not parts.hostname:
        return ""
    return value

def clean_mirrors(raw: object) -> list[str]:
    if isinstance(raw, str):
        items = raw.replace("，", "\n").replace(",", "\n").splitlines()
    elif isinstance(raw, (list, tuple)):
        items = [str(item) for item in raw]
    else:
        items = []
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        value = str(item).strip().rstrip(",")
        if not value:
            continue
        if not value.startswith(("http://", "https://")):
            value = "https://" + value
        if "{url}" not in value and not value.endswith("/"):
            value += "/"
        if value not in seen:
            seen.add(value)
            result.append(value)
        if len(result) >= 30:
            break
    return result

@dataclass
class GdaSettings:
    threads: int = 16
    chunk_mb: int = 4
    timeout: float = 15.0
    retries: int = 5
    download_dir: str = field(default_factory=_default_download_dir)
    use_direct: bool = True
    use_mirrors: bool = True
    use_ip_opt: bool = True
    mirrors: list[str] = field(default_factory=lambda: list(DEFAULT_MIRRORS))
    proxy: str = ""
    use_system_proxy: bool = True
    github_token: str = ""
    verify_sha256: bool = True
    probe_timeout: float = 8.0
    probe_bytes_kb: int = 512
    clone_depth: int = 0
    clone_submodules: bool = False

    def clean(self) -> "GdaSettings":
        self.threads = int(clamp(self.threads, 1, 64, 16, integer=True))
        self.chunk_mb = int(clamp(self.chunk_mb, 1, 32, 4, integer=True))
        self.timeout = float(clamp(self.timeout, 3.0, 120.0, 15.0))
        self.retries = int(clamp(self.retries, 0, 20, 5, integer=True))
        self.probe_timeout = float(clamp(self.probe_timeout, 2.0, 30.0, 8.0))
        self.probe_bytes_kb = int(clamp(self.probe_bytes_kb, 64, 8192, 512, integer=True))
        self.clone_depth = int(clamp(self.clone_depth, 0, 10000, 0, integer=True))
        self.proxy = clean_proxy(self.proxy)
        self.use_direct = bool(self.use_direct)
        self.use_mirrors = bool(self.use_mirrors)
        self.use_ip_opt = bool(self.use_ip_opt)
        self.use_system_proxy = bool(self.use_system_proxy)
        self.verify_sha256 = bool(self.verify_sha256)
        self.clone_submodules = bool(self.clone_submodules)
        self.mirrors = clean_mirrors(self.mirrors)
        self.download_dir = str(self.download_dir or _default_download_dir()).strip()
        self.github_token = str(self.github_token or "").strip()
        return self

    def effective_proxy(self) -> str | None:
        """返回实际使用的代理 URL；未指定时根据 use_system_proxy 读取系统/环境代理。"""
        if self.proxy and self.proxy.lower() != "auto":
            return self.proxy
        if self.proxy.lower() == "auto" or self.use_system_proxy:
            try:
                proxies = urllib.request.getproxies()
            except Exception:
                return None
            url = proxies.get("https") or proxies.get("http")
            if url and url.startswith(("http://", "https://")):
                return url
        return None

    def save(self, path: Path | None = None) -> Path:
        self.clean()
        target = path or settings_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = asdict(self)
        fd, tmp_name = tempfile.mkstemp(
            prefix="gda_settings_", suffix=".tmp", dir=str(target.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
            os.replace(tmp_name, target)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
        return target

def load(path: Path | None = None) -> GdaSettings:
    target = path or settings_path()
    defaults = GdaSettings()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaults.clean()
    if not isinstance(raw, dict):
        return defaults.clean()
    known = {f.name for f in fields(GdaSettings)}
    kwargs = {key: value for key, value in raw.items() if key in known}
    try:
        return GdaSettings(**kwargs).clean()
    except Exception:
        return defaults.clean()
