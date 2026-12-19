from __future__ import annotations
import ipaddress
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
import config
MODE_AUTO = "auto"
MODE_HOSTS = "hosts"
MODE_DNS = "dns"
MODE_PAC = "pac"
MODE_SYSTEM = "system"
MODE_PROXY = "proxy"
MODE_CHOICES: tuple[tuple[str, str], ...] = (
    (MODE_AUTO, "自动选择（推荐）"),
    (MODE_HOSTS, "hosts 模式：域名指向本机"),
    (MODE_DNS, "DNS 拦截：解析层指向本机"),
    (MODE_PAC, "PAC 模式：系统自动代理"),
    (MODE_SYSTEM, "系统代理：全部流量经本机"),
    (MODE_PROXY, "仅正向代理：手动配置"),
)
MODE_LABELS = dict(MODE_CHOICES)
LOG_CHOICES: tuple[str, ...] = ("Trace", "Debug", "Info", "Warn", "Error")
IPV6_CHOICES: tuple[tuple[str, str], ...] = (
    ("auto", "自动（解析到 IPv6 就参与优选）"),
    ("on", "启用"),
    ("off", "只用 IPv4"),
)
IPV6_LABELS = dict(IPV6_CHOICES)
def _as_bool(value: object, fallback: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on", "启用", "是"):
            return True
        if text in ("0", "false", "no", "off", "禁用", "否"):
            return False
    if isinstance(value, (int, float)):
        return bool(value)
    return fallback
def _clamp(value: object, low: float, high: float, fallback: float, *, integer: bool = False):
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = float(fallback)
    if number != number:
        number = float(fallback)
    number = max(low, min(high, number))
    return int(round(number)) if integer else float(number)
def _valid_endpoint(value: str) -> bool:
    value = value.strip()
    if not value:
        return False
    if value.lower() == "system":
        return True
    if value.startswith(("https://", "http://")):
        try:
            parts = urlsplit(value)
        except ValueError:
            return False
        return bool(parts.netloc)
    try:
        return ipaddress.ip_address(value).version in (4, 6)
    except ValueError:
        return False
def _clean_servers(raw: object) -> list[str]:
    if isinstance(raw, str):
        items = raw.replace(",", "\n").splitlines()
    elif isinstance(raw, (list, tuple)):
        items = [str(item) for item in raw]
    else:
        items = []
    servers: list[str] = []
    seen: set[str] = set()
    for item in items:
        value = str(item).strip()
        if not value or value in seen or not _valid_endpoint(value):
            continue
        seen.add(value)
        servers.append(value)
        if len(servers) >= 8:
            break
    return servers or list(config.DEFAULT_DNS_SERVERS)
def _clean_proxy(raw: object) -> str:
    value = str(raw or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https", "socks4", "socks5", "socks5h"):
        return ""
    if not parts.hostname:
        return ""
    return value
@dataclass
class Settings:
    mode: str = MODE_AUTO
    dns_servers: list[str] = field(default_factory=lambda: list(config.DEFAULT_DNS_SERVERS))
    dns_fallback: bool = True
    dns_check: bool = False
    max_candidates: int = 8
    measure_concurrency: int = 12
    connect_timeout: float = 8.0
    speed_timeout: float = 5.0
    refresh_interval: float = 30.0
    retry_attempts: int = 2
    retry_non_idempotent: bool = True
    retry_budget: float = 20.0
    hedge_response: bool = False
    buffer_response_kb: int = 64
    hedge: bool = True
    failure_cooldown: float = 30.0
    max_replay_kb: int = 64
    socket_buffer_kb: int = 0
    response_timeout: float = 30.0
    pool: bool = True
    ssh_fallback: bool = True
    tls_probe: bool = True
    ipv6: str = "auto"
    upstream_proxy: str = ""
    pool_max_requests: int = 100
    pool_max_age: float = 300.0
    auto_accelerate: bool = False
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 0
    http_to_https: bool = False
    log_level: str = "Info"
    tray_hint_shown: bool = False
    version: int = config.SETTINGS_VERSION
    def normalize(self) -> "Settings":
        mode = str(self.mode or MODE_AUTO).strip().lower()
        self.mode = mode if mode in MODE_LABELS else MODE_AUTO
        self.dns_servers = _clean_servers(self.dns_servers)
        self.dns_fallback = bool(self.dns_fallback)
        self.dns_check = bool(self.dns_check)
        self.max_candidates = _clamp(self.max_candidates, 2, 16, 8, integer=True)
        self.measure_concurrency = _clamp(
            self.measure_concurrency, 1, 16, 12, integer=True
        )
        self.connect_timeout = _clamp(self.connect_timeout, 2.0, 30.0, 8.0)
        self.speed_timeout = _clamp(self.speed_timeout, 1.0, 15.0, 5.0)
        self.refresh_interval = _clamp(self.refresh_interval, 10.0, 600.0, 30.0)
        self.retry_attempts = _clamp(self.retry_attempts, 1, 5, 2, integer=True)
        self.retry_non_idempotent = bool(self.retry_non_idempotent)
        self.retry_budget = _clamp(self.retry_budget, 0.0, 120.0, 20.0)
        self.hedge_response = bool(self.hedge_response)
        self.buffer_response_kb = _clamp(
            self.buffer_response_kb, 0, 1024, 64, integer=True
        )
        self.hedge = bool(self.hedge)
        self.failure_cooldown = _clamp(self.failure_cooldown, 5.0, 300.0, 30.0)
        self.max_replay_kb = _clamp(self.max_replay_kb, 0, 1024, 64, integer=True)
        self.socket_buffer_kb = _clamp(self.socket_buffer_kb, 0, 1024, 0, integer=True)
        self.response_timeout = _clamp(self.response_timeout, 3.0, 120.0, 30.0)
        self.pool = bool(self.pool)
        self.ssh_fallback = bool(self.ssh_fallback)
        self.tls_probe = bool(self.tls_probe)
        ipv6 = str(self.ipv6 or "auto").strip().lower()
        self.ipv6 = ipv6 if ipv6 in IPV6_LABELS else "auto"
        self.upstream_proxy = _clean_proxy(self.upstream_proxy)
        self.pool_max_requests = _clamp(
            self.pool_max_requests, 0, 10000, 100, integer=True
        )
        self.pool_max_age = _clamp(self.pool_max_age, 10.0, 3600.0, 300.0)
        self.auto_accelerate = bool(self.auto_accelerate)
        host = str(self.proxy_host or "127.0.0.1").strip() or "127.0.0.1"
        self.proxy_host = "0.0.0.0" if host in ("0.0.0.0", "any", "all") else "127.0.0.1"
        port = _clamp(self.proxy_port, 0, 65535, 0, integer=True)
        self.proxy_port = port if port == 0 or port >= 1024 else 0
        self.http_to_https = bool(self.http_to_https)
        level = str(self.log_level or "Info").strip().capitalize()
        if level == "Warning":
            level = "Warn"
        if level == "Fatal":
            level = "Error"
        self.log_level = level if level in LOG_CHOICES else "Info"
        self.tray_hint_shown = bool(self.tray_hint_shown)
        self.version = config.SETTINGS_VERSION
        return self
    def apply(self) -> "Settings":
        self.normalize()
        config.MODE = self.mode
        config.DNS_SERVERS = tuple(self.dns_servers)
        config.DNS_FALLBACK_SYSTEM = self.dns_fallback
        config.DNS_CHECK = self.dns_check
        config.MAX_CANDIDATES = self.max_candidates
        config.MEASURE_CONCURRENCY = self.measure_concurrency
        config.CONNECT_TIMEOUT = self.connect_timeout
        config.SPEED_CONNECT_TIMEOUT = self.speed_timeout
        config.REFRESH_INTERVAL = self.refresh_interval
        config.RETRY_ATTEMPTS = self.retry_attempts
        config.RETRY_NON_IDEMPOTENT_POOL = self.retry_non_idempotent
        config.RETRY_BUDGET = self.retry_budget
        config.HEDGE_RESPONSE = self.hedge_response
        config.BUFFER_RESPONSE_MAX = self.buffer_response_kb * 1024
        config.HEDGE_DELAY = 0.3 if self.hedge else 0.0
        config.HEDGE_WIDTH = 2 if self.hedge else 1
        config.FAILURE_COOLDOWN = self.failure_cooldown
        config.MAX_REPLAY_BODY = self.max_replay_kb * 1024
        config.SOCKET_BUFFER = self.socket_buffer_kb * 1024
        config.RESPONSE_HEAD_TIMEOUT = self.response_timeout
        config.POOL = self.pool
        config.SSH_FALLBACK = self.ssh_fallback
        config.TLS_PROBE = self.tls_probe
        config.IPV6 = self.ipv6
        config.UPSTREAM_PROXY = self.upstream_proxy
        config.POOL_MAX_REQUESTS = self.pool_max_requests
        config.POOL_MAX_AGE = self.pool_max_age
        config.PROXY_HOST = self.proxy_host
        config.PROXY_PORT = self.proxy_port
        config.HTTP_TO_HTTPS = self.http_to_https
        config.LOG_LEVEL = self.log_level
        return self
    def to_payload(self) -> dict:
        payload = asdict(self)
        payload["dns_servers"] = list(self.dns_servers)
        return payload
def from_mapping(payload: dict | None) -> Settings:
    data = payload if isinstance(payload, dict) else {}
    settings = Settings(
        mode=data.get("mode", MODE_AUTO),
        dns_servers=data.get("dns_servers", list(config.DEFAULT_DNS_SERVERS)),
        dns_fallback=_as_bool(data.get("dns_fallback", True)),
        dns_check=_as_bool(data.get("dns_check", False)),
        max_candidates=data.get("max_candidates", 8),
        measure_concurrency=data.get("measure_concurrency", 12),
        connect_timeout=data.get("connect_timeout", 8.0),
        speed_timeout=data.get("speed_timeout", 5.0),
        refresh_interval=data.get("refresh_interval", 30.0),
        retry_attempts=data.get("retry_attempts", 2),
        retry_non_idempotent=_as_bool(data.get("retry_non_idempotent", True)),
        retry_budget=data.get("retry_budget", 20.0),
        hedge_response=_as_bool(data.get("hedge_response", False), False),
        buffer_response_kb=data.get("buffer_response_kb", 64),
        hedge=_as_bool(data.get("hedge", True)),
        failure_cooldown=data.get("failure_cooldown", 30.0),
        max_replay_kb=data.get("max_replay_kb", 64),
        socket_buffer_kb=data.get("socket_buffer_kb", 0),
        response_timeout=data.get("response_timeout", 30.0),
        pool=_as_bool(data.get("pool", True)),
        ssh_fallback=_as_bool(data.get("ssh_fallback", True)),
        tls_probe=_as_bool(data.get("tls_probe", True)),
        ipv6=data.get("ipv6", "auto"),
        upstream_proxy=data.get("upstream_proxy", ""),
        pool_max_requests=data.get("pool_max_requests", 100),
        pool_max_age=data.get("pool_max_age", 300.0),
        auto_accelerate=_as_bool(data.get("auto_accelerate", False), False),
        proxy_host=data.get("proxy_host", "127.0.0.1"),
        proxy_port=data.get("proxy_port", 0),
        http_to_https=_as_bool(data.get("http_to_https", False), False),
        log_level=data.get("log_level", "Info"),
        tray_hint_shown=_as_bool(data.get("tray_hint_shown", False), False),
    )
    return settings.normalize()
def defaults() -> Settings:
    return Settings().normalize()
def load(path: Path | None = None) -> Settings:
    target = Path(path) if path is not None else config.SETTINGS_FILE
    try:
        with open(target, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return defaults()
    return from_mapping(payload)
def save(settings: Settings, path: Path | None = None) -> bool:
    target = Path(path) if path is not None else config.SETTINGS_FILE
    payload = settings.normalize().to_payload()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{target}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, target)
        return True
    except OSError:
        return False
def reset(path: Path | None = None) -> Settings:
    settings = defaults()
    save(settings, path)
    return settings.apply()
