from __future__ import annotations
import contextlib
import ipaddress
import json
import os
import re
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
VERSION = "2.3.3"
def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent
def _state_home() -> Path:
    override = os.environ.get("GHX_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return app_dir()
HOME_DIR = _state_home()
USAGE_FILE = HOME_DIR / "usage.json"
ENDPOINTS_FILE = HOME_DIR / "endpoints.json"
LOG_FILE = HOME_DIR / "ghx.log"
SETTINGS_FILE = HOME_DIR / "settings.json"
PROJECTS_FILE = HOME_DIR / "projects.json"
STATE_FILE = HOME_DIR / "state.json"
SETTINGS_VERSION = 1
CA_DIR = HOME_DIR / "cacert"
CA_CERT_FILE = CA_DIR / "ghx.crt"
CA_KEY_FILE = CA_DIR / "ghx.key"
LEAF_DIR = CA_DIR / "leaf"
CA_SUBJECT = "/CN=GHX"
SSH_PORT_BASE = 22
GIT_PORT_BASE = 9418
HTTP_PORT_BASE = 80
HTTPS_PORT_BASE = 443
PROXY_PORT_BASE = 38457
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 0
HTTP_TO_HTTPS = False
PAC_PATH = "/proxy.pac"
MAX_HEADER = 64 * 1024
BUF_SIZE = 128 * 1024
CLIENT_IDLE_TIMEOUT = 120.0
HEAD_TIMEOUT = 30.0
CONNECT_TIMEOUT = 8.0
SPEED_CONNECT_TIMEOUT = 5.0
DNS_RESOLVE_TIMEOUT = 4.0
TLS_HANDSHAKE_TIMEOUT = 10.0
MAX_IP_COUNT = 3
MAX_CANDIDATES = 8
MAX_MEASURE_CANDIDATES = 12
TLS_PROBE = True
TLS_PROBE_LIMIT = 3
BANDWIDTH_OPT_DOMAINS: tuple[str, ...] = (
    "release-assets.githubusercontent.com",
)
DOWNLOAD_RETRY_HOSTS: tuple[str, ...] = (
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-production-release-asset-2e65be.s3.amazonaws.com",
)
BANDWIDTH_SAMPLE_REPOS: tuple[str, ...] = (
    "BurntSushi/ripgrep",
    "cli/cli",
    "git-for-windows/git",
)
BANDWIDTH_PROBE_LIMIT = 8
BANDWIDTH_PROBE_CONCURRENCY = 8
BANDWIDTH_PROBE_WINDOW = 1.5
BANDWIDTH_PROBE_TIMEOUT = 3.5
BANDWIDTH_PROBE_MAX_BYTES = 1048576
BANDWIDTH_REF_BYTES = 100 * 1024 * 1024
BANDWIDTH_LATENCY_WEIGHT = 0.2
BANDWIDTH_HYSTERESIS = 1.15
BANDWIDTH_CACHE_TTL = 180.0
BANDWIDTH_SAMPLE_TTL = 300.0
RESPONSE_HEAD_TIMEOUT = 30.0
POOL = True
POOL_TTL = 45.0
POOL_PER_HOST = 2
POOL_TOTAL = 40
PREFETCH = True
SSH_FALLBACK = True
SSH_HEDGE_DELAY = 0.5
WRITE_BATCH = 256 * 1024
DOMAIN_ADDRESS_TTL = 600.0
ELAPSED_TTL_OK = 300.0
ELAPSED_TTL_BAD = 60.0
DNS_TTL_MIN = 30.0
DNS_TTL_MAX = 600.0
DNS_EMPTY_TTL = 2.0
STATE_TTL = 300.0
STATE_TTL_BAD = 60.0
REFRESH_PAUSE = 1.0
REFRESH_INTERVAL = 30.0
MEASURE_CONCURRENCY = 12
DEFAULT_DNS_SERVERS: tuple[str, ...] = (
    "https://doh.pub/dns-query",
    "https://dns.alidns.com/dns-query",
    "https://dns.google/dns-query",
    "223.5.5.5",
    "119.29.29.29",
)
DNS_SERVERS: tuple[str, ...] = DEFAULT_DNS_SERVERS
DNS_FALLBACK_SYSTEM = True
DNS_CHECK = False
MODE = "auto"
LOG_LEVEL = "Info"
LOG_MAX_BYTES = 1024 * 1024
RETRY_ATTEMPTS = 2
RETRY_POOL_FREE = 2
RETRY_NON_IDEMPOTENT_POOL = True
RETRY_BUDGET = 20.0
HEDGE_RESPONSE = False
HEDGE_RESPONSE_DELAY = 0.8
BUFFER_RESPONSE_MAX = 64 * 1024
STREAM_REPLAY_MAX = 8 * 1024 * 1024
UPSTREAM_PROBE_TIMEOUT = 0.1
UPSTREAM_REUSE_PROBE_IDLE = 0.5
UPSTREAM_REUSE_PROBE_TIMEOUT = 0.05
KICK_REFRESH_MIN_INTERVAL = 10.0
HEDGE_DELAY = 0.3
HEDGE_WIDTH = 2
DIAL_TCP_TIMEOUT = 3.5
DIAL_STAGGER_TIMEOUT = 2.0
DIAL_MAX_INFLIGHT = 6
MAX_REPLAY_BODY = 64 * 1024
FAILURE_COOLDOWN = 30.0
FAILURE_COOLDOWN_MAX = 300.0
SOCKET_BUFFER = 0
IPV6 = "auto"
IPV6_AUTO = True
POOL_MAX_REQUESTS = 100
POOL_MAX_AGE = 300.0
UPSTREAM_PROXY = ""
UPSTREAM_PROXY_TIMEOUT = 8.0
CORE_DOMAINS: tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "github.githubassets.com",
    "avatars.githubusercontent.com",
    "camo.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
)
@dataclass(frozen=True)
class DomainConfig:
    tls_sni: bool = False
    tls_sni_pattern: str = ""
    tls_ignore_name_mismatch: bool = False
    ip: str = ""
    timeout: float = 0.0
    destination: str = ""
    status: int = 0
    content_type: str = ""
    content_value: str = ""
    fake_server_name: str = ""
    def sni_for(self, domain: str, address: str = "") -> str | None:
        if not self.tls_sni:
            return None
        pattern = self.fake_server_name or self.tls_sni_pattern or "@domain"
        value = pattern
        if "@domain" in value:
            value = value.replace("@domain", domain)
        if "@ipaddress" in value:
            value = value.replace("@ipaddress", address)
        if "@random" in value:
            value = value.replace("@random", str(int.from_bytes(os.urandom(4), "big")))
        return value or None
DEFAULT_DOMAIN_CONFIG = DomainConfig(tls_sni=True)
DOMAIN_CONFIGS: dict[str, DomainConfig] = {
    "github.com": DomainConfig(tls_sni=False),
    "api.github.com": DomainConfig(tls_sni=False),
    "githubstatus.com": DomainConfig(tls_sni=False),
    "gist.github.com": DomainConfig(tls_ignore_name_mismatch=True),
    "vscode-auth.github.com": DomainConfig(tls_sni=True),
    "alive.github.com": DomainConfig(tls_sni=True),
    "api.githubcopilot.com": DomainConfig(tls_sni=True),
    "*.github.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.github.io": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubapp.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubassets.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubusercontent.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubcopilot.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubpreview.dev": DomainConfig(tls_ignore_name_mismatch=True),
    "*.app.github.dev": DomainConfig(tls_ignore_name_mismatch=True),
    "ghcr.io": DomainConfig(tls_sni=True),
    "npm.pkg.github.com": DomainConfig(tls_ignore_name_mismatch=True),
    "maven.pkg.github.com": DomainConfig(tls_ignore_name_mismatch=True),
    "github.dev": DomainConfig(tls_sni=True),
    "*.nuget.org": DomainConfig(tls_sni=True),
    "*.maven.org": DomainConfig(tls_sni=True),
    "github-cloud.s3.amazonaws.com": DomainConfig(tls_sni=True),
    "github-production-release-asset-2e65be.s3.amazonaws.com": DomainConfig(tls_sni=True),
    "github-production-user-asset-6210df.s3.amazonaws.com": DomainConfig(tls_sni=True),
    "github-production-repository-file-5c1aeb.s3.amazonaws.com": DomainConfig(tls_sni=True),
}
HOSTS_DOMAINS: tuple[str, ...] = (
    "github.com",
    "www.github.com",
    "api.github.com",
    "uploads.github.com",
    "gist.github.com",
    "githubstatus.com",
    "vscode-auth.github.com",
    "alive.github.com",
    "central.github.com",
    "desktop.github.com",
    "github.githubassets.com",
    "collector.github.com",
    "avatars.githubusercontent.com",
    "camo.githubusercontent.com",
    "favicons.githubusercontent.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "media.githubusercontent.com",
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "github-registry-files.githubusercontent.com",
    "pipelines.actions.githubusercontent.com",
    "pkg-containers.githubusercontent.com",
    "copilot-proxy.githubusercontent.com",
    "ghcr.io",
    "npm.pkg.github.com",
    "maven.pkg.github.com",
    "api.githubcopilot.com",
    "github.dev",
    "github-cloud.s3.amazonaws.com",
    "github-production-release-asset-2e65be.s3.amazonaws.com",
    "github-production-user-asset-6210df.s3.amazonaws.com",
    "github-production-repository-file-5c1aeb.s3.amazonaws.com",
)
WILDCARD_DOMAINS: tuple[str, ...] = (
    "*.github.com",
    "*.githubusercontent.com",
    "*.githubassets.com",
    "*.github.io",
    "*.githubapp.com",
    "*.githubcopilot.com",
    "*.app.github.dev",
)
class DomainPattern:
    __slots__ = ("text", "_regex", "key")
    def __init__(self, text: str) -> None:
        self.text = text
        escaped = re.escape(text).replace(r"\*", r"[^\.]*")
        self._regex = re.compile("^" + escaped + "$", re.IGNORECASE)
        segments = text.split(".")
        self.key = (
            len(segments),
            tuple(seg.replace("*", "\uffff") for seg in reversed(segments)),
        )
    def match(self, domain: str) -> bool:
        return self._regex.match(domain) is not None
    def __repr__(self) -> str:
        return f"DomainPattern({self.text!r})"
WILDCARD_PATTERNS: tuple[DomainPattern, ...] = tuple(
    DomainPattern(text) for text in WILDCARD_DOMAINS
)
class DomainSet:
    def __init__(self, configs: dict[str, DomainConfig] | None = None) -> None:
        if configs is None:
            source = dict(DOMAIN_CONFIGS)
            with contextlib.suppress(Exception):
                source.update(domain_overrides())
        else:
            source = configs
        self._items = sorted(
            ((DomainPattern(text), cfg) for text, cfg in source.items()),
            key=lambda item: item[0].key,
        )
        self._cache: dict[str, DomainConfig | None] = {}
    def get(self, domain: str) -> DomainConfig | None:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return None
        if domain in self._cache:
            return self._cache[domain]
        found: DomainConfig | None = None
        for pattern, cfg in self._items:
            if pattern.match(domain):
                found = cfg
                break
        if len(self._cache) > 4096:
            self._cache.clear()
        self._cache[domain] = found
        return found
    def match(self, domain: str) -> bool:
        return self.get(domain) is not None
    def config_or_default(self, domain: str) -> DomainConfig:
        return self.get(domain) or DEFAULT_DOMAIN_CONFIG
    @property
    def patterns(self) -> list[str]:
        return [pattern.text for pattern, _ in self._items]
def can_bind(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if sys.platform != "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
        return True
def pick_port(base: int, used: set[int]) -> int:
    for port in range(base, 65536):
        if port in used:
            continue
        if can_bind(port):
            return port
    raise RuntimeError(f"从 {base} 起找不到可用端口")
BUILTIN_HINTS: dict[str, tuple[str, ...]] = {
    "github.com": (
        "20.205.243.166",
        "20.27.177.113",
        "20.200.245.247",
        "20.233.83.145",
        "20.201.28.151",
        "140.82.112.3",
        "140.82.113.3",
        "140.82.114.3",
        "140.82.121.3",
    ),
    "www.github.com": (
        "20.205.243.166",
        "20.27.177.113",
        "140.82.112.3",
        "140.82.113.3",
    ),
    "api.github.com": (
        "20.205.243.168",
        "20.27.177.116",
        "20.200.245.245",
        "140.82.112.5",
        "140.82.113.5",
        "140.82.114.5",
    ),
    "codeload.github.com": (
        "20.205.243.165",
        "20.27.177.114",
        "140.82.112.9",
        "140.82.113.9",
        "140.82.114.9",
    ),
    "gist.github.com": (
        "20.205.243.166",
        "20.27.177.113",
        "140.82.112.3",
        "140.82.113.3",
    ),
    "github.githubassets.com": (
        "185.199.108.154",
        "185.199.109.154",
        "185.199.110.154",
        "185.199.111.154",
    ),
    "github.io": (
        "185.199.108.153",
        "185.199.109.153",
        "185.199.110.153",
        "185.199.111.153",
    ),
    "release-assets.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
        "2606:50c0:8000::154",
        "2606:50c0:8001::154",
        "2606:50c0:8002::154",
        "2606:50c0:8003::154",
    ),
    "objects.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
        "2606:50c0:8000::154",
        "2606:50c0:8001::154",
        "2606:50c0:8002::154",
        "2606:50c0:8003::154",
    ),
    "raw.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "gist.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "media.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "avatars.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "camo.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "user-images.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "private-user-images.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "github-releases.githubusercontent.com": (
        "185.199.108.154",
        "185.199.109.154",
        "185.199.110.154",
        "185.199.111.154",
    ),
}
HINTS_FILE = HOME_DIR / "domains.json"
_hints_memo: tuple[float, dict] | None = None
def _domains_payload() -> dict:
    global _hints_memo
    try:
        stamp = HINTS_FILE.stat().st_mtime
    except OSError:
        _hints_memo = None
        return {}
    if _hints_memo is not None and _hints_memo[0] == stamp:
        return _hints_memo[1]
    try:
        with open(HINTS_FILE, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    _hints_memo = (stamp, payload)
    return payload
def _as_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "启用", "是")
    return bool(value)
def domain_hints() -> dict[str, tuple[str, ...]]:
    hints: dict[str, tuple[str, ...]] = {}
    for host, raw in _domains_payload().items():
        name = str(host).strip().lower().rstrip(".")
        value = raw.get("ips") or raw.get("ip") if isinstance(raw, dict) else raw
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, (list, tuple)):
            continue
        addresses: list[str] = []
        for item in value:
            try:
                addresses.append(str(ipaddress.ip_address(str(item).strip())))
            except ValueError:
                continue
        if name and addresses:
            hints[name] = tuple(addresses)
    return hints
_BUILTIN_CONFIG_ITEMS: list[tuple[DomainPattern, DomainConfig]] = []
def _builtin_config_for(host: str) -> DomainConfig:
    if not _BUILTIN_CONFIG_ITEMS:
        _BUILTIN_CONFIG_ITEMS.extend(
            sorted(
                ((DomainPattern(text), cfg) for text, cfg in DOMAIN_CONFIGS.items()),
                key=lambda item: item[0].key,
            )
        )
    for pattern, cfg in _BUILTIN_CONFIG_ITEMS:
        if pattern.match(host):
            return cfg
    return DEFAULT_DOMAIN_CONFIG
def domain_overrides() -> dict[str, DomainConfig]:
    overrides: dict[str, DomainConfig] = {}
    policy_keys = {
        "sni",
        "tls_sni",
        "ignore_name_mismatch",
        "status",
        "content_type",
        "content",
        "value",
    }
    for host, raw in _domains_payload().items():
        name = str(host).strip().lower().rstrip(".")
        if not name or not isinstance(raw, dict):
            continue
        if not policy_keys.intersection(raw):
            continue
        base = _builtin_config_for(name)
        if "sni" in raw or "tls_sni" in raw:
            sni = raw.get("sni", raw.get("tls_sni"))
            if isinstance(sni, bool):
                tls_sni, pattern = sni, ""
            elif sni:
                tls_sni, pattern = True, str(sni)
            else:
                tls_sni, pattern = True, ""
        else:
            tls_sni, pattern = base.tls_sni, base.tls_sni_pattern
        if "ignore_name_mismatch" in raw:
            ignore = _as_flag(raw.get("ignore_name_mismatch"))
        else:
            ignore = base.tls_ignore_name_mismatch
        try:
            status = int(raw.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        content = raw.get("content", raw.get("value", ""))
        overrides[name] = DomainConfig(
            tls_sni=tls_sni,
            tls_sni_pattern=pattern,
            tls_ignore_name_mismatch=ignore,
            status=max(0, min(599, status)),
            content_type=str(raw.get("content_type") or ""),
            content_value=str(content or ""),
        )
    return overrides
def hint_ips(host: str) -> tuple[str, ...]:
    host = (host or "").lower().rstrip(".")
    user = domain_hints().get(host, ())
    builtin = BUILTIN_HINTS.get(host, ())
    if not user:
        return builtin
    if not builtin:
        return user
    merged = list(user)
    seen = set(user)
    for ip in builtin:
        if ip not in seen:
            seen.add(ip)
            merged.append(ip)
    return tuple(merged)
