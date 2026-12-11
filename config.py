from __future__ import annotations
import ipaddress
import json
import os
import re
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
VERSION = "2.0.0"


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
PAC_PATH = "/proxy.pac"
MAX_HEADER = 64 * 1024
BUF_SIZE = 64 * 1024
CLIENT_IDLE_TIMEOUT = 120.0
HEAD_TIMEOUT = 30.0
CONNECT_TIMEOUT = 10.0
SPEED_CONNECT_TIMEOUT = 5.0
DNS_RESOLVE_TIMEOUT = 4.0
TLS_HANDSHAKE_TIMEOUT = 10.0
MAX_IP_COUNT = 3
MAX_CANDIDATES = 8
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
MEASURE_CONCURRENCY = 6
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


@dataclass(frozen=True, slots=True)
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

    def sni_for(self, domain: str, address: str = "") -> str | None:
        if not self.tls_sni:
            return None
        pattern = self.tls_sni_pattern or "@domain"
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
    "*.github.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.github.io": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubapp.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubassets.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.githubusercontent.com": DomainConfig(tls_ignore_name_mismatch=True),
    "*.nuget.org": DomainConfig(tls_sni=True),
    "*.maven.org": DomainConfig(tls_sni=True),
}
HOSTS_DOMAINS: tuple[str, ...] = (
    "github.com",
    "www.github.com",
    "api.github.com",
    "gist.github.com",
    "githubstatus.com",
    "vscode-auth.github.com",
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
)
WILDCARD_DOMAINS: tuple[str, ...] = (
    "*.github.com",
    "*.githubusercontent.com",
    "*.githubassets.com",
    "*.github.io",
    "*.githubapp.com",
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


class DomainSet:

    def __init__(self, configs: dict[str, DomainConfig] | None = None) -> None:
        source = DOMAIN_CONFIGS if configs is None else configs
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
    "release-assets.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
    ),
    "objects.githubusercontent.com": (
        "185.199.108.133",
        "185.199.109.133",
        "185.199.110.133",
        "185.199.111.133",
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
_hints_memo: tuple[float, dict[str, tuple[str, ...]]] | None = None


def domain_hints() -> dict[str, tuple[str, ...]]:
    global _hints_memo
    try:
        stamp = HINTS_FILE.stat().st_mtime
    except OSError:
        _hints_memo = None
        return {}
    if _hints_memo is not None and _hints_memo[0] == stamp:
        return _hints_memo[1]
    hints: dict[str, tuple[str, ...]] = {}
    try:
        with open(HINTS_FILE, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        payload = {}
    if isinstance(payload, dict):
        for host, raw in payload.items():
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
    _hints_memo = (stamp, hints)
    return hints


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
