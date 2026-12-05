from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path

VERSION = "1.3.0"


def _state_home() -> Path:
    override = os.environ.get("GHX_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return Path.home() / ".ghx"


HOME_DIR = _state_home()
CACHE_FILE = HOME_DIR / "cache.json"
USAGE_FILE = HOME_DIR / "usage.json"

CACHE_TTL = 6 * 3600
PROBE_TIMEOUT = 4.0
PROBE_SAMPLES = 2
PROBE_CONCURRENCY = 64
DEFAULT_PORT = 7801
MAX_HEADER = 64 * 1024

# 先用 TCP 建连粗筛一遍，只把最靠前的几个拿去做完整的握手与内容校验。
# 连不上的地址不必再花一整轮超时去确认，测出来的时延也供其它域名复用。
PROBE_SHORTLIST = 6
PROBE_BACKFILL = 12
TCP_PROBE_TIMEOUT = 1.2
PROBE_FAST_MS = 120.0
PROBE_GOOD_MS = 400.0
PROBE_ENOUGH = 1
PROBE_BUDGET = 2.5
LATENCY_TTL_OK = 300.0
LATENCY_TTL_BAD = 60.0

# 启动预热时，缓存里的地址只做一次握手确认，不必重新优选
WARM_TLS_TIMEOUT = 2.0

# 握手套件拆分：按服务名整段匹配的拦截在看到完整域名之前就会放行
EVASION_MODES = ("split", "deep", "multi")
FRAG_DELAY_MS = (8, 22)
FRAG_PROBE_LIMIT = 6
FRAG_HELLO_LIMIT = 32 * 1024

DOMAIN_GROUPS: dict[str, list[str]] = {
    "网页": [
        "github.com",
        "gist.github.com",
        "api.github.com",
    ],
    "静态资源": [
        "github.githubassets.com",
        "collector.github.com",
        "avatars.githubusercontent.com",
        "camo.githubusercontent.com",
        "favicons.githubusercontent.com",
    ],
    "下载": [
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "media.githubusercontent.com",
        "user-images.githubusercontent.com",
        "private-user-images.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    ],
}

# 少数网络会把解析出来的地址整段挡掉，这几条 GitHub 自己的老地址
# 常常还能通，只作为额外候选，最终仍要经过试用与内容校验
STATIC_FALLBACK_IPS: dict[str, tuple[str, ...]] = {
    "github.com": (
        "140.82.112.3",
        "140.82.112.4",
        "140.82.113.3",
        "140.82.114.3",
        "140.82.121.3",
    ),
    "api.github.com": (
        "140.82.112.6",
        "140.82.113.6",
        "140.82.114.6",
    ),
}

GITHUB_SUFFIXES = (
    ".github.com",
    ".githubusercontent.com",
    ".githubassets.com",
    ".github.io",
    ".github.dev",
    ".ghcr.io",
    ".githubapp.com",
    ".githubcopilot.com",
)

CORE_DOMAINS: tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "github.githubassets.com",
    "avatars.githubusercontent.com",
    "camo.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "user-images.githubusercontent.com",
    "release-assets.githubusercontent.com",
)

_CORE_SET = frozenset(CORE_DOMAINS)


def is_core_domain(host: str) -> bool:
    return (host or "").lower().strip(".") in _CORE_SET


_ROOT_HOSTS = frozenset(
    ("github.com", "githubusercontent.com", "githubassets.com", "github.io",
     "ghcr.io", "github.dev", "githubapp.com", "githubcopilot.com")
)


def builtin_domains() -> list[str]:
    seen: dict[str, None] = {}
    for domains in DOMAIN_GROUPS.values():
        for d in domains:
            seen.setdefault(d, None)
    return list(seen)


def core_domains() -> list[str]:
    return [d for d in builtin_domains() if d in _CORE_SET]


def is_github_host(host: str) -> bool:
    host = (host or "").lower().strip(".")
    if host in _ROOT_HOSTS:
        return True
    return host.endswith(GITHUB_SUFFIXES)


# 域名查询不可靠的网络里，可以自己指定地址：
# {"github.com": {"ips": ["140.82.112.3"]}, "raw.githubusercontent.com": {"mode": "multi"}}
HINTS_FILE = HOME_DIR / "domains.json"


@dataclass(slots=True)
class DomainHint:
    ips: tuple[str, ...] = ()
    mode: str = ""


def _parse_hint(raw: object) -> DomainHint | None:
    ips: list[str] = []
    mode = ""
    if isinstance(raw, str):
        ips = [raw]
    elif isinstance(raw, list):
        ips = [str(item) for item in raw]
    elif isinstance(raw, dict):
        value = raw.get("ips") or raw.get("ip") or ()
        if isinstance(value, str):
            ips = [value]
        elif isinstance(value, (list, tuple)):
            ips = [str(item) for item in value]
        mode = str(raw.get("mode") or "").strip().lower()

    clean: list[str] = []
    for ip in ips:
        try:
            clean.append(str(ipaddress.ip_address(ip.strip())))
        except ValueError:
            continue
    if mode and mode not in ("direct", *EVASION_MODES):
        mode = ""
    if not clean and not mode:
        return None
    return DomainHint(ips=tuple(clean), mode=mode)


_hints_memo: tuple[float, dict[str, DomainHint]] | None = None


def domain_hints() -> dict[str, DomainHint]:
    global _hints_memo
    try:
        stamp = HINTS_FILE.stat().st_mtime
    except OSError:
        _hints_memo = None
        return {}
    if _hints_memo is not None and _hints_memo[0] == stamp:
        return _hints_memo[1]

    hints: dict[str, DomainHint] = {}
    try:
        with open(HINTS_FILE, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, json.JSONDecodeError):
        payload = {}
    if isinstance(payload, dict):
        for host, raw in payload.items():
            name = str(host).strip().lower().strip(".")
            hint = _parse_hint(raw)
            if name and hint is not None:
                hints[name] = hint
    _hints_memo = (stamp, hints)
    return hints


def hint_ips(host: str) -> tuple[str, ...]:
    return domain_hints().get((host or "").lower().strip("."), DomainHint()).ips


def hint_mode(host: str) -> str:
    return domain_hints().get((host or "").lower().strip("."), DomainHint()).mode
