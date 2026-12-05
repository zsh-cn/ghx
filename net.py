from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.request
import zlib
from urllib.parse import urlsplit
from collections.abc import Callable
from dataclasses import dataclass, field

import config
import tlsfrag
from store import Cache, CacheEntry

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

META_URL = "https://api.github.com/meta"
META_FILE = config.HOME_DIR / "meta.json"
META_TTL = 24 * 3600

_BARE_SUFFIXES = {"githubusercontent.com", "githubassets.com"}

_RUNNER_SUFFIXES = ("actions.githubusercontent.com",)


def _is_runner_host(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in _RUNNER_SUFFIXES)


@dataclass
class MetaInfo:
    domains: list[str] = field(default_factory=list)
    accelerated: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    updated: float = 0.0

    @property
    def known(self) -> bool:
        return bool(self.domains)

    def as_dict(self) -> dict:
        return {
            "updated": self.updated,
            "domains": self.domains,
            "accelerated": self.accelerated,
            "ips": self.ips,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "MetaInfo":
        domains = [str(d) for d in data.get("domains") or []]
        accelerated = data.get("accelerated")
        if accelerated is None:
            accelerated = [d for d in domains if not _is_runner_host(d)]
        return cls(
            domains=domains,
            accelerated=[str(d) for d in accelerated],
            ips=[str(i) for i in data.get("ips") or []],
            updated=float(data.get("updated") or 0.0),
        )


def _walk_domains(node, out: set[str]) -> None:
    if isinstance(node, str):
        host = node.strip().lower()
        if host.startswith("*."):
            host = host[2:]
        if not host or "/" in host or " " in host or ":" in host:
            return
        if host in _BARE_SUFFIXES:
            return
        if config.is_github_host(host):
            out.add(host)
    elif isinstance(node, list):
        for item in node:
            _walk_domains(item, out)
    elif isinstance(node, dict):
        for item in node.values():
            _walk_domains(item, out)


def _collect_official_ips(node, out: set[str], *, skip: tuple[str, ...] = ()) -> None:
    if isinstance(node, str):
        if "/" not in node:
            return
        try:
            net = ipaddress.ip_network(node.strip(), strict=False)
        except ValueError:
            return
        if net.version == 4 and net.prefixlen == 32:
            out.add(str(net.network_address))
    elif isinstance(node, list):
        for item in node:
            _collect_official_ips(item, out, skip=skip)
    elif isinstance(node, dict):
        for key, item in node.items():
            if str(key).lower() in skip:
                continue
            _collect_official_ips(item, out, skip=skip)


def _parse_meta(payload: dict) -> MetaInfo:
    domains: set[str] = set()
    official: set[str] = set()
    _walk_domains(payload.get("domains") or {}, domains)
    # pages 那组地址是给 *.github.io 用的，证书虽然也覆盖 github.com，
    # 但回的是 GitHub Pages 的 404 页面，混进候选就会把人带错地方
    _collect_official_ips(payload, official, skip=("pages",))
    ordered = sorted(domains)
    return MetaInfo(
        domains=ordered,
        accelerated=[d for d in ordered if not _is_runner_host(d)],
        ips=sorted(official),
        updated=time.time(),
    )


_memo: MetaInfo | None = None


def fetch_meta(timeout: float = 10.0) -> MetaInfo:
    req = urllib.request.Request(
        META_URL,
        headers={
            "accept": "application/vnd.github+json",
            "user-agent": f"ghx/{config.VERSION}",
        },
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
    if not isinstance(payload, dict):
        raise ValueError("meta 返回格式异常")
    return _parse_meta(payload)


def load_cached_meta() -> MetaInfo | None:
    try:
        with open(META_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    info = MetaInfo.from_dict(data)
    return info if info.known else None


def save_meta(info: MetaInfo) -> None:
    try:
        META_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{META_FILE}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(info.as_dict(), fh, ensure_ascii=False)
        os.replace(tmp, META_FILE)
    except OSError:
        pass


def current_meta() -> MetaInfo:
    global _memo
    if _memo is None:
        _memo = load_cached_meta() or MetaInfo()
    return _memo


def meta_stale(ttl: float = META_TTL) -> bool:
    info = current_meta()
    return not info.known or (time.time() - info.updated) > ttl


def refresh_meta(timeout: float = 8.0) -> MetaInfo:
    global _memo
    try:
        info = fetch_meta(timeout)
    except Exception:
        _memo = load_cached_meta() or _memo or MetaInfo()
        return _memo
    save_meta(info)
    _memo = info
    return info


def ensure_fresh_meta(timeout: float = 8.0) -> MetaInfo:
    if meta_stale():
        return refresh_meta(timeout)
    return current_meta()


DOH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("doh.pub", "https://doh.pub/dns-query"),
    ("alidns", "https://dns.alidns.com/resolve"),
)

QUERY_TIMEOUT = 6.0
RESOLVE_BUDGET = 8.0
# 有一家先答上来之后，再给其它几家这么久，等不到的就不再陪着等
RESOLVE_GRACE = 0.6


class DnsError(RuntimeError):
    pass


def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except (ipaddress.AddressValueError, ValueError):
        return False
    return bool(addr.is_global) and not addr.is_multicast and not addr.is_link_local


def _doh_query(source: str, endpoint: str, domain: str, timeout: float) -> list[str]:
    url = f"{endpoint}?name={domain}&type=A"
    req = urllib.request.Request(
        url,
        headers={
            "accept": "application/dns-json",
            "user-agent": f"ghx/{config.VERSION} (+local github accelerator)",
        },
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))

    status = payload.get("Status", payload.get("status", 0))
    if status not in (0, None):
        raise DnsError(f"{source} 返回状态码 {status}")

    ips: list[str] = []
    for answer in payload.get("Answer") or payload.get("answer") or []:
        if answer.get("type") == 1:
            data = str(answer.get("data", "")).strip()
            if data:
                ips.append(data)
    return ips


def _system_query(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise DnsError(f"系统解析失败: {exc}") from exc
    return [info[4][0] for info in infos]


async def resolve_dns(domain: str) -> dict[str, list[str]]:
    labelled: list[tuple[str, asyncio.Task]] = []
    for name, endpoint in DOH_ENDPOINTS:
        labelled.append((f"doh:{name}", asyncio.ensure_future(
            asyncio.to_thread(_doh_query, name, endpoint, domain, QUERY_TIMEOUT))))
    labelled.append(("system", asyncio.ensure_future(
        asyncio.to_thread(_system_query, domain))))

    by_task = {task: source for source, task in labelled}
    merged: dict[str, list[str]] = {}

    def absorb(done: set[asyncio.Task]) -> None:
        for task in done:
            source = by_task[task]
            if task.cancelled() or task.exception() is not None:
                continue
            for ip in task.result() or []:
                if not is_public_ipv4(ip):
                    continue
                bucket = merged.setdefault(ip, [])
                if source not in bucket:
                    bucket.append(source)

    # 谁先答上来先用谁：几家都问，但不陪最慢的一家一起等到超时
    pending: set[asyncio.Task] = set(by_task)
    deadline = time.monotonic() + RESOLVE_BUDGET
    while pending and not merged:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        done, pending = await asyncio.wait(
            pending, timeout=left, return_when=asyncio.FIRST_COMPLETED
        )
        absorb(done)
        if not done:
            break

    if pending and merged:
        left = min(RESOLVE_GRACE, deadline - time.monotonic())
        if left > 0:
            done, pending = await asyncio.wait(
                pending, timeout=left, return_when=asyncio.ALL_COMPLETED
            )
            absorb(done)

    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    if not merged:
        raise DnsError(f"所有解析通道均失败: {domain}")
    return merged


PROBE_PORT = 443
_SSL_CTX = ssl.create_default_context()


@dataclass(slots=True)
class ProbeResult:
    ip: str
    ok: bool
    total_ms: float = 0.0
    error: str = ""
    mode: str = "direct"


class ProbeRejected(RuntimeError):
    pass


def _describe(exc: BaseException) -> str:
    if isinstance(exc, asyncio.TimeoutError):
        return "超时"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "证书不匹配（疑似污染）"
    if isinstance(exc, ssl.SSLError):
        return f"TLS 失败: {exc.reason or exc}"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝"
    if isinstance(exc, ConnectionResetError):
        return "连接被重置"
    if isinstance(exc, ProbeRejected):
        return str(exc)
    if isinstance(exc, OSError):
        return f"网络错误: {exc.strerror or exc}"
    return type(exc).__name__


class SniBlocked(RuntimeError):
    pass


_HANDSHAKE_ONLY = ("超时", "连接被重置", "TLS 失败", "对端在 HTTP 层直接断开", "网络错误")

# 这类失败再等一轮超时也不会有别的结果，直接放过这个地址
_HARD_FAILURES = ("超时", "连接被拒绝", "网络错误")


class LatencyTable:
    """地址的建连时延，跨域名共用一份。

    同一个地址在不同域名下没有区别，不必为每个域名重新测一遍；
    刚刚连不上的地址，短时间内也不用反复去试。
    """

    __slots__ = ("_ok", "_bad", "ttl_ok", "ttl_bad")

    def __init__(
        self,
        ttl_ok: float = config.LATENCY_TTL_OK,
        ttl_bad: float = config.LATENCY_TTL_BAD,
    ) -> None:
        self._ok: dict[str, tuple[float, float]] = {}
        self._bad: dict[str, float] = {}
        self.ttl_ok = ttl_ok
        self.ttl_bad = ttl_bad

    def lookup(self, ip: str) -> float | None:
        hit = self._ok.get(ip)
        if hit is None:
            return None
        if time.monotonic() - hit[0] > self.ttl_ok:
            self._ok.pop(ip, None)
            return None
        return hit[1]

    def is_dead(self, ip: str) -> bool:
        stamp = self._bad.get(ip)
        if stamp is None:
            return False
        if time.monotonic() - stamp > self.ttl_bad:
            self._bad.pop(ip, None)
            return False
        return True

    def record(self, ip: str, rtt: float | None) -> None:
        if rtt is None:
            self._ok.pop(ip, None)
            self._bad[ip] = time.monotonic()
        else:
            self._bad.pop(ip, None)
            self._ok[ip] = (time.monotonic(), rtt)

    def clear(self) -> None:
        self._ok.clear()
        self._bad.clear()


_LATENCY = LatencyTable()


async def _tcp_rtt(ip: str, timeout: float) -> float | None:
    started = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, PROBE_PORT), timeout=timeout
        )
    except (asyncio.TimeoutError, OSError):
        return None
    rtt = (time.perf_counter() - started) * 1000.0
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    return rtt


async def _tcp_reachable(ip: str, timeout: float = 3.0) -> bool:
    return await _tcp_rtt(ip, timeout) is not None


async def _tls_ready(
    ip: str, domain: str, timeout: float = config.WARM_TLS_TIMEOUT
) -> bool:
    """只做一次握手，确认这个地址确实在服务该域名，且证书对得上。"""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=ip, port=PROBE_PORT, ssl=_SSL_CTX, server_hostname=domain
            ),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return False
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    return True


_ABUSE_MARKERS = (
    b"you have sent an invalid request",
    b"do not send this request again",
)
_PAGES_MARKERS = (b"there isn't a github pages site here",)
_REJECT_STATUS = frozenset((403, 429, 451))

_PROBE_PATHS: dict[str, str] = {
    "avatars.githubusercontent.com": "/u/1?s=40",
    "raw.githubusercontent.com": "/github/gitignore/main/README.md",
}

# 这几个域名在探测路径上必须返回正常页面，只认 2xx 或跳回 github.com
_HOMEPAGE_STRICT = frozenset(("github.com",))

_UNSERVING_MARKERS = (
    "拒绝无效请求",
    "健康检查",
    "跳转 github.com",
    "GitHub Pages 页面",
    "首页不是正常页面",
)

_REDIRECT_TO_GITHUB_OK = frozenset(("github.com", "www.github.com", "codeload.github.com"))


def _http_status(head: bytes) -> int | None:
    line = (head or b"").split(b"\r\n", 1)[0]
    parts = line.split()
    if len(parts) < 2 or not parts[0].upper().startswith(b"HTTP/"):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def _is_abuse_page(head: bytes, body: bytes) -> bool:
    lowered = ((head or b"") + b"\r\n" + (body or b"")).lower()
    return any(marker in lowered for marker in _ABUSE_MARKERS)


def _is_pages_page(body: bytes) -> bool:
    lowered = (body or b"").lower()
    return any(marker in lowered for marker in _PAGES_MARKERS)


def _decode_chunked(body: bytes) -> bytes:
    out = b""
    rest = body or b""
    while rest:
        line, sep, rest = rest.partition(b"\r\n")
        if not sep:
            break
        try:
            size = int(line.strip(), 16)
        except ValueError:
            return out or body
        if size <= 0:
            break
        out += rest[:size]
        rest = rest[size + 2:]
    return out or body


def _is_health_page(head: bytes, body: bytes) -> bool:
    if b"transfer-encoding: chunked" in (head or b"").lower():
        body = _decode_chunked(body)
    return (body or b"").strip().lower() == b"ok"


async def _read_probe_body(reader: asyncio.StreamReader) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(4096), timeout=0.8)
    except (asyncio.TimeoutError, OSError):
        return b""


async def _response_error(
    reader: asyncio.StreamReader, head: bytes, domain: str = ""
) -> str:
    status = _http_status(head)
    if status is None:
        return "响应不是 HTTP（疑似非目标服务）"
    if status in _REJECT_STATUS or status >= 500:
        return f"HTTP {status}（被拒绝/限流）"
    if 300 <= status < 400 and domain not in _REDIRECT_TO_GITHUB_OK:
        if _redirects_to_github(head):
            return f"HTTP {status}（跳转 github.com，不服务该域名）"
    if 200 <= status < 300:
        if _is_health_page(head, await _read_probe_body(reader)):
            return "HTTP 200（健康检查页，不服务该域名）"
    elif 400 <= status < 500:
        body = await _read_probe_body(reader)
        if _is_abuse_page(head, body):
            return "HTTP 400（GitHub 拒绝无效请求）"
        if _is_pages_page(body):
            return f"HTTP {status}（GitHub Pages 页面，不服务该域名）"
    if domain in _HOMEPAGE_STRICT and not 200 <= status < 300:
        if not (300 <= status < 400 and _redirects_to_github(head)):
            return f"HTTP {status}（{domain} 首页不是正常页面）"
    return ""


def _redirects_to_github(head: bytes) -> bool:
    for line in (head or b"").split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() != b"location":
            continue
        target = value.strip().decode("latin-1", "replace")
        host = (urlsplit(target).hostname or "").lower()
        return host in ("github.com", "www.github.com")
    return False


async def _probe_once(ip: str, domain: str) -> float:
    path = _PROBE_PATHS.get(domain, "/")
    started = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            host=ip,
            port=PROBE_PORT,
            ssl=_SSL_CTX,
            server_hostname=domain,
        ),
        timeout=config.PROBE_TIMEOUT,
    )
    handshake_ms = (time.perf_counter() - started) * 1000.0

    try:
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: ghx-probe\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", "replace")
        writer.write(request)
        await asyncio.wait_for(writer.drain(), timeout=config.PROBE_TIMEOUT)
        try:
            head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=config.PROBE_TIMEOUT
            )
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            raise ConnectionResetError("对端在 HTTP 层直接断开") from exc
        error = await _response_error(reader, head, domain)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass

    if error:
        raise ProbeRejected(error)
    return handshake_ms


async def probe_ip(
    domain: str,
    ip: str,
    *,
    samples: int = config.PROBE_SAMPLES,
) -> ProbeResult:
    best: float | None = None
    last_error = ""

    for _ in range(max(1, samples)):
        try:
            # 一次探测里握手、写请求、读响应各有各的超时，加起来可能拖很久；
            # 从外面再卡一道总时长
            handshake_ms = await asyncio.wait_for(
                _probe_once(ip, domain), timeout=config.PROBE_TIMEOUT
            )
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            last_error = _describe(exc)
            # 连不上就是连不上，再花一整轮超时重试没有意义；
            # 被重置这类失败很快，多试一次也许就通了
            if any(key in last_error for key in _HARD_FAILURES):
                break
            continue
        if best is None or handshake_ms < best:
            best = handshake_ms
        # 已经足够快，不必再采第二个样本
        if best <= config.PROBE_FAST_MS:
            break

    if best is None:
        return ProbeResult(ip=ip, ok=False, error=last_error or "不可达")
    return ProbeResult(ip=ip, ok=True, total_ms=best)


async def probe_domain(
    domain: str,
    ips: list[str],
    *,
    samples: int = config.PROBE_SAMPLES,
) -> list[ProbeResult]:
    limit = asyncio.Semaphore(max(1, config.PROBE_CONCURRENCY))

    async def guarded(ip: str) -> ProbeResult:
        async with limit:
            return await probe_ip(domain, ip, samples=samples)

    results = await asyncio.gather(*(guarded(ip) for ip in ips))
    return sorted(results, key=lambda r: (not r.ok, r.total_ms))


async def probe_shortlist(
    domain: str,
    ips: list[str],
    *,
    samples: int = 1,
    need: int = config.PROBE_ENOUGH,
    good_ms: float = config.PROBE_GOOD_MS,
    budget: float = config.PROBE_BUDGET,
) -> list[ProbeResult]:
    """并发探测，边测边收。

    已经有足够多、足够快的可用地址时就收工，不再陪还在磨蹭的地址等下去；
    到总预算还没凑齐，也一样收手，剩下的留给备用队列。
    """
    limit = asyncio.Semaphore(max(1, config.PROBE_CONCURRENCY))

    async def guarded(ip: str) -> ProbeResult:
        async with limit:
            return await probe_ip(domain, ip, samples=samples)

    tasks = [asyncio.create_task(guarded(ip)) for ip in ips]
    pending: set[asyncio.Task] = set(tasks)
    collected: list[ProbeResult] = []
    deadline = time.monotonic() + budget

    try:
        while pending:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            finished, pending = await asyncio.wait(
                pending, timeout=left, return_when=asyncio.FIRST_COMPLETED
            )
            for task in finished:
                if not task.cancelled() and task.exception() is None:
                    collected.append(task.result())
            good = [r for r in collected if r.ok]
            if len(good) >= need and min(r.total_ms for r in good) <= good_ms:
                break
    finally:
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    return sorted(collected, key=lambda r: (not r.ok, r.total_ms))


async def _probe_frag_once(ip: str, domain: str, mode: str) -> float:
    """用自行切分的握手包连一次，握手成功（证书匹配）即视为该 IP 可用。"""
    obj, incoming, outgoing, hello = tlsfrag.outbound_hello(_SSL_CTX, domain)
    chunks = tlsfrag.plan(hello, mode)

    started = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, PROBE_PORT), timeout=config.PROBE_TIMEOUT
    )
    try:
        await asyncio.wait_for(
            tlsfrag.send_chunks(writer, chunks), timeout=config.PROBE_TIMEOUT
        )
        deadline = started + config.PROBE_TIMEOUT * 3
        while True:
            pending = outgoing.read()
            if pending:
                writer.write(pending)
                await asyncio.wait_for(writer.drain(), timeout=config.PROBE_TIMEOUT)
            try:
                obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                pass
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise asyncio.TimeoutError
            data = await asyncio.wait_for(reader.read(4096), timeout=remaining)
            if not data:
                raise ConnectionResetError("对端在握手阶段断开")
            incoming.write(data)
        return (time.perf_counter() - started) * 1000.0
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)


async def probe_ip_frag(domain: str, ip: str, mode: str) -> ProbeResult:
    try:
        handshake_ms = await _probe_frag_once(ip, domain, mode)
    except asyncio.CancelledError:
        raise
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        return ProbeResult(ip=ip, ok=False, error=_describe(exc), mode=mode)
    return ProbeResult(ip=ip, ok=True, total_ms=handshake_ms, mode=mode)


async def probe_domain_frag(
    domain: str, ips: list[str], mode: str
) -> list[ProbeResult]:
    limit = asyncio.Semaphore(max(1, config.PROBE_CONCURRENCY))

    async def guarded(ip: str) -> ProbeResult:
        async with limit:
            return await probe_ip_frag(domain, ip, mode)

    results = await asyncio.gather(*(guarded(ip) for ip in ips))
    return sorted(results, key=lambda r: (not r.ok, r.total_ms))


CANDIDATE_LIMIT = 8
COLD_WAIT = 2.0
COLD_PATIENCE = 5.0
OFFICIAL_FALLBACK_LIMIT = 32
OFFICIAL_FALLBACK_BATCH = 16
# 兜底地址池是一个个试出来的，试到这么久还没命中就先交还给浏览器
FALLBACK_BUDGET = 5.0

SNI_BLOCK_TTL = 1800.0
SNI_BLOCK_MIN_PROBES = 16
SNI_BLOCK_MIN_NETS = 4
SNI_BLOCK_TCP_SAMPLES = 4
REPROBE_COOLDOWN = 20.0
REFRESH_INTERVAL = 900.0
HANDSHAKE_FAIL_WINDOW = 300.0
HANDSHAKE_FAIL_ESCALATE = 3
HANDSHAKE_FAIL_COOLDOWN = 60.0
FRAG_PREFER_TTL = 1800.0


def _evasion_pool(results: list[ProbeResult]) -> list[str]:
    """握手失败的候选，排除明确「不服务该域名」的（换种发法也解决不了）。"""
    pool: list[str] = []
    for r in results:
        if r.ok or any(k in r.error for k in _UNSERVING_MARKERS):
            continue
        if r.ip not in pool:
            pool.append(r.ip)
    return pool


def _unserving_free(ips: list[str], results: list[ProbeResult]) -> list[str]:
    bad = {
        r.ip
        for r in results
        if not r.ok and any(k in r.error for k in _UNSERVING_MARKERS)
    }
    return [ip for ip in ips if ip not in bad]


def _neighbor_ips(ip: str) -> list[str]:
    """GitHub 的静态资源走 185.199.108~111 这四条边，同尾号可直接互换。

    某一条被挡时，另外三条往往还通，先拿来一起试。
    """
    parts = ip.split(".")
    if len(parts) != 4 or parts[0] != "185" or parts[1] != "199":
        return []
    return [
        f"185.199.{octet}.{parts[3]}"
        for octet in ("108", "109", "110", "111")
        if octet != parts[2]
    ]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class IpResolver:
    def __init__(
        self,
        cache: Cache | None = None,
        *,
        log: Callable[[str], None] | None = None,
        on_mode: Callable[[str, str], None] | None = None,
    ) -> None:
        self.cache = cache or Cache()
        self.ttl = config.CACHE_TTL
        self.log = log or (lambda _msg: None)
        self.on_mode = on_mode or (lambda _host, _mode: None)
        self._inflight: dict[str, asyncio.Task[CacheEntry | None]] = {}
        self._background: set[asyncio.Task] = set()
        self._fallback_ok: dict[str, float] = {}
        self._fallback_seeded = False
        self._reprobe_at: dict[str, float] = {}
        self._hs_hits: dict[str, list[float]] = {}
        self._frag_prefer: dict[str, float] = {}

    def _frag_preferred(self, host: str) -> bool:
        stamp = self._frag_prefer.get(host)
        return stamp is not None and (time.monotonic() - stamp) < FRAG_PREFER_TTL

    def is_flaky(self, host: str) -> bool:
        """这个域名最近是否反复断过，断过就别再一条一条慢慢试了。"""
        host = (host or "").strip().lower().rstrip(".")
        if self._frag_preferred(host):
            return True
        now = time.monotonic()
        return any(now - t < HANDSHAKE_FAIL_WINDOW for t in self._hs_hits.get(host, []))

    def note_good(self, host: str, ip: str) -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host or not ip or _is_ip_literal(host):
            return
        self.cache.promote(host, ip)

    def mode_for(self, host: str) -> str:
        host = (host or "").strip().lower().rstrip(".")
        if not config.is_github_host(host):
            return "direct"
        forced = config.hint_mode(host)
        if forced:
            return forced
        entry = self.cache.fresh(host, self.ttl)
        return (entry.mode if entry else "") or "direct"

    def handshake_failure(self, host: str, ip: str = "") -> None:
        """隧道刚建立就在握手阶段被中断：累计几次后改走分片。"""
        host = (host or "").strip().lower().rstrip(".")
        if not host or _is_ip_literal(host) or not config.is_github_host(host):
            return

        now = time.monotonic()
        hits = [t for t in self._hs_hits.get(host, []) if now - t < HANDSHAKE_FAIL_WINDOW]
        hits.append(now)
        self._hs_hits[host] = hits

        if len(hits) >= HANDSHAKE_FAIL_ESCALATE:
            self._hs_hits.pop(host, None)
            self._frag_prefer[host] = now
            if now - self._reprobe_at.get(host, 0.0) < HANDSHAKE_FAIL_COOLDOWN:
                return
            self._reprobe_at[host] = now
            entry = self.cache.get(host)
            if entry is not None and entry.mode == "direct":
                self.cache.set_mode(host, config.EVASION_MODES[0])
                self.on_mode(host, config.EVASION_MODES[0])
                self.log(f"{host} 连接反复卡在握手阶段，改为分片发送")
            self._spawn(self._refresh_quietly(host))
            return

        if len(hits) >= 2:
            self.report_failure(host, ip)

    def report_failure(self, host: str, ip: str = "") -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host or _is_ip_literal(host) or not config.is_github_host(host):
            return
        if ip:
            self.cache.evict_ip(host, ip)

        now = time.monotonic()
        if now - self._reprobe_at.get(host, 0.0) < REPROBE_COOLDOWN:
            return
        self._reprobe_at[host] = now
        self.log(f"{host} 的 IP 失效，重新优选")
        self._spawn(self._refresh_quietly(host))

    async def ensure(
        self,
        host: str,
        *,
        samples: int | None = None,
        force: bool = False,
    ) -> CacheEntry | None:
        if not force:
            entry = self.cache.fresh(host, self.ttl)
            if entry:
                return entry
        # 优选的活由自己的任务跑，等待方中途放弃（比如预热到点）不影响它继续做
        return await asyncio.shield(self._join_refresh(host, samples=samples))

    async def warm(self, host: str) -> CacheEntry | None:
        """启动预热：缓存还新鲜就沿用，只花一次握手确认地址仍然可用。

        每次启动都重新解析、重新探测全部候选没有必要；域名与地址的对应
        关系保留一段时间，过期或失效了才重新挑。
        """
        entry = self.cache.fresh(host, self.ttl)
        if entry is not None:
            if entry.mode != "direct" or await _tls_ready(entry.ip, host):
                return entry
            self.log(f"{host} 缓存的 {entry.ip} 已不可用，重新优选")
        return await asyncio.shield(self._join_refresh(host, samples=1))

    async def candidates(self, host: str) -> list[str]:
        host = host.strip().lower().rstrip(".")
        if not host:
            return []
        if _is_ip_literal(host):
            return [host]
        if not config.is_github_host(host):
            ip = await self._system_resolve(host)
            return [ip] if ip else []

        entry = self.cache.fresh(host, self.ttl)
        if entry is None:
            entry = await self._cold_candidates(host)
        if entry is None:
            ip = await self._system_resolve(host)
            return [ip] if ip else []

        ordered = [entry.ip] + [ip for ip in entry.candidates if ip != entry.ip]
        return ordered[:CANDIDATE_LIMIT]

    async def _cold_candidates(self, host: str) -> CacheEntry | None:
        """还没有优选结果时怎么办。

        一条连接不该为了等优选干站十几秒：先等一小会儿，选不出来就先用
        手头能用的（哪怕是旧记录）；要是连旧记录都没有，再耐心等一会儿，
        空手回去对谁都没好处。
        """
        task = self._join_refresh(host)
        try:
            return await asyncio.wait_for(asyncio.shield(task), timeout=COLD_WAIT)
        except asyncio.TimeoutError:
            pass
        except Exception:
            return self.cache.get(host)

        entry = self.cache.get(host)
        if entry is not None:
            return entry
        try:
            return await asyncio.wait_for(
                asyncio.shield(task), timeout=COLD_PATIENCE
            )
        except Exception:
            return None

    def start_auto_refresh(self) -> None:
        async def runner() -> None:
            while True:
                await asyncio.sleep(REFRESH_INTERVAL)
                now = time.time()
                stale = [
                    entry.domain
                    for entry in self.cache.snapshot().values()
                    if now - entry.updated > self.ttl * 0.75
                ]
                if not stale:
                    continue
                gate = asyncio.Semaphore(4)

                async def renew(host: str) -> None:
                    async with gate:
                        try:
                            await self._join_refresh(host)
                        except Exception as exc:
                            self.log(f"续期失败 {host}: {exc}")

                await asyncio.gather(*(renew(host) for host in stale))
                self.cache.save(force=True)

        self._spawn(runner())

    def shutdown(self) -> None:
        tasks = list(self._background) + [t for t in self._inflight.values() if not t.done()]
        for task in tasks:
            task.cancel()
        self._background.clear()
        self._inflight.clear()

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    async def _refresh_quietly(self, host: str) -> None:
        try:
            await self._join_refresh(host, samples=1)
        except SniBlocked as exc:
            self.log(str(exc))
        except Exception as exc:
            self.log(f"{host} 重新优选失败: {exc}")

    def _join_refresh(self, host: str, *, samples: int | None = None) -> asyncio.Task[CacheEntry | None]:
        task = self._inflight.get(host)
        if task and not task.done():
            return task

        task = asyncio.create_task(self._refresh(host, samples=samples))
        self._inflight[host] = task

        def _cleanup(done: asyncio.Task) -> None:
            if self._inflight.get(host) is done:
                self._inflight.pop(host, None)

        task.add_done_callback(_cleanup)
        return task

    def _fallback_ips(self, host: str, *, exclude: set[str]) -> list[str]:
        info = current_meta()
        pool = [ip for ip in info.ips if ip not in exclude and is_public_ipv4(ip)]
        if not pool:
            return []

        self._seed_fallback_ok(set(info.ips))
        allowed = set(pool)
        known = sorted(
            (ip for ip in self._fallback_ok if ip in allowed),
            key=lambda ip: -self._fallback_ok[ip],
        )
        rest = [ip for ip in pool if ip not in self._fallback_ok]
        if rest:
            offset = zlib.crc32(host.encode("utf-8")) % len(rest)
            rest = rest[offset:] + rest[:offset]
        return known + rest

    def _seed_fallback_ok(self, official: set[str]) -> None:
        if self._fallback_seeded:
            return
        self._fallback_seeded = True
        for entry in sorted(
            self.cache.snapshot().values(), key=lambda e: e.updated, reverse=True
        ):
            for ip in (entry.ip, *entry.candidates):
                if ip in official and ip not in self._fallback_ok:
                    self._fallback_ok[ip] = entry.updated

    def _looks_like_sni_block(self, results: list[ProbeResult]) -> bool:
        if len(results) < SNI_BLOCK_MIN_PROBES or any(r.ok for r in results):
            return False

        nets: set[str] = set()
        for r in results:
            if not any(key in r.error for key in _HANDSHAKE_ONLY):
                return False
            nets.add(r.ip.rsplit(".", 2)[0])
        if len(nets) < SNI_BLOCK_MIN_NETS:
            return False

        return True

    async def _tcp_any(self, ips: list[str]) -> bool:
        sample = [ip for ip in dict.fromkeys(ips)][:SNI_BLOCK_TCP_SAMPLES]
        if not sample:
            return False
        checks = await asyncio.gather(*(_tcp_reachable(ip, 2.0) for ip in sample))
        return any(checks)

    async def _try_evasion(
        self,
        host: str,
        ips: list[str],
        modes: tuple[str, ...] = config.EVASION_MODES,
    ) -> list[ProbeResult]:
        pool = [ip for ip in dict.fromkeys(ips)][:config.FRAG_PROBE_LIMIT]
        if not pool:
            return []
        for mode in modes:
            hits = [r for r in await probe_domain_frag(host, pool, mode) if r.ok]
            if hits:
                self.log(
                    f"{host} 常规握手被中断，改用 {mode} 分片后可用（{hits[0].ip}）"
                )
                return hits
        return []

    async def _rank(self, ips: list[str]) -> list[str]:
        """按时延给候选排队。

        测过的地址直接沿用结果，没测过的当场建一次连接量一量；连不上的
        排到最后，但仍留在队列里——建连失败有时只是这一下不通，稍后还要试。
        """
        measured: dict[str, float] = {}
        pending: list[str] = []
        for ip in dict.fromkeys(ips):
            if not ip:
                continue
            rtt = _LATENCY.lookup(ip)
            if rtt is not None:
                measured[ip] = rtt
            elif not _LATENCY.is_dead(ip):
                pending.append(ip)

        if pending:
            limit = asyncio.Semaphore(max(1, config.PROBE_CONCURRENCY))

            async def measure(ip: str) -> tuple[str, float | None]:
                async with limit:
                    return ip, await _tcp_rtt(ip, config.TCP_PROBE_TIMEOUT)

            for ip, rtt in await asyncio.gather(*(measure(ip) for ip in pending)):
                _LATENCY.record(ip, rtt)
                if rtt is not None:
                    measured[ip] = rtt

        alive = sorted(measured, key=lambda ip: measured[ip])
        return alive + [ip for ip in dict.fromkeys(ips) if ip and ip not in measured]

    async def _probe_fallback(
        self,
        host: str,
        results: list[ProbeResult],
    ) -> list[ProbeResult]:
        fallback = self._fallback_ips(host, exclude={r.ip for r in results})
        if not fallback:
            return []

        self.log(
            f"{host} DNS 候选全部不可用，改用官方 /32 兜底（候选 {len(fallback)} 个）"
        )
        cap = min(OFFICIAL_FALLBACK_LIMIT, len(fallback))
        start = 0
        now = time.time()
        deadline = time.monotonic() + FALLBACK_BUDGET
        while start < cap:
            chunk = fallback[start:start + OFFICIAL_FALLBACK_BATCH]
            extra = await probe_shortlist(
                host, chunk, samples=1, need=1, budget=config.PROBE_BUDGET
            )
            results.extend(extra)

            hit = [r for r in extra if r.ok]
            if hit:
                for r in hit:
                    self._fallback_ok[r.ip] = now
                return hit

            if time.monotonic() > deadline:
                self.log(
                    f"{host} 兜底地址池试了 {start + len(chunk)} 个仍未命中，先交还给浏览器"
                )
                break

            if self._looks_like_sni_block(results):
                pool = _evasion_pool(results)
                if pool and await self._tcp_any(pool):
                    hits = await self._try_evasion(host, pool)
                    if hits:
                        return hits
                    self.cache.mark_blocked(host)
                    self.log(
                        f"{host} 疑似 SNI 阻断（TCP 可达、TLS 全被重置），"
                        f"分片无效，{SNI_BLOCK_TTL / 60:.0f} 分钟内跳过"
                    )
                    raise SniBlocked(
                        f"{host} 疑似 SNI 阻断（TCP 可达、TLS 全被重置），跳过"
                    )

            start += OFFICIAL_FALLBACK_BATCH
        return []

    async def _refresh(self, host: str, *, samples: int | None = None) -> CacheEntry | None:
        if self.cache.blocked(host, SNI_BLOCK_TTL):
            raise SniBlocked(
                f"{host} 已判定为 SNI 阻断，{SNI_BLOCK_TTL / 60:.0f} 分钟内跳过"
            )

        started = time.perf_counter()
        dns_failure = ""
        try:
            mapping = await resolve_dns(host)
        except DnsError as exc:
            dns_failure = str(exc)
            self.log(f"{host} 解析失败（{dns_failure}），转向官方 /32 兜底")
            mapping = {}
        ips = list(mapping)
        for ip in list(ips):
            for neighbor in _neighbor_ips(ip):
                if neighbor not in ips:
                    ips.append(neighbor)
        for ip in reversed(config.hint_ips(host)):
            if ip in ips:
                ips.remove(ip)
            ips.insert(0, ip)
        for ip in config.STATIC_FALLBACK_IPS.get(host, ()):
            if ip not in ips:
                ips.append(ip)
        sample_count = samples or config.PROBE_SAMPLES

        # 先按 TCP 时延排队，只把最靠前的几个拿去做完整的握手与内容校验；
        # 后面的留作备用，前几个都不行时再补一批
        ranked = await self._rank(ips)
        shortlist = ranked[:config.PROBE_SHORTLIST]
        # 一个都建不起连接时，握手再怎么试也没用，直接去官方地址池找
        connected = any(_LATENCY.lookup(ip) is not None for ip in shortlist)

        forced = config.hint_mode(host)
        results: list[ProbeResult] = []
        alive: list[ProbeResult] = []
        if forced and forced != "direct":
            alive = await self._try_evasion(host, ranked, modes=(forced,))
            results.extend(alive)

        if not alive and shortlist and connected:
            batch = await probe_shortlist(host, shortlist, samples=sample_count)
            results.extend(batch)
            alive = [r for r in batch if r.ok]

        rest = ranked[config.PROBE_SHORTLIST:]
        if not alive and connected:
            # 第一批没结果，可能只是慢了一拍：放宽到完整超时再试一遍，
            # 顺带把后面的备用地址一起带上
            batch = await probe_domain(
                host, ranked[:config.PROBE_BACKFILL], samples=sample_count
            )
            results.extend(batch)
            alive = [r for r in batch if r.ok]
            if alive:
                self.log(f"{host} 候选响应偏慢，放宽等待后选到 {alive[0].ip}")

        blocked = sum(
            1
            for r in results
            if not r.ok and any(k in r.error for k in _UNSERVING_MARKERS)
        )
        if blocked:
            self.log(f"{host} 排除 {blocked} 个不服务该域名的 IP（拒绝页/健康检查/跳 github.com）")

        if ranked and self._frag_preferred(host):
            hits = await self._try_evasion(host, _unserving_free(ranked, results))
            if hits:
                alive = hits
                results.extend(hits)

        if not alive and results:
            pool = _evasion_pool(results)
            if pool and await self._tcp_any(pool):
                alive = await self._try_evasion(host, pool)

        if not alive:
            alive = await self._probe_fallback(host, results)
        probed = len(results)

        if not alive:
            reasons: dict[str, int] = {}
            for result in results:
                reason = result.error or "不可达"
                reasons[reason] = reasons.get(reason, 0) + 1
            detail = "、".join(
                f"{reason}×{count}" if count > 1 else reason
                for reason, count in reasons.items()
            )
            raise RuntimeError(
                f"DNS 解析失败且兜底地址池为空（{dns_failure}）"
                if not results and dns_failure
                else f"所有候选 IP 均不可用（{detail or dns_failure or '没有候选'}）"
            )

        self.cache.clear_blocked(host)

        best = alive[0]
        previous = self.cache.get(host)
        prev_mode = previous.mode if previous else ""
        ordered = [r.ip for r in alive] + [
            r.ip
            for r in results
            if not r.ok and not any(k in r.error for k in _UNSERVING_MARKERS)
        ]
        # 还没精测但建连通了的地址，按快慢排在后面备用
        for ip in rest:
            if ip not in ordered:
                ordered.append(ip)
        entry = self.cache.put(host, best.ip, best.total_ms, ordered, mode=best.mode)
        self.cache.save(force=True)
        if entry.mode != prev_mode:
            self.on_mode(host, entry.mode)
        note = "" if best.mode == "direct" else f", 分片 {best.mode}"
        self.log(
            f"优选 {host} -> {best.ip} ({best.total_ms:.0f} ms, "
            f"{len(alive)}/{probed} 可用, {time.perf_counter() - started:.1f}s{note})"
        )
        return entry

    async def _system_resolve(self, host: str) -> str | None:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
        except OSError:
            return None
        for info in infos:
            ip = info[4][0]
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            # 本机地址多半是 hosts 里留的旧记录，连过去只会落到自己身上
            if addr.is_loopback or addr.is_unspecified:
                continue
            return ip
        return None


def all_domains() -> list[str]:
    seen: dict[str, None] = {d: None for d in config.builtin_domains()}
    try:
        for domain in current_meta().accelerated:
            seen.setdefault(domain, None)
    except Exception:
        pass
    return list(seen)


def split_domains() -> tuple[list[str], list[str]]:
    core: list[str] = []
    rest: list[str] = []
    for domain in all_domains():
        (core if config.is_core_domain(domain) else rest).append(domain)
    return core, rest
