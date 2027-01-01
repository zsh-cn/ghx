from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import config
from dnsclient import DnsClient

from . import parser, transport
from .settings import GdaSettings

DOWNLOAD_HOSTS: tuple[str, ...] = (
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
)

REF_BYTES = 20 * 1024 * 1024

@dataclass
class Candidate:
    kind: str
    label: str
    url: str
    connect_ip: str | None = None
    ip_map: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None

@dataclass
class ProbeResult:
    candidate: Candidate
    ok: bool
    score: float
    ttfb: float
    bps: float
    supports_range: bool
    content_length: int | None = None
    filename: str | None = None
    error: str = ""

def is_usable_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return False
    if addr.is_reserved or addr.is_unspecified:
        return False
    return True

class IpSelector:

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._dns_cache: dict[str, tuple[float, list[str]]] = {}
        self._best_cache: dict[str, tuple[float, list[str]]] = {}

    def resolve(self, host: str, max_age: float = 300.0, use_doh: bool = True) -> list[str]:
        host = host.lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            hit = self._dns_cache.get(host)
            if hit and now - hit[0] < (max_age if hit[1] else 20.0):
                return list(hit[1])
        found: dict[str, None] = {}
        for ip in config.hint_ips(host):
            if is_usable_public_ip(ip):
                found[ip] = None
        if use_doh:
            try:
                client = DnsClient(timeout=3.5)
                ips = asyncio.run(asyncio.wait_for(client.resolve(host), timeout=4.5))
                for ip in ips or []:
                    if is_usable_public_ip(ip):
                        found.setdefault(ip, None)
            except Exception:
                pass
        try:
            for info in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM):
                ip = info[4][0]
                if is_usable_public_ip(ip):
                    found.setdefault(ip, None)
        except OSError:
            pass
        ips = list(found)[:24]
        with self._lock:
            self._dns_cache[host] = (now, ips)
        return list(ips)

    @staticmethod
    def tcp_latency(ip: str, port: int = 443, timeout: float = 2.5) -> float | None:
        started = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return time.monotonic() - started
        except OSError:
            return None

    def rank_ips(self, host: str, limit: int = 4, port: int = 443) -> list[str]:
        host = host.lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            hit = self._best_cache.get(host)
            if hit and now - hit[0] < 180.0 and hit[1]:
                return list(hit[1][:limit])
        ips = self.resolve(host)
        if not ips:
            return []
        hints = config.hint_ips(host)
        hint_index = {ip: idx for idx, ip in enumerate(hints)}
        scores: list[tuple[float, str]] = []
        pool = ThreadPoolExecutor(max_workers=min(16, len(ips)))
        try:
            futures = {pool.submit(self.tcp_latency, ip, port): ip for ip in ips}
            done, _ = wait(futures, timeout=4.0)
            for fut in done:
                ip = futures[fut]
                with contextlib.suppress(Exception):
                    lat = fut.result(timeout=0.1)
                    if lat is not None:
                        bonus = -0.002 * (hint_index[ip] % 4) if ip in hint_index else 0.0
                        scores.append((max(0.001, lat + bonus), ip))
        finally:
            for fut in futures:
                fut.cancel()
            pool.shutdown(wait=False)
        scores.sort(key=lambda item: item[0])
        best = [ip for _, ip in scores[: max(limit, 4)]]
        if not best:
            best = ips[: max(limit, 4)]
        with self._lock:
            self._best_cache[host] = (now, best)
        return best[:limit]

    def ip_map_for(self, hosts=DOWNLOAD_HOSTS, limit: int = 3) -> dict[str, str]:
        result: dict[str, str] = {}
        pool = ThreadPoolExecutor(max_workers=min(8, len(tuple(hosts))))
        try:
            futures = {pool.submit(self.rank_ips, host, limit): host for host in hosts}
            done, _ = wait(futures, timeout=12.0)
            for fut in done:
                host = futures[fut]
                with contextlib.suppress(Exception):
                    ips = fut.result(timeout=0.1)
                    if ips:
                        result[host] = ips[0]
        finally:
            for fut in futures:
                fut.cancel()
            pool.shutdown(wait=False)
        return result

GLOBAL_IP_SELECTOR = IpSelector()

def mirror_url(mirror: str, url: str) -> str:
    template = mirror.strip()
    if "{url}" in template:
        return template.replace("{url}", url)
    return template.rstrip("/") + "/" + url

def mirror_label(mirror: str) -> str:
    host = (urlsplit(mirror).hostname or mirror).lower()
    return host[4:] if host.startswith("www.") else host

def build_candidates(
    url: str,
    settings: GdaSettings,
    *,
    proxy: str | None = None,
    ip_map: dict[str, str] | None = None,
    include_mirrors: bool | None = None,
) -> list[Candidate]:
    settings = settings.clean()
    candidates: list[Candidate] = []
    gh_related = parser.is_github_related_url(url)
    effective_proxy = proxy if proxy is not None else settings.effective_proxy()

    if settings.use_direct:
        if gh_related and settings.use_ip_opt:
            mapping = dict(ip_map) if ip_map is not None else {
                host: ips[0]
                for host in DOWNLOAD_HOSTS
                for ips in [GLOBAL_IP_SELECTOR.rank_ips(host, 2)]
                if ips
            }
            candidates.append(
                Candidate("direct", "GitHub 直连（优选 IP）", url, ip_map=mapping, proxy="")
            )
            initial_host = (urlsplit(url).hostname or "").lower()
            extra_ips = GLOBAL_IP_SELECTOR.rank_ips(initial_host, 4) if initial_host in DOWNLOAD_HOSTS else []
            for ip in extra_ips[1:3]:
                candidates.append(
                    Candidate("ip", f"优选 IP {ip}", url, connect_ip=ip, ip_map=mapping, proxy="")
                )
        else:
            candidates.append(Candidate("direct", "GitHub 直连" if gh_related else "直连", url, ip_map=dict(ip_map or {})))

    want_mirrors = settings.use_mirrors if include_mirrors is None else include_mirrors
    if gh_related and want_mirrors:
        for mirror in settings.mirrors:
            candidates.append(
                Candidate("mirror", mirror_label(mirror), mirror_url(mirror, url), proxy="")
            )

    if effective_proxy:
        candidates.append(
            Candidate("proxy", f"代理直连 ({_proxy_short_label(effective_proxy)})", url, proxy=effective_proxy)
        )
    if not candidates:
        candidates.append(Candidate("direct", "GitHub 直连", url))
    return candidates

def _proxy_short_label(proxy: str) -> str:
    parts = urlsplit(proxy)
    if parts.hostname:
        return f"{parts.hostname}:{parts.port or 80}"
    return proxy[:24]

def probe_candidate(
    cand: Candidate,
    *,
    timeout: float = 8.0,
    probe_bytes: int = 512 * 1024,
    proxy: str | None = None,
    headers: dict[str, str] | None = None,
) -> ProbeResult:
    started = time.monotonic()
    req_headers = {"Range": f"bytes=0-{max(0, probe_bytes - 1)}"}
    if headers:
        req_headers.update(headers)
    use_proxy = cand.proxy if cand.proxy is not None else proxy
    resp = None
    try:
        resp = transport.request(
            cand.url,
            method="GET",
            headers=req_headers,
            timeout=timeout,
            proxy=use_proxy,
            connect_ip=cand.connect_ip,
            ip_map=cand.ip_map,
        )
        ttfb = time.monotonic() - started
        if resp.status not in (200, 206):
            return ProbeResult(cand, False, 1e6, ttfb, 0.0, False, error=f"HTTP {resp.status}")

        supports_range = resp.status == 206 or bool(resp.header("Content-Range"))
        content_length = None
        content_range = resp.header("Content-Range")
        if content_range and "/" in content_range:
            tail = content_range.rsplit("/", 1)[1].strip()
            if tail.isdigit():
                content_length = int(tail)
        if content_length is None and resp.content_length is not None:
            content_length = resp.content_length

        cd_filename = parser.content_disposition_filename(resp.header("Content-Disposition"))
        if not cd_filename:
            for rh in reversed(resp.redirect_headers):
                cd_filename = parser.content_disposition_filename(rh.get("content-disposition"))
                if cd_filename:
                    break
        max_time = max(2.5, timeout * 0.75)
        read_deadline = time.monotonic() + max_time
        got = 0
        t_first = time.monotonic()
        for chunk in resp.iter_chunks(65536):
            got += len(chunk)
            now = time.monotonic()
            if got >= probe_bytes or now >= read_deadline:
                break
        elapsed = max(0.03, time.monotonic() - t_first)
        bps = got / elapsed if got > 0 else 0.0
        if got == 0:
            bps = 1024 * 1024 if ttfb < 1.0 else 64 * 1024
        score = ttfb + REF_BYTES / max(bps, 1024.0)
        return ProbeResult(
            cand,
            True,
            score,
            ttfb,
            bps,
            supports_range,
            content_length,
            cd_filename,
        )
    except Exception as exc:
        return ProbeResult(cand, False, 1e6, time.monotonic() - started, 0.0, False, error=str(exc))
    finally:
        if resp is not None:
            resp.close()

class LineOptimizer:

    def __init__(self, ttl: float = 120.0):
        self.ttl = ttl
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, list[ProbeResult]]] = {}

    def rank(
        self,
        url: str,
        settings: GdaSettings,
        *,
        proxy: str | None = None,
        ip_map: dict[str, str] | None = None,
        force_probe: bool = False,
        max_probe: int = 20,
        cancel_event: threading.Event | None = None,
    ) -> list[ProbeResult]:
        cache_key = url
        now = time.monotonic()
        if not force_probe:
            with self._lock:
                hit = self._cache.get(cache_key)
                if hit and now - hit[0] < self.ttl:
                    return [r for r in hit[1] if not cancel_event or not cancel_event.is_set()]

        cands = build_candidates(url, settings, proxy=proxy, ip_map=ip_map)
        if len(cands) > max_probe:
            essential = [c for c in cands if c.kind != "mirror"][:6]
            mirrors = [c for c in cands if c.kind == "mirror"][: max(1, max_probe - len(essential))]
            probe_list = essential + mirrors
            extra = [c for c in cands if c not in probe_list]
        else:
            probe_list = cands
            extra = []

        results: list[ProbeResult] = []
        if probe_list:
            executor = ThreadPoolExecutor(max_workers=min(16, len(probe_list)))
            try:
                futures = [
                    executor.submit(
                        probe_candidate,
                        cand,
                        timeout=settings.probe_timeout,
                        probe_bytes=settings.probe_bytes_kb * 1024,
                        proxy=proxy if proxy is not None else settings.effective_proxy(),
                    )
                    for cand in probe_list
                ]
                start_wait = time.monotonic()
                deadline = start_wait + min(12.0, max(4.0, settings.probe_timeout + 2.0))
                min_ok = min(4, max(1, len(probe_list) // 3))
                fast_ok = min(6, len(probe_list))
                pending = set(futures)
                while pending and time.monotonic() < deadline:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    remaining = max(0.05, deadline - time.monotonic())
                    done, pending = wait(
                        pending, timeout=min(remaining, 0.5), return_when=FIRST_COMPLETED
                    )
                    for fut in done:
                        with contextlib.suppress(Exception):
                            results.append(fut.result())
                    ok_count = sum(1 for r in results if r.ok)
                    elapsed = time.monotonic() - start_wait
                    if ok_count >= fast_ok or (ok_count >= min_ok and elapsed >= 2.0):
                        break
            finally:
                for fut in futures:
                    fut.cancel()
                executor.shutdown(wait=False)

        ok_results = [r for r in results if r.ok]
        bad_results = [r for r in results if not r.ok]
        ok_results.sort(key=lambda r: r.score)
        ranked = ok_results + bad_results
        for cand in extra:
            ranked.append(ProbeResult(cand, False, 1e6, 0.0, 0.0, False, error="未参与本轮测速（保底）"))
        probed_ids = {id(r.candidate) for r in results}
        for cand in probe_list:
            if id(cand) not in probed_ids:
                ranked.append(
                    ProbeResult(cand, False, 1e6, 0.0, 0.0, False, error="本轮测速未返回（保底）")
                )

        with self._lock:
            self._cache[cache_key] = (now, ranked)
            if len(self._cache) > 256:
                oldest = min(self._cache, key=lambda k: self._cache[k][0])
                self._cache.pop(oldest, None)
        return ranked

    def invalidate(self, url: str | None = None) -> None:
        with self._lock:
            if url is None:
                self._cache.clear()
            else:
                self._cache.pop(url, None)
