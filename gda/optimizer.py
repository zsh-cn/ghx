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
BANDWIDTH_SAMPLE_RELEASE = (
    "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/"
    "ripgrep-14.1.1-x86_64-pc-windows-msvc.zip"
)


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


def _resolve_doh(host: str) -> list[str]:
    async def _query() -> list[str]:
        client = DnsClient(timeout=3.5)
        try:
            return await asyncio.wait_for(client.resolve(host), timeout=4.5)
        finally:
            client.close()
            await asyncio.sleep(0.05)

    loop_factory = getattr(asyncio, "SelectorEventLoop", asyncio.new_event_loop)
    loop = loop_factory()
    try:
        return list(loop.run_until_complete(asyncio.wait_for(_query(), timeout=4.8)))
    finally:
        with contextlib.suppress(Exception):
            loop.run_until_complete(loop.shutdown_asyncgens())
        loop.close()


class IpSelector:

    def __init__(
        self,
        ttl: float = 120.0,
        refresh_interval: float = 30.0,
        auto_refresh: bool = True,
    ) -> None:
        self.ttl = max(0.05, float(ttl))
        self.refresh_interval = max(0.05, float(refresh_interval))
        self.auto_refresh = bool(auto_refresh)
        self._lock = threading.Lock()
        self._dns_cache: dict[str, tuple[float, list[str]]] = {}
        self._best_cache: dict[str, tuple[float, list[str]]] = {}
        self._bw_cache: dict[tuple[str, str, int], tuple[float, float | None]] = {}
        self._sample_url_cache: tuple[float, str | None] | None = None
        self._tracked_hosts: dict[str, float] = {}
        self._refreshing: set[str] = set()
        self._stop_event = threading.Event()
        self._refresh_thread: threading.Thread | None = None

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
                ips = _resolve_doh(host)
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

    def _bandwidth_probe_url(self, host: str) -> str:
        if host == "github.com":
            return "https://github.com/"
        if host == "raw.githubusercontent.com":
            return f"https://{host}/BurntSushi/ripgrep/master/README.md"
        if host == "codeload.github.com":
            return f"https://{host}/BurntSushi/ripgrep/zip/refs/heads/master"
        if host in ("release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            sample = self._release_sample_url()
            if sample:
                sample_host = (urlsplit(sample).hostname or "").lower()
                if sample_host == host:
                    return sample
        return f"https://{host}/"

    def _release_sample_url(self) -> str | None:
        now = time.monotonic()
        with self._lock:
            hit = self._sample_url_cache
            if hit is not None and now - hit[0] < 240.0:
                return hit[1]
        value: str | None = None
        resp = None
        try:
            resp = transport.request(
                BANDWIDTH_SAMPLE_RELEASE,
                method="GET",
                headers={"Range": "bytes=0-0"},
                timeout=4.0,
                proxy="",
                max_redirects=6,
                deadline=now + 7.0,
            )
            if resp.status in (200, 206) and resp.url:
                value = resp.url
        except Exception:
            value = None
        finally:
            if resp is not None:
                resp.close()
        with self._lock:
            self._sample_url_cache = (now, value)
        return value

    def measure_bandwidth(
        self, host: str, ip: str, port: int = 443, timeout: float = 4.0
    ) -> float | None:
        host = host.lower().rstrip(".")
        key = (host, ip, port)
        now = time.monotonic()
        with self._lock:
            hit = self._bw_cache.get(key)
            if hit is not None and now - hit[0] < 15.0:
                return hit[1]
        value: float | None = None
        resp = None
        started = time.monotonic()
        try:
            url = self._bandwidth_probe_url(host)
            parts = urlsplit(url)
            if (parts.port or (443 if parts.scheme == "https" else 80)) != port:
                return None
            resp = transport.request(
                url,
                method="GET",
                headers={"Range": "bytes=0-524287"},
                timeout=timeout,
                proxy="",
                connect_ip=ip,
                max_redirects=2,
                deadline=started + min(7.0, timeout * 1.6),
            )
            if resp.status in (200, 206):
                body_started = time.monotonic()
                resp.set_read_deadline(body_started + 2.0)
                got = 0
                last_time = body_started
                try:
                    for chunk in resp.iter_chunks(32768):
                        got += len(chunk)
                        last_time = time.monotonic()
                        if got >= 512 * 1024 or last_time >= body_started + 2.0:
                            break
                except Exception:
                    pass
                elapsed = max(0.05, last_time - body_started)
                if got >= 16 * 1024:
                    value = got / elapsed
        except Exception:
            value = None
        finally:
            if resp is not None:
                resp.close()
        with self._lock:
            self._bw_cache[key] = (time.monotonic(), value)
        return value

    def _ensure_refresh_thread(self) -> None:
        if not self.auto_refresh or self._stop_event.is_set():
            return
        with self._lock:
            if self._refresh_thread is not None and self._refresh_thread.is_alive():
                return
            self._refresh_thread = threading.Thread(
                target=self._refresh_loop, name="gda-ip-refresh", daemon=True
            )
            self._refresh_thread.start()

    def _refresh_loop(self) -> None:
        while not self._stop_event.wait(self.refresh_interval):
            now = time.monotonic()
            with self._lock:
                hosts = [
                    host
                    for host, used_at in self._tracked_hosts.items()
                    if now - used_at < 1800.0
                    and (
                        host not in self._best_cache
                        or now - self._best_cache[host][0] >= self.ttl
                    )
                ]
            for host in hosts:
                if self._stop_event.is_set():
                    return
                with contextlib.suppress(Exception):
                    self.rank_ips(host, 4, force_refresh=True)

    def close(self) -> None:
        self._stop_event.set()

    def rank_ips(
        self,
        host: str,
        limit: int = 4,
        port: int = 443,
        *,
        force_refresh: bool = False,
    ) -> list[str]:
        host = host.lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            self._tracked_hosts[host] = now
            hit = self._best_cache.get(host)
            if not force_refresh and hit and now - hit[0] < self.ttl and hit[1]:
                return list(hit[1][:limit])
            if not force_refresh and host in self._refreshing and hit and hit[1]:
                return list(hit[1][:limit])
            self._refreshing.add(host)
        self._ensure_refresh_thread()

        try:
            ips = self.resolve(host, max_age=min(300.0, self.ttl))
            if not ips:
                return []
            hint_index = {ip: idx for idx, ip in enumerate(config.hint_ips(host))}
            lat_map: dict[str, float] = {}
            pool = ThreadPoolExecutor(max_workers=min(16, len(ips)))
            try:
                futures = {pool.submit(self.tcp_latency, ip, port): ip for ip in ips}
                done, _ = wait(futures, timeout=4.0)
                for fut in done:
                    ip = futures[fut]
                    with contextlib.suppress(Exception):
                        lat = fut.result(timeout=0.1)
                        if lat is not None:
                            lat_map[ip] = lat
            finally:
                for fut in futures:
                    fut.cancel()
                pool.shutdown(wait=False)

            reachable = [ip for ip in ips if ip in lat_map]
            reachable.sort(
                key=lambda ip: (
                    lat_map[ip] + (-0.002 * (hint_index[ip] % 4) if ip in hint_index else 0.0),
                    ips.index(ip),
                )
            )
            bw_targets = reachable[:8] if reachable else ips[:8]
            bw_map: dict[str, float] = {}
            if bw_targets:
                bw_pool = ThreadPoolExecutor(max_workers=min(8, len(bw_targets)))
                try:
                    bw_futs = {
                        bw_pool.submit(self.measure_bandwidth, host, ip, port): ip
                        for ip in bw_targets
                    }
                    bw_done, _ = wait(bw_futs, timeout=8.0)
                    for fut in bw_done:
                        ip = bw_futs[fut]
                        with contextlib.suppress(Exception):
                            bps = fut.result(timeout=0.1)
                            if bps is not None and bps > 0:
                                bw_map[ip] = bps
                finally:
                    for fut in bw_futs:
                        fut.cancel()
                    bw_pool.shutdown(wait=False)

            measured = [ip for ip in bw_targets if bw_map.get(ip, 0.0) > 0]
            measured.sort(key=lambda ip: (-bw_map[ip], lat_map.get(ip, 999.0)))
            measured_set = set(measured)
            rest = [ip for ip in reachable if ip not in measured_set]
            ordered: list[str] = []
            seen: set[str] = set()
            for ip in measured + rest + ips:
                if ip not in seen:
                    seen.add(ip)
                    ordered.append(ip)
            best = ordered[: max(limit, 4)]
            with self._lock:
                self._best_cache[host] = (time.monotonic(), best)
            return best[:limit]
        finally:
            with self._lock:
                self._refreshing.discard(host)

    def ip_map_for(self, hosts=DOWNLOAD_HOSTS, limit: int = 3) -> dict[str, str]:
        result: dict[str, str] = {}
        hosts = list(hosts)
        if not hosts:
            return result
        pool = ThreadPoolExecutor(max_workers=min(8, len(hosts)))
        try:
            futures = {pool.submit(self.rank_ips, host, limit): host for host in hosts}
            done, _ = wait(futures, timeout=16.0)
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
            mapping = (
                dict(ip_map)
                if ip_map is not None
                else GLOBAL_IP_SELECTOR.ip_map_for(DOWNLOAD_HOSTS, limit=3)
            )
            initial_host = (urlsplit(url).hostname or "").lower()
            candidates.append(
                Candidate("direct", "GitHub 直连（优选 IP）", url, ip_map=mapping, proxy="")
            )
            extra_ips = (
                GLOBAL_IP_SELECTOR.rank_ips(initial_host, 4)
                if initial_host in DOWNLOAD_HOSTS
                else []
            )
            primary_ip = mapping.get(initial_host)
            alternates = [ip for ip in extra_ips if ip != primary_ip]
            for ip in alternates[:2]:
                candidates.append(
                    Candidate("ip", f"优选 IP {ip}", url, connect_ip=ip, ip_map=mapping, proxy="")
                )
            candidates.append(
                Candidate("direct", "GitHub 直连", url, proxy=None)
            )
        else:
            candidates.append(
                Candidate(
                    "direct",
                    "GitHub 直连" if gh_related else "直连",
                    url,
                    ip_map=dict(ip_map or {}),
                    proxy=None,
                )
            )

    want_mirrors = settings.use_mirrors if include_mirrors is None else include_mirrors
    if gh_related and want_mirrors:
        for mirror in settings.mirrors:
            target = mirror_url(mirror, url)
            label = mirror_label(mirror)
            candidates.append(Candidate("mirror", label, target, proxy=""))
            if effective_proxy:
                candidates.append(
                    Candidate("mirror", f"{label}（代理）", target, proxy=effective_proxy)
                )

    if effective_proxy:
        candidates.append(
            Candidate("proxy", f"代理直连 ({_proxy_short_label(effective_proxy)})", url, proxy=effective_proxy)
        )
    if not candidates:
        candidates.append(Candidate("direct", "GitHub 直连", url))

    unique: list[Candidate] = []
    seen: set[tuple] = set()
    for cand in candidates:
        key = (
            cand.kind,
            cand.label,
            cand.url,
            cand.connect_ip,
            cand.proxy,
            tuple(sorted(cand.ip_map.items())),
        )
        if key not in seen:
            seen.add(key)
            unique.append(cand)
    return unique


def _proxy_short_label(proxy: str) -> str:
    parts = urlsplit(proxy)
    if parts.hostname:
        return f"{parts.hostname}:{parts.port or 80}"
    return proxy[:24]


def _is_html_response(cand: Candidate, content_type: str, url: str) -> bool:
    if "text/html" not in (content_type or "").lower():
        return False
    path = (urlsplit(url).path or "").lower()
    if path.endswith((".html", ".htm")):
        return False
    return cand.kind == "mirror" or parser.is_github_related_url(cand.url)


def probe_candidate(
    cand: Candidate,
    *,
    timeout: float = 8.0,
    probe_bytes: int = 512 * 1024,
    proxy: str | None = None,
    headers: dict[str, str] | None = None,
    total_timeout: float | None = None,
) -> ProbeResult:
    started = time.monotonic()
    budget = total_timeout if total_timeout is not None else max(10.0, timeout + 5.0)
    deadline = started + max(3.0, budget)
    req_headers = {"Range": f"bytes=0-{max(0, probe_bytes - 1)}"}
    if headers:
        req_headers.update(headers)
    use_proxy = cand.proxy if cand.proxy is not None else proxy
    resp = None
    ttfb = 0.0
    try:
        resp = transport.request(
            cand.url,
            method="GET",
            headers=req_headers,
            timeout=timeout,
            proxy=use_proxy,
            connect_ip=cand.connect_ip,
            ip_map=cand.ip_map,
            deadline=deadline,
        )
        headers_time = time.monotonic() - started
        if resp.status not in (200, 206):
            return ProbeResult(
                cand, False, 1e6, headers_time, 0.0, False, error=f"HTTP {resp.status}"
            )

        content_type = str(resp.header("Content-Type") or "")
        if _is_html_response(cand, content_type, resp.url or cand.url):
            return ProbeResult(
                cand, False, 1e6, headers_time, 0.0, False, error="返回网页而非下载文件"
            )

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

        body_started = time.monotonic()
        read_window = max(2.5, min(8.0, timeout * 0.75))
        read_deadline = min(deadline, body_started + read_window)
        resp.set_read_deadline(read_deadline)
        got = 0
        last_chunk_at = body_started
        read_error = ""
        try:
            while time.monotonic() < read_deadline:
                chunk = resp.read1(65536)
                if not chunk:
                    break
                if ttfb <= 0:
                    ttfb = time.monotonic() - started
                got += len(chunk)
                last_chunk_at = time.monotonic()
                if got >= probe_bytes or last_chunk_at >= read_deadline:
                    break
        except Exception as exc:
            read_error = str(exc) or "读取超时"

        if got <= 0 and content_length != 0:
            raise TimeoutError(read_error or "未读取到测速数据")
        elapsed = max(0.05, (last_chunk_at if got else body_started) - body_started)
        bps = got / elapsed if got > 0 else 0.0
        if ttfb <= 0:
            ttfb = headers_time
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
        message = str(exc) or type(exc).__name__ or "测速失败"
        return ProbeResult(cand, False, 1e6, 0.0, 0.0, False, error=message)
    finally:
        if resp is not None:
            resp.close()


class LineOptimizer:

    def __init__(self, ttl: float = 120.0):
        self.ttl = ttl
        self._lock = threading.Lock()
        self._cache: dict[tuple, tuple[float, list[ProbeResult]]] = {}

    def _cache_key(
        self,
        url: str,
        settings: GdaSettings,
        proxy: str | None,
        ip_map: dict[str, str] | None,
    ) -> tuple:
        effective_proxy = proxy if proxy is not None else settings.effective_proxy()
        return (
            url,
            effective_proxy,
            settings.use_direct,
            settings.use_ip_opt,
            settings.use_mirrors,
            tuple(settings.mirrors),
            tuple(sorted((ip_map or {}).items())),
        )

    @staticmethod
    def _select_probe_candidates(cands: list[Candidate], max_probe: int) -> tuple[list[Candidate], list[Candidate]]:
        if len(cands) <= max_probe:
            return list(cands), []
        mirrors = [c for c in cands if c.kind == "mirror"]
        others = [c for c in cands if c.kind != "mirror"]
        reserve_m = min(len(mirrors), max(2, max_probe // 3)) if max_probe >= 3 else max(1, max_probe // 2)
        reserve_o = min(len(others), max_probe - reserve_m)
        chosen = others[:reserve_o] + mirrors[:reserve_m]
        if len(chosen) < max_probe:
            for cand in cands:
                if cand not in chosen:
                    chosen.append(cand)
                    if len(chosen) >= max_probe:
                        break
        probe_set = {id(c) for c in chosen}
        probe_list = [c for c in cands if id(c) in probe_set]
        extra = [c for c in cands if id(c) not in probe_set]
        return probe_list, extra

    def rank(
        self,
        url: str,
        settings: GdaSettings,
        *,
        proxy: str | None = None,
        ip_map: dict[str, str] | None = None,
        force_probe: bool = False,
        max_probe: int = 32,
        cancel_event: threading.Event | None = None,
        headers: dict[str, str] | None = None,
    ) -> list[ProbeResult]:
        settings = settings.clean()
        cache_key = self._cache_key(url, settings, proxy, ip_map)
        if not force_probe:
            with self._lock:
                hit = self._cache.get(cache_key)
                if hit and time.monotonic() - hit[0] < self.ttl:
                    cached_ok = [r for r in hit[1] if r.ok]
                    if cached_ok:
                        return list(hit[1])

        cands = build_candidates(url, settings, proxy=proxy, ip_map=ip_map)
        probe_list, extra = self._select_probe_candidates(cands, max_probe)

        results: list[ProbeResult] = []
        futures = []
        if probe_list:
            effective_proxy = proxy if proxy is not None else settings.effective_proxy()
            probe_timeout = max(2.0, float(settings.probe_timeout))
            probe_budget = max(8.0, probe_timeout * 1.5)
            executor = ThreadPoolExecutor(max_workers=min(16, len(probe_list)))
            try:
                futures = [
                    executor.submit(
                        probe_candidate,
                        cand,
                        timeout=probe_timeout,
                        probe_bytes=settings.probe_bytes_kb * 1024,
                        proxy=effective_proxy,
                        headers=headers,
                        total_timeout=probe_budget,
                    )
                    for cand in probe_list
                ]
                start_wait = time.monotonic()
                deadline = start_wait + min(30.0, probe_budget + 4.0)
                pending = set(futures)
                mirror_futs = {
                    fut for fut, cand in zip(futures, probe_list) if cand.kind == "mirror"
                }
                collected: set = set()
                while pending and time.monotonic() < deadline:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    remaining = max(0.05, deadline - time.monotonic())
                    done, pending = wait(
                        pending, timeout=min(remaining, 0.5), return_when=FIRST_COMPLETED
                    )
                    for fut in done:
                        collected.add(fut)
                        with contextlib.suppress(Exception):
                            results.append(fut.result())
                    ok_count = sum(1 for r in results if r.ok)
                    mirrors_pending = bool(mirror_futs & pending)
                    if (
                        ok_count >= min(2, len(probe_list))
                        and not mirrors_pending
                        and time.monotonic() - start_wait >= 2.5
                    ):
                        break
                for fut in futures:
                    if fut not in collected and fut.done() and not fut.cancelled():
                        with contextlib.suppress(Exception):
                            results.append(fut.result())
            finally:
                for fut in futures:
                    if not fut.done():
                        fut.cancel()
                executor.shutdown(wait=False)

        ok_results = [r for r in results if r.ok]
        bad_results = [r for r in results if not r.ok]
        ok_results.sort(key=lambda r: r.score)
        bad_results.sort(key=lambda r: r.error == "未参与本轮测速（候选数超上限）")
        ranked = ok_results + bad_results
        probed_ids = {id(r.candidate) for r in results}
        for cand in extra:
            ranked.append(
                ProbeResult(cand, False, 1e6, 0.0, 0.0, False, error="未参与本轮测速（候选数超上限）")
            )
        for cand in probe_list:
            if id(cand) not in probed_ids:
                ranked.append(
                    ProbeResult(cand, False, 1e6, 0.0, 0.0, False, error="本轮测速超时未完成")
                )

        if ok_results and not any(
            r.error == "本轮测速超时未完成" for r in ranked if not r.ok
        ):
            with self._lock:
                self._cache[cache_key] = (time.monotonic(), ranked)
                if len(self._cache) > 256:
                    oldest = min(self._cache, key=lambda k: self._cache[k][0])
                    self._cache.pop(oldest, None)
        return ranked

    def invalidate(self, url: str | None = None) -> None:
        with self._lock:
            if url is None:
                self._cache.clear()
            else:
                for key in [key for key in self._cache if key and key[0] == url]:
                    self._cache.pop(key, None)
