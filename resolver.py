from __future__ import annotations
import asyncio
import contextlib
import ipaddress
import json
import random
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit
import certs as certmod
import config
from dnsclient import DnsClient
from store import Endpoints
from tlsio import TlsStream
COLD_TIMEOUT = 12.0
HYSTERESIS = 1.3
FAILURE_PENALTY = 120.0
TCP_TO_TLS_FACTOR = 2.0
TCP_TO_TLS_EXTRA = 40.0
BANDWIDTH_SAMPLE_FAIL_TTL = 60.0
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
@dataclass
class _IpHealth:
    fails: int = 0
    cooldown: float = 0.0
    latency: float = 0.0
    ok: int = 0
class DomainResolver:
    def __init__(
        self,
        endpoints: Endpoints | None = None,
        *,
        domain_set: config.DomainSet | None = None,
        log: Callable[..., None] | None = None,
        tls_context: ssl.SSLContext | None = None,
        port_map: dict[str, int] | None = None,
    ) -> None:
        self.endpoints = endpoints or Endpoints()
        self.domain_set = domain_set or config.DomainSet()
        self.log = log or (lambda _msg, **_kw: None)
        self.dns = DnsClient()
        self._tls_ctx = tls_context
        self.port_map = dict(port_map or {})
        self._port_wildcards: list[tuple[config.DomainPattern, int]] = [
            (config.DomainPattern(pattern), port)
            for pattern, port in self.port_map.items()
            if "*" in pattern
        ]
        self._ipv6_ok: bool | None = None
        self._ipv6_checked = 0.0
        self._addresses: dict[str, list[str]] = {}
        self._domain_address: dict[tuple[str, str], float] = {}
        self._elapsed: dict[tuple[str, int], tuple[float | None, float]] = {}
        self._tls_elapsed: dict[tuple[str, str, int], tuple[float | None, float]] = {}
        self._bw_mbps: dict[tuple[str, str, int], tuple[float | None, float]] = {}
        self._bw_sample: dict[str, tuple[str | None, float]] = {}
        self._sni_ok: dict[tuple[str, str], str | None] = {}
        self._health: dict[tuple[str, str], _IpHealth] = {}
        self._best: dict[str, str] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._closing = False
        self._refresh_task: asyncio.Task | None = None
    def addresses(self, host: str) -> list[str]:
        return list(self._addresses.get((host or "").lower().rstrip("."), ()))
    def best_ips(self, host: str, count: int = 2) -> list[str]:
        host = (host or "").strip().lower().rstrip(".")
        order = self._addresses.get(host) or []
        now = time.monotonic()
        picked: list[str] = []
        for ip in order:
            health = self._health.get((host, ip))
            if health is not None and health.cooldown > now:
                continue
            picked.append(ip)
            if len(picked) >= max(1, count):
                break
        return picked
    def invalidate(self, host: str) -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return
        self._addresses.pop(host, None)
        self._best.pop(host, None)
        for key in [k for k in self._domain_address if k[0] == host]:
            self._domain_address.pop(key, None)
        self.dns.invalidate(host)
    def port_for(self, host: str, default: int = 443) -> int:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return default
        direct = self.port_map.get(host)
        if direct:
            return direct
        for pattern, port in self._port_wildcards:
            if pattern.match(host):
                return port
        return default
    async def ipv6_enabled(self) -> bool:
        mode = str(config.IPV6 or "auto").strip().lower()
        if mode in ("off", "false", "no", "0", "disable", "禁用"):
            return False
        if mode in ("on", "true", "yes", "1", "enable", "启用"):
            return True
        now = time.monotonic()
        if self._ipv6_ok is not None and now - self._ipv6_checked < 600.0:
            return self._ipv6_ok
        probe = getattr(self.dns, "ipv6_supported", None)
        if probe is None:
            self._ipv6_ok = False
        else:
            try:
                self._ipv6_ok = bool(await probe())
            except Exception:
                self._ipv6_ok = False
        self._ipv6_checked = now
        if not self._ipv6_ok:
            self.log("网络没有可用的 IPv6，只用 IPv4 候选", level="Debug")
        return self._ipv6_ok
    async def _resolve_candidates(self, host: str) -> list[str]:
        resolved: list[str] = []
        try:
            resolved = await self.dns.resolve(host)
        except Exception as exc:
            self.log(f"解析 {host} 失败：{exc}", level="Warn")
        if not await self.ipv6_enabled():
            return resolved
        resolve6 = getattr(self.dns, "resolve6", None)
        if resolve6 is None:
            return resolved
        try:
            extra = await resolve6(host)
        except Exception:
            extra = []
        seen = set(resolved)
        for ip in extra:
            if ip not in seen:
                seen.add(ip)
                resolved.append(ip)
        return resolved
    async def resolve(self, host: str, port: int = 443) -> AsyncIterator[str]:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            yield host
            return
        if not self.domain_set.match(host):
            yield host
            return
        addresses = self._addresses.get(host)
        if not addresses:
            try:
                addresses = await asyncio.wait_for(
                    asyncio.shield(self.refresh(host, port)), COLD_TIMEOUT
                )
            except Exception:
                addresses = self._addresses.get(host, [])
        now = time.monotonic()
        candidates = addresses[: config.MAX_CANDIDATES]
        usable = [
            ip
            for ip in candidates
            if (health := self._health.get((host, ip))) is None
            or health.cooldown <= now
        ]
        if usable:
            candidates = usable
        for ip in candidates:
            yield ip
    def _health_of(self, host: str, ip: str) -> _IpHealth:
        key = (host, ip)
        health = self._health.get(key)
        if health is None:
            health = self._health[key] = _IpHealth()
        return health
    def note_success(self, host: str, ip: str, latency: float | None = None) -> None:
        host = (host or "").strip().lower().rstrip(".")
        ip = (ip or "").strip()
        if not host or not ip:
            return
        health = self._health_of(host, ip)
        health.fails = 0
        health.cooldown = 0.0
        health.ok += 1
        if latency and latency > 0:
            health.latency = (
                latency if health.latency <= 0 else health.latency * 0.6 + latency * 0.4
            )
        self._best[host] = ip
    def note_failure(
        self,
        host: str,
        ip: str,
        reason: str = "",
        *,
        penalty: float | None = None,
        quiet: bool = False,
    ) -> None:
        host = (host or "").strip().lower().rstrip(".")
        ip = (ip or "").strip()
        if not host or not ip:
            return
        health = self._health_of(host, ip)
        health.fails = min(8, health.fails + 1)
        base = config.FAILURE_COOLDOWN if penalty is None else penalty
        cooldown = min(
            config.FAILURE_COOLDOWN_MAX, base * (2 ** (health.fails - 1))
        )
        health.cooldown = time.monotonic() + cooldown
        for key in [k for k in self._elapsed if k[0] == ip]:
            self._elapsed.pop(key, None)
        for key in [k for k in self._tls_elapsed if k[1] == ip]:
            self._tls_elapsed.pop(key, None)
        for key in [k for k in self._bw_mbps if k[1] == ip]:
            self._bw_mbps.pop(key, None)
        self._sni_ok.pop((host, ip), None)
        order = self._addresses.get(host)
        if order and ip in order:
            order.remove(ip)
            order.append(ip)
        if self._best.get(host) == ip:
            self._best.pop(host, None)
        if not quiet:
            self.log(
                f"{host} 的 {ip} 暂时不可用，冷却 {cooldown:.0f}s"
                + (f"（{reason}）" if reason else ""),
                level="Warn",
            )
    async def check(self, host: str) -> bool:
        try:
            addresses = await self.dns.resolve(host)
        except Exception:
            return False
        return bool(addresses)
    def _candidate_order(self, host: str, resolved: list[str]) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()
        def add(ip: str) -> None:
            if ip and ip not in seen:
                seen.add(ip)
                ordered.append(ip)
        with contextlib.suppress(Exception):
            add(self.domain_set.config_or_default(host).ip)
        for ip in config.domain_hints().get(host, ()):
            add(ip)
        for ip in resolved:
            add(ip)
        now = time.monotonic()
        for ip in self._addresses.get(host, ()):
            if self._domain_address.get((host, ip), 0.0) > now:
                add(ip)
        for ip in config.BUILTIN_HINTS.get(host, ()):
            add(ip)
        return ordered
    async def refresh(self, host: str, port: int = 443, *, force: bool = False) -> list[str]:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return []
        port = self.port_for(host, port)
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            if not force:
                existing = self._addresses.get(host)
                if existing:
                    return existing
            now = time.monotonic()
            resolved = await self._resolve_candidates(host)
            ordered = self._candidate_order(host, resolved)
            for ip in resolved:
                self._domain_address[(host, ip)] = now + config.DOMAIN_ADDRESS_TTL
            if not ordered:
                return self._addresses.get(host, [])
            limit = max(2, int(config.MAX_MEASURE_CANDIDATES))
            measured_ips = ordered[:limit]
            gate = asyncio.Semaphore(max(1, config.MEASURE_CONCURRENCY))
            async def measure(
                ip: str, timeout: float | None = None, cache_fail: bool = True
            ) -> float | None:
                async with gate:
                    return await self._measure(
                        host, ip, port, timeout=timeout, cache_fail=cache_fail
                    )
            quick = max(1.0, min(float(config.SPEED_CONNECT_TIMEOUT), 1.5))
            measured = await asyncio.gather(
                *(measure(ip, quick, False) for ip in measured_ips)
            )
            latency = dict(zip(measured_ips, measured))
            alive = [ip for ip in measured_ips if latency.get(ip) is not None]
            if len(alive) < 3:
                missing = [ip for ip in measured_ips if latency.get(ip) is None]
                if missing:
                    retried = await asyncio.gather(
                        *(measure(ip, None, True) for ip in missing)
                    )
                    for ip, value in zip(missing, retried):
                        latency[ip] = value
            tls_latency: dict[str, float | None] = {}
            bw_sample_task = (
                asyncio.create_task(self._bandwidth_sample(host))
                if self._bandwidth_enabled(host, port)
                else None
            )
            probe_ips = self._probe_targets(host, measured_ips, latency, port)
            if probe_ips:
                probed = await asyncio.gather(
                    *(self._probe_tls(host, ip, port) for ip in probe_ips)
                )
                for ip, elapsed in zip(probe_ips, probed):
                    tls_latency[ip] = elapsed
                    if elapsed is None:
                        self.note_failure(host, ip, "TLS 握手失败", quiet=True)
                    else:
                        self._health_of(host, ip).latency = elapsed
            def estimate(ip: str) -> float | None:
                value = tls_latency.get(ip)
                if value is not None:
                    return value
                base = latency.get(ip)
                if base is None:
                    return None
                return base * TCP_TO_TLS_FACTOR + TCP_TO_TLS_EXTRA
            bw_mbps: dict[str, float | None] = {}
            bandwidth_active = False
            if self._bandwidth_enabled(host, port):
                sample = await bw_sample_task if bw_sample_task is not None else None
                if sample:
                    bw_targets = self._bandwidth_targets(
                        host, measured_ips, latency, tls_latency, estimate, now
                    )
                    bw_gate = asyncio.Semaphore(
                        max(1, int(config.BANDWIDTH_PROBE_CONCURRENCY))
                    )
                    async def measure_bw(ip: str) -> tuple[str, float | None]:
                        async with bw_gate:
                            return ip, await self._probe_bandwidth(
                                host, ip, port, sample
                            )
                    if bw_targets:
                        for ip, value in await asyncio.gather(
                            *(measure_bw(ip) for ip in bw_targets)
                        ):
                            bw_mbps[ip] = value
                    bandwidth_active = any(
                        value is not None and value > 0
                        for value in bw_mbps.values()
                    )
            def weight(ip: str) -> tuple[int, float]:
                health = self._health.get((host, ip))
                if health is not None and health.cooldown > now:
                    return (3 if bandwidth_active else 2, float("inf"))
                value = estimate(ip)
                if value is None and health is not None and health.latency > 0:
                    value = health.latency
                penalty = FAILURE_PENALTY * (health.fails if health else 0)
                if bandwidth_active:
                    mbps = bw_mbps.get(ip)
                    if mbps is not None and mbps > 0 and value is not None:
                        ref_ms = (
                            float(config.BANDWIDTH_REF_BYTES) * 8.0
                            / (mbps * 1000000.0)
                            * 1000.0
                        )
                        latency_weight = max(
                            0.0, float(config.BANDWIDTH_LATENCY_WEIGHT)
                        )
                        return (0, value * latency_weight + ref_ms + penalty)
                    if value is not None:
                        return (1, value + penalty)
                    return (2, float("inf"))
                if value is None:
                    return (1, float("inf"))
                return (0, value + penalty)
            index = {ip: position for position, ip in enumerate(ordered)}
            ordered = sorted(ordered, key=lambda ip: (weight(ip), index[ip]))
            previous = self._best.get(host)
            hysteresis = (
                float(config.BANDWIDTH_HYSTERESIS)
                if bandwidth_active
                else HYSTERESIS
            )
            if (
                previous in ordered
                and ordered[0] != previous
                and weight(previous)[0] == 0
                and weight(ordered[0])[0] == 0
                and weight(previous)[1] <= weight(ordered[0])[1] * hysteresis
                and ordered.index(previous) <= 2
            ):
                ordered.remove(previous)
                ordered.insert(0, previous)
            best = ordered[0] if weight(ordered[0])[0] == 0 else ""
            if best:
                self._best[host] = best
            ordered = ordered[: max(2, int(config.MAX_CANDIDATES))]
            previous_order = self._addresses.get(host)
            self._addresses[host] = ordered
            self.endpoints.add(host)
            if previous_order != ordered:
                if bandwidth_active:
                    labels: list[str] = []
                    for ip in ordered[: config.MAX_IP_COUNT]:
                        est = estimate(ip)
                        mbps = bw_mbps.get(ip)
                        label = f"{est:.0f}ms" if est is not None else "-"
                        if mbps is not None and mbps > 0:
                            label += f" {mbps:.1f}Mbps"
                        labels.append(f"{ip} {label}")
                    top = ", ".join(labels)
                else:
                    top = ", ".join(
                        f"{ip} {estimate(ip):.0f}ms"
                        for ip in ordered[: config.MAX_IP_COUNT]
                        if estimate(ip) is not None
                    )
                top = top or ", ".join(ordered[: config.MAX_IP_COUNT])
                self.log(f"{host} -> [{top}]", level="Info")
            else:
                self.log(f"刷新 {host}：{len(ordered)} 个候选，顺序未变", level="Debug")
            if len(self._health) > 8192:
                for key in [k for k, h in self._health.items() if h.cooldown < now]:
                    self._health.pop(key, None)
            if len(self._domain_address) > 8192:
                for key in [k for k, exp in self._domain_address.items() if exp < now]:
                    self._domain_address.pop(key, None)
            return ordered
    def _probe_targets(
        self,
        host: str,
        measured_ips: list[str],
        latency: dict[str, float | None],
        port: int,
    ) -> list[str]:
        plain = (config.HTTP_PORT_BASE, config.GIT_PORT_BASE, config.SSH_PORT_BASE)
        if port in plain or self._tls_ctx is None or not config.TLS_PROBE:
            return []
        conn_ok = [ip for ip in measured_ips if latency.get(ip) is not None]
        conn_ok.sort(key=lambda ip: latency.get(ip) or float("inf"))
        limit = max(0, int(config.TLS_PROBE_LIMIT))
        targets: list[str] = []
        now = time.monotonic()
        eligible = [
            ip
            for ip in conn_ok
            if not (
                (health := self._health.get((host, ip))) is not None
                and health.cooldown > now
            )
        ]
        v4 = next((ip for ip in eligible if ":" not in ip), None)
        v6 = next((ip for ip in eligible if ":" in ip), None)
        if limit >= 2 and v4 is not None and v6 is not None:
            targets.extend((v4, v6))
        for ip in eligible:
            if ip not in targets:
                targets.append(ip)
            if len(targets) >= limit:
                break
        return targets[:limit]
    async def _probe_tls(self, host: str, ip: str, port: int) -> float | None:
        ctx = self._tls_ctx
        if ctx is None:
            return None
        key = (host, ip, port)
        now = time.monotonic()
        hit = self._tls_elapsed.get(key)
        if hit is not None and now < hit[1]:
            return hit[0]
        cfg = self.domain_set.config_or_default(host)
        started = time.perf_counter()
        sni = cfg.sni_for(host, ip)
        attempts: list[str | None] = [sni]
        if not sni:
            attempts.append(host)
        for index, server_name in enumerate(attempts):
            writer = None
            connected = False
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), config.SPEED_CONNECT_TIMEOUT
                )
                connected = True
                stream = TlsStream(
                    reader,
                    writer,
                    ctx,
                    server_side=False,
                    server_hostname=server_name,
                )
                hs_timeout = min(config.TLS_HANDSHAKE_TIMEOUT, 3.0)
                if server_name is None and index + 1 < len(attempts):
                    hs_timeout = min(hs_timeout, 2.5)
                await stream.handshake(hs_timeout)
                names = certmod.cert_names(stream.peer_cert())
                if not names:
                    raise ValueError("没有提供证书")
                if not certmod.verify_peer(names, host, cfg.tls_ignore_name_mismatch):
                    raise ValueError("证书与域名不符")
            except (ssl.SSLError, ValueError, asyncio.TimeoutError, OSError):
                if connected and index + 1 < len(attempts):
                    continue
                self._tls_elapsed[key] = (None, now + config.ELAPSED_TTL_BAD)
                return None
            finally:
                if writer is not None:
                    with contextlib.suppress(Exception):
                        writer.close()
            elapsed = (time.perf_counter() - started) * 1000.0
            self._tls_elapsed[key] = (elapsed, now + config.ELAPSED_TTL_OK)
            self._sni_ok[(host, ip)] = server_name
            return elapsed
        self._tls_elapsed[key] = (None, now + config.ELAPSED_TTL_BAD)
        return None
    def known_sni(self, host: str, ip: str) -> tuple[bool, str | None]:
        key = ((host or "").strip().lower().rstrip("."), (ip or "").strip())
        if key not in self._sni_ok:
            return False, None
        return True, self._sni_ok[key]
    def _bandwidth_enabled(self, host: str, port: int) -> bool:
        plain = (config.HTTP_PORT_BASE, config.GIT_PORT_BASE, config.SSH_PORT_BASE)
        return (
            host in config.BANDWIDTH_OPT_DOMAINS
            and port not in plain
            and self._tls_ctx is not None
            and bool(config.TLS_PROBE)
        )
    def _bandwidth_targets(
        self,
        host: str,
        measured_ips: list[str],
        latency: dict[str, float | None],
        tls_latency: dict[str, float | None],
        estimate: Callable[[str], float | None],
        now: float,
    ) -> list[str]:
        limit = max(1, int(config.BANDWIDTH_PROBE_LIMIT))
        pool = [
            ip
            for ip in measured_ips
            if latency.get(ip) is not None or tls_latency.get(ip) is not None
        ]
        pool.sort(
            key=lambda ip: (
                estimate(ip) if estimate(ip) is not None else float("inf")
            )
        )
        eligible: list[str] = []
        for ip in pool:
            health = self._health.get((host, ip))
            if health is not None and health.cooldown > now:
                continue
            if ip not in eligible:
                eligible.append(ip)
        picked: list[str] = []
        for is_v6 in (True, False):
            found = next(
                (ip for ip in eligible if (":" in ip) == is_v6), None
            )
            if found is not None and found not in picked:
                picked.append(found)
        for ip in eligible:
            if len(picked) >= limit:
                break
            if ip not in picked:
                picked.append(ip)
        return picked[:limit]
    async def _bandwidth_sample(self, host: str) -> str | None:
        now = time.monotonic()
        hit = self._bw_sample.get(host)
        if hit is not None and now < hit[1]:
            return hit[0]
        loop = asyncio.get_running_loop()
        try:
            value = await asyncio.wait_for(
                loop.run_in_executor(None, self._fetch_sample_sync, host),
                timeout=15.0,
            )
        except Exception:
            value = None
        ttl = config.BANDWIDTH_SAMPLE_TTL if value else BANDWIDTH_SAMPLE_FAIL_TTL
        self._bw_sample[host] = (value, time.monotonic() + ttl)
        return value
    def _fetch_sample_sync(self, host: str) -> str | None:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        agent = f"ghx/{config.VERSION}"
        for repo in config.BANDWIDTH_SAMPLE_REPOS:
            try:
                req = urllib.request.Request(
                    f"https://api.github.com/repos/{repo}/releases/latest",
                    headers={
                        "User-Agent": agent,
                        "Accept": "application/vnd.github+json",
                    },
                )
                with opener.open(req, timeout=6.0) as resp:
                    payload = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
                assets = payload.get("assets") if isinstance(payload, dict) else None
                if not isinstance(assets, list):
                    continue
                choices = []
                for item in assets:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "")
                    url = item.get("browser_download_url")
                    size = int(item.get("size") or 0)
                    if not url or size < 2000000:
                        continue
                    if name.endswith((".sha256", ".sha512", ".sig", ".txt", ".asc")):
                        continue
                    choices.append((size, str(url)))
                if not choices:
                    continue
                target_url = max(choices)[1]
                req2 = urllib.request.Request(
                    target_url, headers={"User-Agent": agent}
                )
                location = None
                try:
                    with opener.open(req2, timeout=6.0) as resp2:
                        location = resp2.headers.get("Location")
                except urllib.error.HTTPError as exc:
                    location = exc.headers.get("Location")
                    exc.close()
                if not location:
                    continue
                parts = urlsplit(location)
                if (
                    parts.scheme != "https"
                    or (parts.hostname or "").lower() != host
                ):
                    continue
                return parts.path + (f"?{parts.query}" if parts.query else "")
            except Exception:
                continue
        return None
    async def _probe_bandwidth(
        self, host: str, ip: str, port: int, path_query: str
    ) -> float | None:
        key = (host, ip, port)
        now = time.monotonic()
        hit = self._bw_mbps.get(key)
        if hit is not None and now < hit[1]:
            return hit[0]
        cfg = self.domain_set.config_or_default(host)
        sni = cfg.sni_for(host, ip)
        attempts: list[str | None] = [sni]
        if not sni:
            attempts.append(host)
        value: float | None = None
        for server_name in attempts:
            try:
                value = await asyncio.wait_for(
                    self._probe_bandwidth_once(
                        host, ip, port, path_query, server_name
                    ),
                    timeout=6.5,
                )
                break
            except Exception:
                continue
        ttl = config.BANDWIDTH_CACHE_TTL if value is not None else config.ELAPSED_TTL_BAD
        self._bw_mbps[key] = (value, time.monotonic() + ttl)
        return value
    async def _probe_bandwidth_once(
        self,
        host: str,
        ip: str,
        port: int,
        path_query: str,
        server_name: str | None,
    ) -> float:
        ctx = self._tls_ctx
        if ctx is None:
            raise ValueError("没有 TLS 上下文")
        cfg = self.domain_set.config_or_default(host)
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                min(config.SPEED_CONNECT_TIMEOUT, 3.0),
            )
            stream = TlsStream(
                reader,
                writer,
                ctx,
                server_side=False,
                server_hostname=server_name,
            )
            hs_timeout = 2.0 if server_name is None else 3.0
            await stream.handshake(min(config.TLS_HANDSHAKE_TIMEOUT, hs_timeout))
            names = certmod.cert_names(stream.peer_cert())
            if not names or not certmod.verify_peer(
                names, host, cfg.tls_ignore_name_mismatch
            ):
                raise ValueError("证书与域名不符")
            request = (
                f"GET {path_query} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: ghx/{config.VERSION}\r\n"
                f"Range: bytes=0-{int(config.BANDWIDTH_PROBE_MAX_BYTES) - 1}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            await stream.write(request)
            deadline = time.perf_counter() + float(config.BANDWIDTH_PROBE_TIMEOUT)
            header_buf = bytearray()
            while b"\r\n\r\n" not in header_buf:
                left = deadline - time.perf_counter()
                if left <= 0:
                    raise asyncio.TimeoutError("等待响应头超时")
                chunk = await asyncio.wait_for(stream.read(16384), left)
                if not chunk:
                    raise ConnectionError("响应前连接断开")
                header_buf.extend(chunk)
                if len(header_buf) > 65536:
                    raise ValueError("响应头过大")
            head, rest = bytes(header_buf).split(b"\r\n\r\n", 1)
            parts = head.split(b"\r\n", 1)[0].split(b" ")
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            if status not in (200, 206):
                raise ValueError(f"状态码 {status} 不适合测速")
            received = len(rest)
            first_at = time.perf_counter()
            max_bytes = max(65536, int(config.BANDWIDTH_PROBE_MAX_BYTES))
            window = max(0.5, float(config.BANDWIDTH_PROBE_WINDOW))
            while True:
                now_perf = time.perf_counter()
                since_first = now_perf - first_at
                if (
                    since_first >= window
                    or (received >= max_bytes and since_first >= 0.3)
                    or now_perf >= deadline
                ):
                    break
                left = min(window - since_first, deadline - now_perf)
                try:
                    chunk = await asyncio.wait_for(
                        stream.read(65536), max(0.05, left)
                    )
                except asyncio.TimeoutError:
                    break
                if not chunk:
                    break
                received += len(chunk)
            duration = time.perf_counter() - first_at
            if duration < 0.2 or received < 8192:
                raise ValueError("样本量不足")
            self._sni_ok[(host, ip)] = server_name
            return received * 8.0 / duration / 1000000.0
        finally:
            if writer is not None:
                with contextlib.suppress(Exception):
                    writer.close()
    async def _measure(
        self,
        host: str,
        ip: str,
        port: int,
        *,
        timeout: float | None = None,
        cache_fail: bool = True,
    ) -> float | None:
        key = (ip, port)
        hit = self._elapsed.get(key)
        now = time.monotonic()
        if hit is not None and now < hit[1]:
            if hit[0] is not None or cache_fail:
                return hit[0]
        limit = config.SPEED_CONNECT_TIMEOUT if timeout is None else timeout
        started = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), limit
            )
        except (asyncio.TimeoutError, OSError):
            if cache_fail:
                self._elapsed[key] = (None, now + config.ELAPSED_TTL_BAD)
                health = self._health_of(host, ip)
                health.fails = min(8, health.fails + 1)
                health.cooldown = now + min(
                    config.FAILURE_COOLDOWN_MAX,
                    config.FAILURE_COOLDOWN * (2 ** (health.fails - 1)),
                )
            return None
        elapsed = (time.perf_counter() - started) * 1000.0
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        self._elapsed[key] = (elapsed, now + config.ELAPSED_TTL_OK)
        return elapsed
    async def test_speed(
        self,
        hosts: list[str] | None = None,
        *,
        progress: Callable[[int, int], None] | None = None,
        concurrency: int = 4,
        port: int = 443,
    ) -> None:
        targets = list(hosts) if hosts else self.endpoints.hosts()
        if not targets:
            targets = list(config.CORE_DOMAINS)
        targets.sort(key=lambda host: len(self._addresses.get(host, ())))
        total = len(targets)
        done = 0
        gate = asyncio.Semaphore(max(1, concurrency))
        if progress:
            progress(0, total)
        async def one(host: str) -> None:
            nonlocal done
            async with gate:
                if not self._closing:
                    try:
                        await self.refresh(host, self.port_for(host, port), force=True)
                    except Exception:
                        pass
                done += 1
                if progress:
                    progress(done, total)
        await asyncio.gather(*(one(host) for host in targets), return_exceptions=True)
    def snapshot(self, hosts: list[str] | None = None) -> list[dict]:
        names = list(hosts) if hosts else (self.endpoints.hosts() or list(config.CORE_DOMAINS))
        now = time.monotonic()
        rows: list[dict] = []
        for host in names:
            order = self._addresses.get(host, [])
            best = self._best.get(host) or (order[0] if order else "")
            health = self._health.get((host, best)) if best else None
            port = self.port_for(host, config.HTTPS_PORT_BASE)
            latency = None
            if best:
                tls_hit = self._tls_elapsed.get((host, best, port))
                if tls_hit is not None and tls_hit[0] is not None and tls_hit[1] > now:
                    latency = tls_hit[0]
                if latency is None:
                    hit = self._elapsed.get((best, port))
                    if hit is not None and hit[0] is not None and hit[1] > now:
                        latency = hit[0]
            if latency is None and health is not None and health.latency > 0:
                latency = health.latency
            rows.append(
                {
                    "host": host,
                    "best": best or "-",
                    "latency": f"{latency:.0f} ms" if latency is not None else "-",
                    "candidates": len(order),
                    "state": "冷却" if health is not None and health.cooldown > now else "可用",
                    "port": port,
                    "family": "IPv6" if ":" in best else "IPv4",
                }
            )
        rows.sort(key=lambda row: row["host"])
        return rows
    def start_auto_refresh(self) -> None:
        if self._refresh_task is not None:
            return
        async def runner() -> None:
            await asyncio.sleep(5.0)
            while not self._closing:
                started = time.monotonic()
                hosts = self.endpoints.hosts() or list(config.CORE_DOMAINS)
                for host in hosts:
                    if self._closing:
                        return
                    try:
                        await self.refresh(host, force=True)
                    except Exception:
                        pass
                self.endpoints.save()
                elapsed = time.monotonic() - started
                interval = max(config.REFRESH_PAUSE, config.REFRESH_INTERVAL - elapsed)
                await asyncio.sleep(interval + random.uniform(0.0, 1.5))
        self._refresh_task = asyncio.create_task(runner())
    def shutdown(self) -> None:
        self._closing = True
        task = self._refresh_task
        self._refresh_task = None
        if task is not None and not task.done():
            task.cancel()
        with contextlib.suppress(Exception):
            self.dns.close()
