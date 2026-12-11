from __future__ import annotations
import asyncio
import contextlib
import ipaddress
import time
from collections.abc import AsyncIterator, Callable
import config
from dnsclient import DnsClient
from store import Endpoints
COLD_TIMEOUT = 12.0


class DomainResolver:

    def __init__(
        self,
        endpoints: Endpoints | None = None,
        *,
        domain_set: config.DomainSet | None = None,
        log: Callable[[str], None] | None = None,
        on_update: Callable[[str, list[str]], None] | None = None,
    ) -> None:
        self.endpoints = endpoints or Endpoints()
        self.domain_set = domain_set or config.DomainSet()
        self.log = log or (lambda _msg: None)
        self.on_update = on_update or (lambda _host, _ips: None)
        self.dns = DnsClient()
        self._addresses: dict[str, list[str]] = {}
        self._domain_address: dict[tuple[str, str], float] = {}
        self._elapsed: dict[tuple[str, int], tuple[float | None, float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._closing = False
        self._refresh_task: asyncio.Task | None = None

    def addresses(self, host: str) -> list[str]:
        return list(self._addresses.get((host or "").lower().rstrip("."), ()))

    def invalidate(self, host: str) -> None:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return
        self._addresses.pop(host, None)
        for key in [k for k in self._domain_address if k[0] == host]:
            self._domain_address.pop(key, None)
        self.dns.invalidate(host)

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
        for ip in addresses[: config.MAX_CANDIDATES]:
            yield ip

    async def refresh(self, host: str, port: int = 443, *, force: bool = False) -> list[str]:
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return []
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            if not force:
                existing = self._addresses.get(host)
                if existing:
                    return existing
            now = time.monotonic()
            candidates: dict[str, None] = {}
            for ip in self._addresses.get(host, ()):
                if self._domain_address.get((host, ip), 0.0) > now:
                    candidates.setdefault(ip, None)
            resolved: list[str] = []
            try:
                resolved = await self.dns.resolve(host)
            except Exception as exc:
                self.log(f"解析 {host} 失败：{exc}")
            for ip in resolved:
                candidates.setdefault(ip, None)
                self._domain_address[(host, ip)] = now + config.DOMAIN_ADDRESS_TTL
            hints = config.hint_ips(host)
            for ip in hints:
                candidates.setdefault(ip, None)
            if not candidates:
                return self._addresses.get(host, [])
            gate = asyncio.Semaphore(config.MEASURE_CONCURRENCY)

            async def measure(ip: str) -> float | None:
                async with gate:
                    return await self._measure(ip, port)
            measured = await asyncio.gather(*(measure(ip) for ip in candidates))
            pairs = [
                (ip, elapsed)
                for ip, elapsed in zip(candidates, measured)
                if elapsed is not None
            ]
            pairs.sort(key=lambda item: item[1])
            ordered = [ip for ip, _ in pairs] or list(candidates)
            previous = self._addresses.get(host)
            self._addresses[host] = ordered
            self.endpoints.add(host)
            if previous != ordered:
                top = ", ".join(ordered[: config.MAX_IP_COUNT])
                self.log(f"{host} -> [{top}]")
                self.on_update(host, ordered)
            return ordered

    async def _measure(self, ip: str, port: int) -> float | None:
        key = (ip, port)
        hit = self._elapsed.get(key)
        now = time.monotonic()
        if hit is not None and now < hit[1]:
            return hit[0]
        started = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), config.SPEED_CONNECT_TIMEOUT
            )
        except (asyncio.TimeoutError, OSError):
            self._elapsed[key] = (None, now + config.ELAPSED_TTL_BAD)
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
                        await self.refresh(host, port, force=True)
                    except Exception:
                        pass
                done += 1
                if progress:
                    progress(done, total)
        await asyncio.gather(*(one(host) for host in targets), return_exceptions=True)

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
                await asyncio.sleep(max(config.REFRESH_PAUSE, config.REFRESH_INTERVAL - elapsed))
        self._refresh_task = asyncio.create_task(runner())

    def shutdown(self) -> None:
        self._closing = True
        task = self._refresh_task
        self._refresh_task = None
        if task is not None and not task.done():
            task.cancel()
