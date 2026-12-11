from __future__ import annotations
import asyncio
import ipaddress
import json
import queue
import socket
import threading
import time
import urllib.request
import config
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _set_result(future: asyncio.Future, value: object) -> None:
    if not future.done():
        future.set_result(value)


def _set_exception(future: asyncio.Future, exc: BaseException) -> None:
    if not future.done():
        future.set_exception(exc)


class _Pool:

    def __init__(self, size: int = 8) -> None:
        self._jobs: queue.SimpleQueue = queue.SimpleQueue()
        self._size = size
        self._threads: list[threading.Thread] = []

    def _ensure(self) -> None:
        if self._threads:
            return
        for index in range(self._size):
            thread = threading.Thread(
                target=self._loop, daemon=True, name=f"ghx-dns-{index}"
            )
            thread.start()
            self._threads.append(thread)

    def _loop(self) -> None:
        while True:
            job = self._jobs.get()
            if job is None:
                return
            fn, args, loop, future = job
            try:
                result = fn(*args)
            except BaseException as exc:
                try:
                    loop.call_soon_threadsafe(_set_exception, future, exc)
                except RuntimeError:
                    pass
            else:
                try:
                    loop.call_soon_threadsafe(_set_result, future, result)
                except RuntimeError:
                    pass

    async def run(self, fn, *args):
        self._ensure()
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        self._jobs.put((fn, args, loop, future))
        return await future


_POOL = _Pool(size=16)
DOH_SERVERS: tuple[tuple[str, str], ...] = (
    ("doh.pub", "https://doh.pub/dns-query"),
    ("alidns", "https://dns.alidns.com/resolve"),
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
)
SYSTEM_SERVER = "system"
RESOLVE_GRACE = 0.6
_ENDPOINTS = dict(DOH_SERVERS)


class DnsError(RuntimeError):
    pass


def is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return bool(addr.is_global) and not addr.is_multicast and not addr.is_link_local


def _doh_query(endpoint: str, domain: str, timeout: float) -> tuple[list[str], float]:
    url = f"{endpoint}?name={domain}&type=A"
    request = urllib.request.Request(
        url,
        headers={
            "accept": "application/dns-json",
            "user-agent": f"ghx/{config.VERSION}",
        },
    )
    with _OPENER.open(request, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
    status = payload.get("Status", payload.get("status", 0))
    if status not in (0, None):
        raise DnsError(f"状态码 {status}")
    addresses: list[str] = []
    ttl = config.DNS_TTL_MIN
    for answer in payload.get("Answer") or payload.get("answer") or []:
        if answer.get("type") != 1:
            continue
        data = str(answer.get("data", "")).strip()
        if not is_public_ipv4(data):
            continue
        addresses.append(data)
        try:
            ttl = min(ttl, float(answer.get("TTL") or config.DNS_TTL_MIN))
        except (TypeError, ValueError):
            pass
    return addresses, ttl


def _system_query(domain: str) -> tuple[list[str], float]:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        raise DnsError(f"系统解析失败: {exc}") from exc
    addresses = [info[4][0] for info in infos if is_public_ipv4(info[4][0])]
    return addresses, config.DNS_TTL_MIN * 2


class DnsClient:

    def __init__(self, timeout: float = config.DNS_RESOLVE_TIMEOUT) -> None:
        self.timeout = timeout
        self._lookups: dict[tuple[str, str], tuple[list[str], float]] = {}
        self._state: dict[str, tuple[bool, float]] = {}
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    def _available(self, server: str) -> bool:
        hit = self._state.get(server)
        if hit is None:
            return True
        ok, expires = hit
        if time.monotonic() > expires:
            self._state.pop(server, None)
            return True
        return ok

    def _mark(self, server: str, ok: bool) -> None:
        ttl = config.STATE_TTL if ok else config.STATE_TTL_BAD
        self._state[server] = (ok, time.monotonic() + ttl)

    async def _lookup(self, server: str, domain: str) -> list[str]:
        key = (server, domain)
        hit = self._lookups.get(key)
        if hit is not None and time.monotonic() < hit[1]:
            return hit[0]
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            hit = self._lookups.get(key)
            if hit is not None and time.monotonic() < hit[1]:
                return hit[0]
            try:
                if server == SYSTEM_SERVER:
                    addresses, ttl = await _POOL.run(_system_query, domain)
                else:
                    addresses, ttl = await _POOL.run(
                        _doh_query, _ENDPOINTS[server], domain, self.timeout
                    )
            except Exception as exc:
                self._mark(server, False)
                raise DnsError(f"{server}: {exc}") from exc
            self._mark(server, True)
            if addresses:
                ttl = max(config.DNS_TTL_MIN, min(config.DNS_TTL_MAX, ttl))
                self._lookups[key] = (addresses, time.monotonic() + ttl)
            else:
                self._lookups[key] = (addresses, time.monotonic() + config.DNS_EMPTY_TTL)
            if len(self._lookups) > 4096:
                self._lookups.clear()
                for key in [k for k, lock in self._locks.items() if not lock.locked()]:
                    self._locks.pop(key, None)
            return addresses

    def servers(self) -> list[str]:
        return [name for name, _ in DOH_SERVERS] + [SYSTEM_SERVER]

    def invalidate(self, domain: str) -> None:
        domain = (domain or "").strip().lower().rstrip(".")
        if not domain:
            return
        for key in [k for k in self._lookups if k[1] == domain]:
            self._lookups.pop(key, None)

    async def resolve(self, domain: str) -> list[str]:
        servers = [name for name in self.servers() if self._available(name)]
        if not servers:
            return []
        tasks = {
            asyncio.create_task(self._lookup(name, domain)): name for name in servers
        }
        seen: dict[str, None] = {}
        deadline = time.monotonic() + self.timeout
        grace_deadline: float | None = None
        pending = set(tasks)
        try:
            while pending:
                now = time.monotonic()
                limit = deadline
                if grace_deadline is not None:
                    limit = min(limit, grace_deadline)
                if now >= limit:
                    break
                done, pending = await asyncio.wait(
                    pending, timeout=limit - now, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    if task.cancelled() or task.exception() is not None:
                        continue
                    for ip in task.result():
                        seen.setdefault(ip, None)
                if seen and grace_deadline is None:
                    grace_deadline = time.monotonic() + RESOLVE_GRACE
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        return list(seen)
