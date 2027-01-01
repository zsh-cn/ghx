from __future__ import annotations

import base64
import contextlib
import http.client
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit

from . import __version__

DEFAULT_USER_AGENT = f"GDA/{__version__} (GHX GitHub Download Accelerator)"
SSL_CONTEXT: ssl.SSLContext = ssl.create_default_context()

class _HTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, connect_ip: str | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._connect_ip = connect_ip

    def connect(self):
        target = self._connect_ip if (self._connect_ip and not self._tunnel_host) else self.host
        self.sock = socket.create_connection(
            (target, self.port), self.timeout, self.source_address
        )
        with contextlib.suppress(OSError):
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self._tunnel_host:
            self._tunnel()

class _HTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, connect_ip: str | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._connect_ip = connect_ip

    def connect(self):
        target = self._connect_ip if (self._connect_ip and not self._tunnel_host) else self.host
        self.sock = socket.create_connection(
            (target, self.port), self.timeout, self.source_address
        )
        with contextlib.suppress(OSError):
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)

class _PooledItem:
    __slots__ = ("conn", "used_at")

    def __init__(self, conn: http.client.HTTPConnection):
        self.conn = conn
        self.used_at = time.monotonic()

class ConnectionPool:

    def __init__(self, ttl: float = 60.0, max_idle_per_key: int = 32, max_total: int = 256):
        self.ttl = ttl
        self.max_idle_per_key = max_idle_per_key
        self.max_total = max_total
        self._lock = threading.Lock()
        self._idle: dict[tuple, list[_PooledItem]] = {}
        self._closed = False

    def acquire(self, key: tuple) -> http.client.HTTPConnection | None:
        now = time.monotonic()
        with self._lock:
            if self._closed:
                return None
            items = self._idle.get(key)
            while items:
                item = items.pop()
                if now - item.used_at <= self.ttl and item.conn.sock is not None:
                    if not item.conn.sock._closed:
                        return item.conn
                with contextlib.suppress(Exception):
                    item.conn.close()
            return None

    def release(self, key: tuple, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            if self._closed or conn.sock is None or conn.sock._closed:
                _safe_close(conn)
                return
            items = self._idle.setdefault(key, [])
            if len(items) >= self.max_idle_per_key:
                _safe_close(conn)
                return
            total = sum(len(v) for v in self._idle.values())
            if len(self._idle) > 128 or total >= self.max_total:
                oldest_key = min(
                    (k for k, v in self._idle.items() if v),
                    key=lambda k: min(i.used_at for i in self._idle[k]),
                    default=None,
                )
                if oldest_key is not None and len(self._idle[oldest_key]) > 0:
                    old = self._idle[oldest_key].pop(0)
                    _safe_close(old.conn)
            self._idle[key].append(_PooledItem(conn))

    def discard(self, conn: http.client.HTTPConnection | None) -> None:
        if conn is not None:
            _safe_close(conn)

    def close_all(self) -> None:
        with self._lock:
            self._closed = True
            all_items = [item for items in self._idle.values() for item in items]
            self._idle.clear()
        for item in all_items:
            _safe_close(item.conn)

class _ClosePool(ConnectionPool):
    def acquire(self, key):
        return None

    def release(self, key, conn):
        _safe_close(conn)

NO_POOL = _ClosePool()

class HttpResponse:
    def __init__(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        url: str,
        pool: ConnectionPool,
        pool_key: tuple,
        deadline: float | None = None,
    ):
        self._conn = conn
        self._resp = resp
        self._pool = pool
        self._pool_key = pool_key
        self._deadline = deadline
        self._read_deadline: float | None = None
        self._base_timeout = float(getattr(conn, "timeout", 15.0) or 15.0)
        self.url = url
        self.status = resp.status
        self.reason = resp.reason
        self.headers = resp.headers
        self.redirect_headers: list[dict] = []
        self._closed = False
        self._aborted = False
        self._eof = False
        self._read_bytes = 0
        length = self.header("Content-Length")
        self.content_length: int | None = None
        if length is not None:
            try:
                self.content_length = int(str(length).split(",")[0].strip())
            except ValueError:
                self.content_length = None

    def header(self, name: str, default=None):
        return self.headers.get(name, default)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def set_read_deadline(self, deadline: float | None) -> None:
        self._read_deadline = deadline
        self._refresh_timeout()

    def _refresh_timeout(self) -> None:
        now = time.monotonic()
        limits = [self._base_timeout]
        for value in (self._deadline, self._read_deadline):
            if value is not None:
                remaining = value - now
                if remaining <= 0:
                    raise TimeoutError("响应读取超时")
                limits.append(remaining)
        timeout = max(0.05, min(limits))
        self._conn.timeout = timeout
        sock = getattr(self._conn, "sock", None)
        if sock is not None:
            sock.settimeout(timeout)

    def read(self, amt: int | None = None) -> bytes:
        self._refresh_timeout()
        data = self._resp.read(amt)
        if data:
            self._read_bytes += len(data)
        if amt is None or (self.content_length is not None and self._read_bytes >= self.content_length):
            self._eof = True
        return data

    def read1(self, amt: int = 65536) -> bytes:
        self._refresh_timeout()
        try:
            data = self._resp.read1(amt)
        except AttributeError:
            data = self._resp.read(amt)
        if data:
            self._read_bytes += len(data)
        if self.content_length is not None and self._read_bytes >= self.content_length:
            self._eof = True
        return data

    def iter_chunks(self, chunk_size: int = 65536, cancel_event: threading.Event | None = None):
        while True:
            if cancel_event is not None and cancel_event.is_set():
                self.abort()
                raise InterruptedError("已取消")
            chunk = self.read1(chunk_size)
            if not chunk:
                self._eof = True
                break
            yield chunk

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        reusable = (
            not self._aborted
            and not self._resp.will_close
            and self._eof
            and self._conn.sock is not None
            and not self._conn.sock._closed
        )
        with contextlib.suppress(Exception):
            self._resp.close()
        if reusable:
            self._pool.release(self._pool_key, self._conn)
        else:
            self._pool.discard(self._conn)

    def abort(self) -> None:
        self._aborted = True
        sock = getattr(self._conn, "sock", None)
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(Exception):
                sock.close()
        self.close()

def _safe_close(conn: http.client.HTTPConnection | None) -> None:
    if conn is not None:
        with contextlib.suppress(Exception):
            conn.close()

def _proxy_parts(proxy: str | None) -> tuple[str, str, int, str | None] | None:
    if not proxy:
        return None
    value = proxy.strip()
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    parts = urlsplit(value)
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 8080)
    auth = None
    if parts.username:
        user = parts.username
        pwd = parts.password or ""
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        auth = f"Basic {token}"
    return scheme, host, port, auth

def _open_once(
    url: str,
    method: str,
    headers: dict[str, str],
    timeout: float,
    proxy: str | None,
    connect_ip: str | None,
    pool: ConnectionPool,
    context: ssl.SSLContext,
    deadline: float | None = None,
) -> tuple[HttpResponse | None, tuple[str, dict[str, str]] | None]:
    parts = urlsplit(url)
    scheme = (parts.scheme or "https").lower()
    host = parts.hostname or ""
    if not host:
        raise ValueError(f"URL 缺少主机名：{url}")
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    p_info = _proxy_parts(proxy)
    conn_host, conn_port, conn_ip = host, port, connect_ip
    is_https = scheme == "https"
    req_target = path
    tunnel_headers: dict[str, str] = {}
    send_headers = dict(headers)

    if p_info is not None:
        _p_scheme, p_host, p_port, p_auth = p_info
        conn_host, conn_port, conn_ip = p_host, p_port, None
        if is_https:
            if p_auth:
                tunnel_headers["Proxy-Authorization"] = p_auth
        else:
            req_target = url
            if p_auth:
                send_headers["Proxy-Authorization"] = p_auth

    use_pool = p_info is None
    if not use_pool:
        send_headers.setdefault("Connection", "close")

    if p_info is not None and is_https:
        pool_key = ("https-proxy", p_info[1], p_info[2], host, port)
    elif p_info is not None:
        pool_key = ("http-proxy", p_info[1], p_info[2], host, port)
    else:
        pool_key = (scheme, host, port, conn_ip)

    def _step_timeout() -> float:
        if deadline is None:
            return timeout
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("请求总超时")
        return max(0.05, min(timeout, remaining))

    for attempt in (0, 1):
        conn: http.client.HTTPConnection | None = pool.acquire(pool_key) if use_pool else None
        reused = conn is not None
        eff_timeout = _step_timeout()
        if conn is None:
            cls = _HTTPSConnection if is_https else _HTTPConnection
            kwargs: dict = {"context": context} if is_https else {}
            conn = cls(
                conn_host,
                conn_port,
                timeout=eff_timeout,
                connect_ip=conn_ip,
                **kwargs,
            )
            if p_info is not None and is_https:
                conn.set_tunnel(host, port, headers=tunnel_headers)
        else:
            conn.timeout = eff_timeout
            if conn.sock is not None:
                conn.sock.settimeout(eff_timeout)

        try:
            conn.request(method, req_target, headers=send_headers)
            if conn.sock is not None:
                conn.sock.settimeout(_step_timeout())
            resp = conn.getresponse()
            break
        except Exception:
            pool.discard(conn)
            if not (reused and attempt == 0):
                raise

    location = resp.getheader("Location") if resp.status in (301, 302, 303, 307, 308) else None
    if location:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        _safe_close(conn)
        with contextlib.suppress(Exception):
            resp.close()
        return None, (location, resp_headers)

    resp_pool = pool if use_pool else NO_POOL
    return HttpResponse(conn, resp, url, resp_pool, pool_key, deadline=deadline), None

def request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    proxy: str | None = None,
    connect_ip: str | None = None,
    pool: ConnectionPool | None = None,
    max_redirects: int = 8,
    context: ssl.SSLContext | None = None,
    ip_map: dict[str, str] | None = None,
    deadline: float | None = None,
) -> HttpResponse:
    active_pool = pool if pool is not None else NO_POOL
    ssl_ctx = context or SSL_CONTEXT
    current_url = url
    redirect_headers: list[dict] = []
    base_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Encoding": "identity",
    }
    if headers:
        base_headers.update(headers)

    for _hop in range(max_redirects + 1):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("请求总超时")
        original_host = (urlsplit(url).hostname or "").lower()
        hop_host = (urlsplit(current_url).hostname or "").lower()
        if hop_host == original_host:
            hop_ip = connect_ip or (ip_map or {}).get(hop_host)
        else:
            hop_ip = (ip_map or {}).get(hop_host)
        resp, redirect = _open_once(
            current_url,
            method,
            base_headers,
            timeout,
            proxy,
            hop_ip,
            active_pool,
            ssl_ctx,
            deadline=deadline,
        )
        if redirect is not None:
            location, resp_headers = redirect
            current_url = urljoin(current_url, location)
            redirect_headers.append(resp_headers)
            continue
        assert resp is not None
        resp.url = current_url
        resp.redirect_headers = redirect_headers
        return resp
    raise OSError(f"重定向次数过多（>{max_redirects}）：{url}")
