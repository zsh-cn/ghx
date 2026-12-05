from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import config
import tlsfrag
from config import GITHUB_SUFFIXES, MAX_HEADER
from net import IpResolver, all_domains

BUF_SIZE = 64 * 1024
CONNECT_TIMEOUT = 4.0
HEADER_TIMEOUT = 30.0
STOP_TIMEOUT = 2.0
TUNNEL_ABORT_WINDOW = 3.5
CRLF = b"\r\n"

# 隧道重建策略：先单试最优地址，再并行抢跑其余组合
ATTEMPT_TIMEOUT = 2.2
RACE_TIMEOUT = 4.0
RACE_WIDTH = 3
TUNNEL_BUDGET = 12.0
REFRESH_WAIT = 4.5
HELLO_WAIT = 1.5
TLS_SERVER_FIRST = (0x16, 0x14)

# 服务端首个回包至少要收到这么多，并且在安静下来之后才算这条隧道真的通了。
# 只有 ServerHello 就没了（被中途切断）的情况要当作失败换地址，不能让浏览器干等。
FLIGHT_MIN = 2048
FLIGHT_MAX = 16 * 1024
FLIGHT_QUIET = 0.18


@dataclass
class ProxyStats:
    requests: int = 0
    bytes_up: int = 0
    bytes_down: int = 0


class ProxyServer:
    def __init__(
        self,
        resolver: IpResolver,
        *,
        host: str = "127.0.0.1",
        port: int = 7801,
        log=None,
    ) -> None:
        self.resolver = resolver
        self.host = host
        self.port = port
        self._log = log or (lambda _m: None)
        self.stats = ProxyStats()
        self._server: asyncio.base_events.Server | None = None
        self._closing = False
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> tuple[str, int]:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            limit=MAX_HEADER,
            reuse_address=True,
        )
        sockets = self._server.sockets or []
        if sockets:
            self.port = sockets[0].getsockname()[1]
        return self.host, self.port

    async def stop(self) -> None:
        self._closing = True
        if self._server is not None:
            with contextlib.suppress(Exception):
                self._server.close()
        self._drop_connections()
        if self._server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=STOP_TIMEOUT)

    def _drop_connections(self) -> None:
        for writer in list(self._writers):
            self._abort(writer)
        self._writers.clear()

    @staticmethod
    def _abort(writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            transport = writer.transport
            if transport is not None and not transport.is_closing():
                transport.abort()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        self._writers.add(writer)
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(CRLF + CRLF), HEADER_TIMEOUT)
            except (
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                ConnectionResetError,
            ):
                return

            try:
                first_line = head.split(CRLF, 1)[0]
                parts = first_line.split(b" ")
                if len(parts) < 2:
                    raise ValueError("请求行格式错误")
                method = parts[0].decode("latin-1").upper()
                target = parts[1].decode("latin-1")
                version = parts[2].decode("latin-1") if len(parts) > 2 else "HTTP/1.1"

                if method == "CONNECT":
                    self.stats.requests += 1
                    upstream_writer = await self._do_connect(reader, writer, target)
                elif _is_pac_request(target):
                    await self._serve_pac(writer)
                else:
                    self.stats.requests += 1
                    upstream_writer = await self._do_plain(
                        reader, writer, head, method, target, version
                    )
            except _ProxyError as exc:
                self._log(f"✗ {exc}")
                with contextlib.suppress(Exception):
                    writer.write(_error_response(exc.status, str(exc)))
                    await writer.drain()
            except (ConnectionResetError, BrokenPipeError):
                pass
            except Exception as exc:
                self._log(f"✗ 连接异常 {peer}: {exc}")
        finally:
            if upstream_writer is not None:
                self._release(upstream_writer)
            self._release(writer)

    async def _do_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
    ) -> asyncio.StreamWriter | None:
        try:
            host, port = _split_authority(target, 443)
        except ValueError as exc:
            raise _ProxyError(400, f"CONNECT 目标无效: {target}") from exc

        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        started = time.perf_counter()
        payload, hello_len = (
            await self._read_first_payload(reader) if port == 443 else (b"", 0)
        )

        upstream: tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ip = ""
        first = b""
        mode = "direct"

        try:
            if hello_len:
                ip, upstream, first, mode = await self._open_tls(host, port, payload, hello_len)
            else:
                try:
                    ip, upstream = await self._open_upstream(host, port)
                except _ProxyError as exc:
                    raise _TunnelFailure(str(exc)) from exc
                if payload:
                    upstream[1].write(payload)
                    await upstream[1].drain()
        except _TunnelFailure as exc:
            self._log(f"✗ {host}:{port} 全部尝试失败（{exc}）")
            self.resolver.handshake_failure(host)
            return None

        elapsed = (time.perf_counter() - started) * 1000
        note = "" if mode == "direct" else f", {mode}"
        self._log(f"→ {host}:{port} via {ip}{note} ({elapsed:.0f} ms)")

        sent = len(payload)
        received = len(first)
        try:
            if first:
                writer.write(first)
                await writer.drain()
            more_sent, more_received = await self._pump_both(
                reader, writer, upstream[0], upstream[1]
            )
            sent += more_sent
            received += more_received
        except BaseException:
            self._release(upstream[1])
            raise

        # 客户端发了东西、对端一个字节都没回：典型的握手中断
        if sent and not received and (time.perf_counter() - started) < TUNNEL_ABORT_WINDOW:
            self.resolver.handshake_failure(host, ip)
        return upstream[1]

    async def _read_first_payload(
        self, reader: asyncio.StreamReader
    ) -> tuple[bytes, int]:
        """读客户端的第一份数据，返回 (原始字节, 完整 TLS 握手长度)。

        非 TLS、超时、没收全都按 0 处理，调用方会走原样转发的老路。
        """
        buf = bytearray()
        info: tlsfrag.Hello | None = None
        deadline = time.monotonic() + HELLO_WAIT

        while len(buf) < config.FRAG_HELLO_LIMIT:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(4096), left)
            except (asyncio.TimeoutError, OSError):
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) < 5:
                continue
            info = tlsfrag.parse_client_hello(bytes(buf))
            if info is None or info.complete(len(buf)):
                break

        if not buf:
            return b"", 0
        data = bytes(buf)
        self.stats.bytes_up += len(data)
        if info is not None and info.complete(len(data)):
            return data, info.total
        return data, 0

    def _attempt_plan(self, host: str, candidates: list[str]) -> list[tuple[str, str]]:
        preferred = self.resolver.mode_for(host)
        alts = [m for m in ("deep", "multi", "split", "direct") if m != preferred]
        plan: list[tuple[str, str]] = [(candidates[0], preferred), (candidates[0], alts[0])]
        for index, ip in enumerate(candidates[1:]):
            plan.append((ip, preferred))
            plan.append((ip, alts[(index + 1) % len(alts)]))
        return plan

    async def _open_tls(
        self,
        host: str,
        port: int,
        payload: bytes,
        hello_len: int,
    ) -> tuple[str, tuple[asyncio.StreamReader, asyncio.StreamWriter], bytes, str]:
        """把同一份 ClientHello 在不同地址、不同发法上重放，直到握手真的走通。

        浏览器始终只看到一条连接：中间换地址、换分片方式都在本机完成，
        所以对方丢回来的 RST 不会变成浏览器的 ERR_CONNECTION_RESET。
        """
        hello = payload[:hello_len]
        tail = payload[hello_len:]

        candidates = await self.resolver.candidates(host)
        # 预算从拿到候选地址之后才开始算，否则冷启动的探测会把重试时间吃光
        deadline = time.monotonic() + TUNNEL_BUDGET
        plan = self._attempt_plan(host, candidates) if candidates else []
        flaky = self.resolver.is_flaky(host)
        if flaky and plan:
            self._log(f"↻ {host} 最近不稳定，直接并行抢跑")

        groups = self._attempt_groups(plan, wide=flaky)
        for group in groups:
            left = deadline - time.monotonic()
            if left <= 0.5:
                break
            timeout = min(RACE_TIMEOUT if len(group) > 1 else ATTEMPT_TIMEOUT, left)
            got = await self._race(port, hello, tail, group, timeout)
            if got:
                self.resolver.note_good(host, got[0])
                return got
            self._log(
                f"↻ {host} 这一批没成（{', '.join(f'{ip}/{mode}' for ip, mode in group)}）"
            )
            for ip, _mode in group:
                self.resolver.report_failure(host, ip)

        tried = {ip for group in groups for ip, _ in group}

        # 刚才失败的过程中，后台可能已经重新优选出一批新地址（做过内容校验），
        # 直接拿来抢跑，比再等一次完整探测快得多
        for _ in range(2):
            left = deadline - time.monotonic()
            if left <= 0.5:
                break
            try:
                # 拿候选地址也可能要等优选，别让等待把整个预算吃光
                fresh = [
                    ip
                    for ip in await asyncio.wait_for(
                        self.resolver.candidates(host), timeout=left
                    )
                    if ip not in tried
                ]
            except asyncio.TimeoutError:
                break
            if not fresh:
                break
            tried.update(fresh)
            got = await self._race(
                port, hello, tail,
                [(ip, self.resolver.mode_for(host)) for ip in fresh[:RACE_WIDTH]],
                min(RACE_TIMEOUT, left),
            )
            if got:
                self.resolver.note_good(host, got[0])
                return got
            if len(fresh) <= RACE_WIDTH:
                break

        # 最后一步：强制重新解析一次，再抢最后一把
        left = deadline - time.monotonic()
        if left > 1.0:
            try:
                await asyncio.wait_for(
                    self.resolver.ensure(host, force=True),
                    timeout=min(REFRESH_WAIT, left),
                )
            except Exception:
                pass
            try:
                fresh = await asyncio.wait_for(
                    self.resolver.candidates(host),
                    timeout=max(0.5, deadline - time.monotonic()),
                )
            except asyncio.TimeoutError:
                fresh = []
            got = await self._race(
                port, hello, tail,
                [(ip, self.resolver.mode_for(host)) for ip in fresh[:RACE_WIDTH]],
                max(1.0, min(RACE_TIMEOUT, deadline - time.monotonic())),
            )
            if got:
                self.resolver.note_good(host, got[0])
                return got

        raise _TunnelFailure("地址与发送方式都试过了")

    @staticmethod
    def _attempt_groups(plan: list[tuple[str, str]], *, wide: bool) -> list[list[tuple[str, str]]]:
        groups: list[list[tuple[str, str]]] = []
        rest = list(plan)
        if not wide and rest:
            groups.append(rest[:1])
            rest = rest[1:]
        while rest and len(groups) < 3:
            groups.append(rest[:RACE_WIDTH])
            rest = rest[RACE_WIDTH:]
        return groups

    async def _race(
        self,
        port: int,
        hello: bytes,
        tail: bytes,
        attempts: list[tuple[str, str]],
        timeout: float,
    ) -> tuple[str, tuple[asyncio.StreamReader, asyncio.StreamWriter], bytes, str] | None:
        if not attempts:
            return None
        tasks = [
            asyncio.create_task(self._try_tunnel(port, hello, tail, ip, mode, timeout))
            for ip, mode in attempts
        ]
        try:
            pending = set(tasks)
            deadline = time.monotonic() + timeout + 0.3
            while pending:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                done, pending = await asyncio.wait(
                    pending, timeout=left, return_when=asyncio.FIRST_COMPLETED
                )
                if not done:
                    break
                for task in done:
                    if task.cancelled() or task.exception() is not None:
                        continue
                    result = task.result()
                    if result is not None:
                        return result
            return None
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _try_tunnel(
        self,
        port: int,
        hello: bytes,
        tail: bytes,
        ip: str,
        mode: str,
        timeout: float,
    ) -> tuple[str, tuple[asyncio.StreamReader, asyncio.StreamWriter], bytes, str] | None:
        box: dict[str, object] = {}
        keep = False
        try:
            first = await asyncio.wait_for(
                self._send_hello(box, ip, port, hello, tail, mode), timeout
            )
            writer = box.get("writer")
            if first and writer is not None:
                keep = True
                return ip, (box["reader"], writer), first, mode
            return None
        except (asyncio.TimeoutError, OSError, ValueError):
            return None
        finally:
            if not keep:
                writer = box.get("writer")
                if writer is not None:
                    self._release(writer)

    async def _send_hello(
        self,
        box: dict[str, object],
        ip: str,
        port: int,
        hello: bytes,
        tail: bytes,
        mode: str,
    ) -> bytes:
        reader, writer = await asyncio.open_connection(ip, port)
        box["reader"], box["writer"] = reader, writer
        if mode == "direct":
            writer.write(hello)
            await writer.drain()
        else:
            await tlsfrag.send_chunks(writer, tlsfrag.plan(hello, mode))
        if tail:
            writer.write(tail)
            await writer.drain()

        first = await reader.read(8192)
        if not first or first[0] not in TLS_SERVER_FIRST:
            return b""
        if len(first) >= FLIGHT_MIN:
            return first

        buf = bytearray(first)
        while len(buf) < FLIGHT_MAX:
            try:
                more = await asyncio.wait_for(reader.read(8192), FLIGHT_QUIET)
            except asyncio.TimeoutError:
                break
            except OSError:
                return b""
            if not more:
                return b""
            buf += more
        return bytes(buf)

    async def _do_plain(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        head: bytes,
        method: str,
        target: str,
        version: str,
    ) -> asyncio.StreamWriter:
        parsed = urlsplit(target)
        if not parsed.scheme or not parsed.hostname:
            raise _ProxyError(400, "仅支持代理模式请求（absolute-form URL）")

        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        payload = _rewrite_head(head, method, path, version)
        ip, upstream = await self._open_upstream(host, port)

        self._log(f"→ {method} {host}{path} via {ip}")

        upstream[1].write(payload)
        await upstream[1].drain()
        await self._pump_both(reader, writer, upstream[0], upstream[1])
        return upstream[1]

    def pac_text(self) -> str:
        proxy = f"PROXY 127.0.0.1:{self.port}"
        hosts = all_domains()
        rules: list[str] = []
        for suffix in GITHUB_SUFFIXES:
            rules.append(
                f'  if (shExpMatch(host, "*{suffix}")) return "{proxy}; DIRECT";'
            )
        for domain in sorted(set(hosts)):
            rules.append(f'  if (host === "{domain}") return "{proxy}; DIRECT";')
        return "\n".join(
            [
                "function FindProxyForURL(url, host) {",
                "  host = host.toLowerCase();",
                *rules,
                '  return "DIRECT";',
                "}",
                "",
            ]
        )

    async def _serve_pac(self, writer: asyncio.StreamWriter) -> None:
        body = self.pac_text().encode("utf-8")
        head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/x-ns-proxy-autoconfig\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        writer.write(head + body)
        await writer.drain()

    async def _open_upstream(
        self, host: str, port: int
    ) -> tuple[str, tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        candidates = await self.resolver.candidates(host)
        if not candidates:
            self.resolver.report_failure(host)
            raise _ProxyError(502, f"无法解析 {host}")

        failures = 0
        last_error = ""
        for ip in candidates:
            try:
                upstream = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), CONNECT_TIMEOUT
                )
            except Exception as exc:
                failures += 1
                last_error = f"{ip}: {exc}"
                self._log(f"↻ {host} 的 {ip} 不通，换下一个")
                self.resolver.report_failure(host, ip)
                continue
            if failures:
                self._log(f"✓ {host} 第 {failures + 1} 个候选 {ip} 连接成功")
            self._writers.add(upstream[1])
            return ip, upstream

        raise _ProxyError(
            502, f"连接 {host} 失败（试过 {failures} 个 IP，最后一个：{last_error}）"
        )

    async def _pump_both(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> tuple[int, int]:
        up, down = await asyncio.gather(
            self._pump(client_reader, upstream_writer, upload=True),
            self._pump(upstream_reader, client_writer, upload=False),
        )
        return up, down

    async def _pump(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        *,
        upload: bool,
    ) -> int:
        moved = 0
        try:
            while not self._closing:
                chunk = await src.read(BUF_SIZE)
                if not chunk:
                    break
                moved += len(chunk)
                if upload:
                    self.stats.bytes_up += len(chunk)
                else:
                    self.stats.bytes_down += len(chunk)
                dst.write(chunk)
                await dst.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                if dst.can_write_eof():
                    dst.write_eof()
        return moved

    def _release(self, writer: asyncio.StreamWriter) -> None:
        self._writers.discard(writer)
        with contextlib.suppress(Exception):
            writer.close()


class _ProxyError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class _TunnelFailure(Exception):
    """所有地址与发送方式都没能把隧道建起来。"""


def _is_pac_request(target: str) -> bool:
    path = target
    if "://" in target:
        try:
            path = urlsplit(target).path
        except ValueError:
            return False
    return path.split("?")[0].rstrip("/").endswith("proxy.pac")


def _error_response(status: int, message: str) -> bytes:
    body = f"ghx proxy: {message}\n".encode("utf-8")
    reason = {400: "Bad Request", 502: "Bad Gateway", 504: "Gateway Timeout"}.get(status, "Error")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1")
    return head + body


def _rewrite_head(head: bytes, method: str, path: str, version: str) -> bytes:
    body = head[:-4] if head.endswith(CRLF + CRLF) else head
    lines = body.split(CRLF)
    out = [f"{method} {path} {version}".encode("latin-1", "replace")]
    for line in lines[1:]:
        low = line.lower()
        if low.startswith((b"proxy-connection:", b"proxy-authorization:", b"connection:")):
            continue
        out.append(line)
    out.append(b"Connection: close")
    return CRLF.join(out) + CRLF + CRLF


def _split_authority(target: str, default_port: int) -> tuple[str, int]:
    target = target.strip()
    if not target:
        raise ValueError("空目标")

    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port_text = rest.lstrip(":")
        return host, int(port_text) if port_text else default_port

    host, sep, port_text = target.rpartition(":")
    if sep and port_text.isdigit():
        return host, int(port_text)
    return target, default_port
