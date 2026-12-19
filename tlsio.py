from __future__ import annotations
import asyncio
import contextlib
import ssl
import config
BUF_SIZE = config.BUF_SIZE
class NotTlsError(Exception):
    pass
class PeerClosedError(ConnectionError):
    pass
MAX_TLS_RECORD = 16 * 1024 + 2048
def parse_client_hello(data: bytes) -> tuple[bool, str]:
    if len(data) < 5:
        return False, ""
    if data[0] != 0x16 or data[1] != 0x03:
        raise NotTlsError("不是 TLS 记录")
    payload = bytearray()
    pos = 0
    total = len(data)
    while pos + 5 <= total:
        if data[pos] != 0x16 or data[pos + 1] != 0x03:
            raise NotTlsError("不是 TLS 记录")
        record_len = int.from_bytes(data[pos + 3 : pos + 5], "big")
        if record_len <= 0 or record_len > MAX_TLS_RECORD:
            raise NotTlsError("TLS 记录长度异常")
        body_start = pos + 5
        body_end = body_start + record_len
        if body_end > total:
            available = data[body_start:]
            if available:
                if not payload and available[0] != 0x01:
                    raise NotTlsError("不是 ClientHello")
                payload += available
            return False, ""
        body = data[body_start:body_end]
        if not payload and (not body or body[0] != 0x01):
            raise NotTlsError("不是 ClientHello")
        payload += body
        if len(payload) >= 4:
            need = 4 + int.from_bytes(payload[1:4], "big")
            if len(payload) >= need:
                try:
                    return True, _read_sni(bytes(payload[4:need]))
                except (IndexError, ValueError):
                    return True, ""
        pos = body_end
    return False, ""
def _read_sni(body: bytes) -> str:
    pos = 0
    def take(count: int) -> bytes:
        nonlocal pos
        if pos + count > len(body):
            raise IndexError("ClientHello 长度不足")
        chunk = body[pos:pos + count]
        pos += count
        return chunk
    def u8() -> int:
        return take(1)[0]
    def u16() -> int:
        return int.from_bytes(take(2), "big")
    take(2)
    take(32)
    take(u8())
    take(u16())
    take(u8())
    if pos >= len(body):
        return ""
    ext_total = u16()
    ext_end = min(pos + ext_total, len(body))
    while pos + 4 <= ext_end:
        ext_type = u16()
        ext_len = u16()
        if pos + ext_len > ext_end:
            break
        if ext_type == 0:
            names_end = pos + ext_len
            names_len = u16()
            names_end = min(pos + names_len, names_end)
            while pos + 3 <= names_end:
                name_type = u8()
                name_len = u16()
                raw = take(name_len)
                try:
                    name = raw.decode("ascii")
                except UnicodeDecodeError:
                    name = raw.decode("utf-8", "replace")
                if name_type == 0:
                    return name.strip().lower().rstrip(".")
            break
        pos += ext_len
    return ""
class TlsStream:
    __slots__ = (
        "reader",
        "writer",
        "ctx",
        "_incoming",
        "_outgoing",
        "_obj",
        "_eof",
        "_pending",
        "_close_reason",
    )
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ctx: ssl.SSLContext,
        *,
        server_side: bool,
        server_hostname: str | None = None,
        initial: bytes = b"",
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.ctx = ctx
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        if initial:
            self._incoming.write(initial)
        self._obj = ctx.wrap_bio(
            self._incoming,
            self._outgoing,
            server_side=server_side,
            server_hostname=server_hostname,
        )
        self._eof = False
        self._pending = bytearray()
        self._close_reason = ""
    @property
    def buffered(self) -> int:
        return len(self._pending)
    @property
    def close_reason(self) -> str:
        return self._close_reason
    async def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()
    async def _write_all(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            try:
                sent = self._obj.write(view)
            except ssl.SSLWantWriteError:
                await self._flush()
                continue
            except ssl.SSLWantReadError:
                await self._flush()
                await self._feed(None)
                continue
            if sent <= 0:
                raise ConnectionError("TLS 写不出去")
            view = view[sent:]
        await self._flush()
    async def _feed(self, timeout: float | None) -> bool:
        if self._eof:
            return False
        read = self.reader.read(BUF_SIZE)
        try:
            chunk = await (asyncio.wait_for(read, timeout) if timeout else read)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            self._eof = True
            self._close_reason = "reset"
            with contextlib.suppress(Exception):
                self._incoming.write_eof()
            raise ConnectionResetError(f"上游连接被重置：{exc}") from exc
        except OSError as exc:
            self._eof = True
            self._close_reason = "reset"
            with contextlib.suppress(Exception):
                self._incoming.write_eof()
            raise ConnectionResetError(f"上游连接异常：{exc}") from exc
        if not chunk:
            self._eof = True
            if self._close_reason != "reset":
                self._close_reason = "closed"
            self._incoming.write_eof()
            return False
        self._incoming.write(chunk)
        return True
    async def handshake(self, timeout: float = config.TLS_HANDSHAKE_TIMEOUT) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            try:
                self._obj.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                left = deadline - loop.time()
                if left <= 0:
                    raise asyncio.TimeoutError("TLS 握手超时")
                if not await self._feed(left):
                    raise ConnectionError("对端在握手阶段断开")
            except ssl.SSLWantWriteError:
                await self._flush()
    async def read(self, size: int = BUF_SIZE) -> bytes:
        if self._pending:
            await self.flush()
        while True:
            try:
                data = self._obj.read(size)
                if data:
                    return data
                self._eof = True
                if self._close_reason != "reset":
                    self._close_reason = "closed"
                return b""
            except ssl.SSLWantReadError:
                await self._flush()
                await self._feed(None)
            except ssl.SSLWantWriteError:
                await self._flush()
            except ssl.SSLZeroReturnError:
                self._eof = True
                self._close_reason = "closed"
                return b""
            except ssl.SSLEOFError as exc:
                if self._eof:
                    if self._close_reason != "reset":
                        self._close_reason = "closed"
                    return b""
                self._eof = True
                self._close_reason = "reset"
                raise ConnectionResetError("TLS 连接被对端中断") from exc
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                self._eof = True
                self._close_reason = "reset"
                raise
            except ssl.SSLError as exc:
                self._eof = True
                self._close_reason = "reset"
                raise ConnectionResetError(f"TLS 连接异常：{exc}") from exc
            except OSError as exc:
                self._eof = True
                self._close_reason = "reset"
                raise ConnectionResetError(f"连接异常：{exc}") from exc
    async def write(self, data: bytes, *, flush: bool = True) -> None:
        if not data:
            return
        if not flush:
            self._pending += data
            if len(self._pending) < config.WRITE_BATCH:
                return
            batch = bytes(self._pending)
            self._pending.clear()
            await self._write_all(batch)
            return
        if self._pending:
            data = bytes(self._pending) + data
            self._pending.clear()
        await self._write_all(data)
    async def flush(self) -> None:
        if self._pending:
            batch = bytes(self._pending)
            self._pending.clear()
            await self._write_all(batch)
        await self._flush()
    async def drain(self) -> None:
        await self.flush()
    def peer_cert(self) -> dict:
        with contextlib.suppress(Exception):
            return self._obj.getpeercert() or {}
        return {}
    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self.flush()
        with contextlib.suppress(Exception):
            self._obj.unwrap()
        with contextlib.suppress(Exception):
            await self._flush()
        with contextlib.suppress(Exception):
            self.writer.close()
class Conn:
    __slots__ = (
        "reader",
        "writer",
        "tls",
        "host",
        "port",
        "peer_ip",
        "_buf",
        "_closed",
        "pooled",
        "uses",
        "created",
        "last_used",
    )
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        tls: TlsStream | None = None,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.tls = tls
        self.host = ""
        self.port = 0
        self.peer_ip = ""
        self._buf = bytearray()
        self._closed = False
        self.pooled = False
        self.uses = 0
        self.created = 0.0
        self.last_used = 0.0
    @property
    def peer(self) -> str:
        info = self.writer.get_extra_info("peername")
        return f"{info[0]}:{info[1]}" if info else "?"
    @property
    def closed(self) -> bool:
        if self._closed:
            return True
        transport = self.writer.transport
        return transport is None or transport.is_closing()
    async def _fill(self, timeout: float | None) -> bool:
        read = self.tls.read() if self.tls is not None else self.reader.read(BUF_SIZE)
        chunk = await (asyncio.wait_for(read, timeout) if timeout else read)
        if not chunk:
            return False
        self._buf += chunk
        return True
    async def read_until(
        self, sep: bytes, limit: int = config.MAX_HEADER, timeout: float | None = None
    ) -> bytes:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout if timeout else None
        while True:
            index = self._buf.find(sep)
            if index >= 0:
                end = index + len(sep)
                if end > limit:
                    raise ValueError("请求头过长")
                data = bytes(self._buf[:end])
                del self._buf[:end]
                return data
            if len(self._buf) > limit:
                raise ValueError("请求头过长")
            left = None if deadline is None else deadline - loop.time()
            if left is not None and left <= 0:
                raise asyncio.TimeoutError
            if not await self._fill(left):
                data = bytes(self._buf)
                self._buf.clear()
                if data:
                    return data
                raise PeerClosedError("连接已关闭")
    async def read_some(self, size: int = BUF_SIZE, timeout: float | None = None) -> bytes:
        if self._buf:
            data = bytes(self._buf[:size])
            del self._buf[:size]
            return data
        if self.tls is not None:
            return await (
                asyncio.wait_for(self.tls.read(size), timeout) if timeout else self.tls.read(size)
            )
        return await (
            asyncio.wait_for(self.reader.read(size), timeout)
            if timeout
            else self.reader.read(size)
        )
    def feed(self, data: bytes) -> None:
        if data:
            self._buf[:0] = data
    async def write(self, data: bytes, *, flush: bool = True) -> None:
        if self.tls is not None:
            await self.tls.write(data, flush=flush)
        else:
            self.writer.write(data)
            if flush:
                await self.writer.drain()
    @property
    def buffered(self) -> int:
        if self.tls is not None:
            return self.tls.buffered
        transport = self.writer.transport
        if transport is None:
            return 0
        with contextlib.suppress(Exception):
            return int(transport.get_write_buffer_size())
        return 0
    async def flush(self) -> None:
        if self.tls is not None:
            await self.tls.flush()
        else:
            with contextlib.suppress(Exception):
                await self.writer.drain()
    async def drain(self) -> None:
        await self.flush()
    async def write_eof(self) -> None:
        if self.tls is not None or self._closed:
            return
        with contextlib.suppress(Exception):
            if self.writer.can_write_eof():
                self.writer.write_eof()
                await self.writer.drain()
    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.tls is not None:
            await self.tls.close()
        else:
            with contextlib.suppress(Exception):
                self.writer.close()
    def abort(self) -> None:
        self._closed = True
        with contextlib.suppress(Exception):
            transport = self.writer.transport
            if transport is not None and not transport.is_closing():
                transport.abort()
