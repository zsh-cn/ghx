from __future__ import annotations
import asyncio
import contextlib
import ssl
import config
BUF_SIZE = config.BUF_SIZE


class NotTlsError(Exception):
    pass


def parse_client_hello(data: bytes) -> tuple[bool, str]:
    if len(data) < 5:
        return False, ""
    if data[0] != 0x16 or data[1] != 0x03:
        raise NotTlsError("不是 TLS 记录")
    record_len = int.from_bytes(data[3:5], "big")
    end = 5 + record_len
    if len(data) < end:
        return False, ""
    body = data[5:end]
    if len(body) < 4 or body[0] != 0x01:
        raise NotTlsError("不是 ClientHello")
    try:
        return True, _read_sni(body[4:])
    except (IndexError, ValueError):
        return True, ""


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
    __slots__ = ("reader", "writer", "ctx", "_incoming", "_outgoing", "_obj", "_eof")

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

    async def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def _feed(self, timeout: float | None) -> bool:
        if self._eof:
            return False
        read = self.reader.read(BUF_SIZE)
        chunk = await (asyncio.wait_for(read, timeout) if timeout else read)
        if not chunk:
            self._eof = True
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
        while True:
            try:
                data = self._obj.read(size)
                if data:
                    return data
                if self._eof:
                    return b""
                await self._flush()
                if not await self._feed(None):
                    with contextlib.suppress(Exception):
                        return self._obj.read(size)
                    return b""
            except ssl.SSLWantReadError:
                await self._flush()
                await self._feed(None)
            except ssl.SSLWantWriteError:
                await self._flush()
            except (ssl.SSLEOFError, ssl.SSLZeroReturnError, OSError):
                return b""

    async def write(self, data: bytes) -> None:
        if not data:
            return
        for _ in range(8):
            try:
                self._obj.write(data)
                await self._flush()
                return
            except ssl.SSLWantWriteError:
                await self._flush()
            except ssl.SSLWantReadError:
                await self._flush()
                await self._feed(None)
        raise ConnectionError("TLS 写不出去")

    async def drain(self) -> None:
        await self._flush()

    def peer_cert(self) -> dict:
        with contextlib.suppress(Exception):
            return self._obj.getpeercert() or {}
        return {}

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self._flush()
        with contextlib.suppress(Exception):
            self.writer.close()


class Conn:
    __slots__ = ("reader", "writer", "tls", "host", "port", "_buf", "_closed")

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
        self._buf = bytearray()
        self._closed = False

    @property
    def peer(self) -> str:
        info = self.writer.get_extra_info("peername")
        return f"{info[0]}:{info[1]}" if info else "?"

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
                raise ConnectionResetError("连接已关闭")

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

    async def write(self, data: bytes) -> None:
        if self.tls is not None:
            await self.tls.write(data)
        else:
            self.writer.write(data)
            await self.writer.drain()

    async def drain(self) -> None:
        if self.tls is not None:
            await self.tls.drain()
        else:
            with contextlib.suppress(Exception):
                await self.writer.drain()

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
