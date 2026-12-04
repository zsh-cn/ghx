from __future__ import annotations

import asyncio
import random
import ssl
from dataclasses import dataclass

import config

RECORD_HANDSHAKE = 0x16
HANDSHAKE_CLIENT_HELLO = 0x01
EXT_SERVER_NAME = 0x0000
SNI_TYPE_HOST = 0x00


@dataclass(slots=True)
class Hello:
    total: int
    sni: str = ""
    sni_start: int = 0
    sni_end: int = 0

    @property
    def has_sni(self) -> bool:
        return self.sni_end > self.sni_start

    def complete(self, length: int) -> bool:
        return length >= self.total


def parse_client_hello(data: bytes) -> Hello | None:
    """解析 TLS ClientHello，定位 SNI 字段的字节区间。

    返回 None 表示不是 TLS 握手（或格式无法识别），调用方应原样转发。
    返回的 total 可能大于 len(data)，表示握手包还没收全。
    """
    if len(data) < 5:
        return None
    if data[0] != RECORD_HANDSHAKE or data[1] != 0x03:
        return None

    rec_len = int.from_bytes(data[3:5], "big")
    if rec_len <= 0:
        return None
    total = 5 + rec_len
    if len(data) < total:
        return Hello(total=total)

    body = data[5:total]
    if len(body) < 4 or body[0] != HANDSHAKE_CLIENT_HELLO:
        return None

    hs_len = int.from_bytes(body[1:4], "big")
    if hs_len + 4 > len(body):
        # 握手消息跨了多条记录，退回按字节切分的策略
        return Hello(total=total)

    try:
        sni_start, sni_end = _locate_sni(body, hs_len)
    except (IndexError, ValueError):
        return Hello(total=total)

    sni = body[sni_start:sni_end].decode("ascii", "replace") if sni_end > sni_start else ""
    return Hello(
        total=total,
        sni=sni,
        sni_start=5 + sni_start,
        sni_end=5 + sni_end,
    )


def _locate_sni(body: bytes, hs_len: int) -> tuple[int, int]:
    pos = 4
    pos += 2  # legacy_version
    pos += 32  # random

    sid_len = body[pos]
    pos += 1 + sid_len

    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2 + cs_len

    cm_len = body[pos]
    pos += 1 + cm_len

    if pos + 2 > len(body):
        return 0, 0
    ext_total = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = min(len(body), pos + ext_total)

    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
        data_start = pos + 4
        data_end = data_start + ext_len
        if data_end > end:
            break
        if ext_type == EXT_SERVER_NAME:
            if data_start + 5 > data_end:
                return 0, 0
            name_type = body[data_start + 2]
            name_len = int.from_bytes(body[data_start + 3:data_start + 5], "big")
            name_start = data_start + 5
            if name_type != SNI_TYPE_HOST or name_len <= 0:
                return 0, 0
            if name_start + name_len > data_end:
                return 0, 0
            return name_start, name_start + name_len
        pos = data_end

    return 0, 0


def _jitter() -> float:
    low, high = config.FRAG_DELAY_MS
    return random.uniform(low, high) / 1000.0


def split_record(data: bytes, cut: int) -> tuple[bytes, bytes]:
    """把一条 TLS 记录在 cut 处拆成两条记录（握手消息本身保持不变）。"""
    version = data[1:3]
    head, tail = data[5:cut], data[cut:]
    first = RECORD_HANDSHAKE.to_bytes(1, "big") + version + len(head).to_bytes(2, "big") + head
    second = RECORD_HANDSHAKE.to_bytes(1, "big") + version + len(tail).to_bytes(2, "big") + tail
    return first, second


def plan(data: bytes, mode: str = "split") -> list[tuple[bytes, float]]:
    """把首包排成若干段，每段附带发送前的等待时间（秒）。"""
    if not data:
        return []

    hello = parse_client_hello(data)
    usable = (
        hello is not None
        and hello.total == len(data)
        and hello.has_sni
    )
    if not usable:
        return _byte_chunks(data, mode)

    name_from, name_to = hello.sni_start, hello.sni_end
    cut = name_from + max(1, (name_to - name_from) // 2)
    if cut <= 5 or cut >= len(data):
        return _byte_chunks(data, mode)

    first, second = split_record(data, cut)
    if mode == "deep" and len(first) > 1:
        return [
            (first[:1], 0.0),
            (first[1:], _jitter()),
            (second, _jitter()),
        ]
    return [(first, 0.0), (second, _jitter())]


def _byte_chunks(data: bytes, mode: str) -> list[tuple[bytes, float]]:
    total = len(data)
    if total < 64 or mode != "deep":
        cut = max(1, total // 2)
        parts = [data[:cut], data[cut:]]
    else:
        parts = [data[:1], data[1:total // 2], data[total // 2:]]
    out: list[tuple[bytes, float]] = []
    for index, part in enumerate(parts):
        if part:
            out.append((part, 0.0 if index == 0 else _jitter()))
    return out or [(data, 0.0)]


async def send_chunks(
    writer: asyncio.StreamWriter, chunks: list[tuple[bytes, float]]
) -> None:
    for payload, delay in chunks:
        if delay:
            await asyncio.sleep(delay)
        writer.write(payload)
        await writer.drain()


def outbound_hello(
    ctx: ssl.SSLContext, domain: str
) -> tuple[ssl.SSLObject, ssl.MemoryBIO, ssl.MemoryBIO, bytes]:
    """借用标准库生成一份真实的 ClientHello，供探测时自行控制发送节奏。"""
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=domain)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return obj, incoming, outgoing, outgoing.read()
