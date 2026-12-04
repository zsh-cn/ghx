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


def split_records(data: bytes, cuts: list[int]) -> list[bytes]:
    """按多个切点把一条记录拆成多条，切点必须落在 5 之后、末尾之前。"""
    version = data[1:3]
    marks = sorted({c for c in cuts if 5 < c < len(data)})
    out: list[bytes] = []
    prev = 5
    for mark in marks:
        payload = data[prev:mark]
        out.append(
            RECORD_HANDSHAKE.to_bytes(1, "big")
            + version
            + len(payload).to_bytes(2, "big")
            + payload
        )
        prev = mark
    payload = data[prev:]
    out.append(
        RECORD_HANDSHAKE.to_bytes(1, "big")
        + version
        + len(payload).to_bytes(2, "big")
        + payload
    )
    return out


def _chunks_from(parts: list[bytes]) -> list[tuple[bytes, float]]:
    out: list[tuple[bytes, float]] = []
    for part in parts:
        if part:
            out.append((part, 0.0 if not out else _jitter()))
    return out or []


def plan(data: bytes, mode: str = "split") -> list[tuple[bytes, float]]:
    """把首包排成若干段，每段附带发送前的等待时间（秒）。

    split: 在服务名中间切一刀，分成两条记录、两次发送
    deep : 在服务名里和扩展区各切一刀，三条记录，再把第一条从第 1 字节处岔开
    multi: 两条记录，每条记录内部再随机断开，共四段
    """
    if not data:
        return []

    hello = parse_client_hello(data)
    usable = hello is not None and hello.total == len(data) and hello.has_sni
    if not usable:
        return _byte_chunks(data, mode)

    start, end = hello.sni_start, hello.sni_end
    if end - start < 2:
        return _byte_chunks(data, mode)
    # 切点随机落在服务名内部，避免每次都切在同一位置
    cut = random.randint(start + 1, end - 1)

    if mode == "multi":
        first, second = split_record(data, cut)
        parts: list[bytes] = []
        for record in (first, second):
            if len(record) > 96:
                mark = random.randint(8, len(record) - 8)
                parts.extend([record[:mark], record[mark:]])
            else:
                parts.append(record)
        chunks = _chunks_from(parts)
        return chunks or [(data, 0.0)]

    if mode == "deep":
        tail_cut = min(len(data) - 1, end + random.randint(1, 12))
        records = split_records(data, [cut, tail_cut])
        if len(records) < 3:
            records = split_records(data, [cut])
        chunks = [(records[0][:1], 0.0)]
        chunks.extend(_chunks_from([records[0][1:]] + records[1:]))
        return chunks

    first, second = split_record(data, cut)
    return [(first, 0.0), (second, _jitter())]


def _byte_chunks(data: bytes, mode: str) -> list[tuple[bytes, float]]:
    total = len(data)
    if total < 8:
        return [(data, 0.0)]

    if mode == "multi" and total >= 256:
        cuts = sorted(random.sample(range(32, total - 32), min(4, max(1, total // 128))))
    elif mode == "deep" and total >= 64:
        cuts = [1, total // 2]
    else:
        cuts = [total // 2]

    parts: list[bytes] = []
    prev = 0
    for cut in list(cuts) + [total]:
        parts.append(data[prev:cut])
        prev = cut
    return _chunks_from(parts) or [(data, 0.0)]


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
