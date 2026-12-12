from __future__ import annotations

import asyncio
import socket
import struct
import unittest

import config
import dnsserver
from dnsclient import DnsError, _build_query, _skip_name


def _answer_addresses(packet: bytes) -> list[str]:
    if len(packet) < 12:
        return []
    questions = struct.unpack(">H", packet[4:6])[0]
    answers = struct.unpack(">H", packet[6:8])[0]
    pos = 12
    for _ in range(questions):
        _, pos = _skip_name(packet, pos)
        pos += 4
    found: list[str] = []
    for _ in range(answers):
        _, pos = _skip_name(packet, pos)
        rtype, _rclass, _ttl, length = struct.unpack(">HHIH", packet[pos : pos + 10])
        pos += 10
        if rtype == 1 and length == 4:
            found.append(socket.inet_ntoa(packet[pos : pos + 4]))
        pos += length
    return found


def _free_port() -> int:
    for _ in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                tcp.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise RuntimeError("找不到 UDP/TCP 都可用的端口")


class BuildAnswerTest(unittest.TestCase):
    def test_a_record_points_to_loopback(self) -> None:
        _tid, query = _build_query("github.com")
        packet = dnsserver.build_answer(query)
        self.assertEqual(struct.unpack(">H", packet[6:8])[0], 1)
        self.assertEqual(_answer_addresses(packet), ["127.0.0.1"])
        self.assertEqual(packet[2] & 0x80, 0x80, "QR 位应当置上")

    def test_aaaa_returns_empty_answer(self) -> None:
        _tid, query = _build_query("github.com", 28)
        packet = dnsserver.build_answer(query)
        self.assertEqual(struct.unpack(">H", packet[6:8])[0], 0)
        self.assertEqual(struct.unpack(">H", packet[2:4])[0] & 0xF, 0)

    def test_truncated_query_is_servfail(self) -> None:
        self.assertEqual(dnsserver.build_answer(b"\x01\x02"), b"")
        packet = dnsserver.build_error(b"\x12\x34\x01\x00")
        self.assertEqual(packet[:2], b"\x12\x34")
        self.assertEqual(struct.unpack(">H", packet[2:4])[0] & 0xF, 2)

    def test_unparsable_question_gets_format_error(self) -> None:
        query = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x05ab"
        packet = dnsserver.build_answer(query)
        self.assertEqual(struct.unpack(">H", packet[2:4])[0] & 0xF, 1)


class UpstreamListTest(unittest.TestCase):
    def test_loopback_and_duplicates_are_dropped(self) -> None:
        clean = dnsserver.DnsInterceptor._clean_upstreams(
            ["127.0.0.1", "192.168.1.1", "192.168.1.1", "not-an-ip", ""]
        )
        self.assertEqual(clean[0], "192.168.1.1")
        self.assertNotIn("127.0.0.1", clean)
        self.assertIn("223.5.5.5", clean)


class InterceptTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.port = _free_port()
        self.domain_set = config.DomainSet()
        self.interceptor = dnsserver.DnsInterceptor(
            self.domain_set, upstreams=("192.168.1.1",), port=self.port
        )

        async def fake_forward(_upstream: str, query: bytes) -> bytes:
            return dnsserver.build_answer(query, "9.9.9.9")

        self.interceptor._forward_one = fake_forward
        self.assertTrue(await self.interceptor.start(), self.interceptor.last_error)
        self.loop = asyncio.get_running_loop()

    async def asyncTearDown(self) -> None:
        await self.interceptor.stop()

    async def _udp(self, name: str, qtype: int = 1) -> bytes:
        _tid, query = _build_query(name, qtype)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await self.loop.sock_sendto(sock, query, ("127.0.0.1", self.port))
            data, _addr = await asyncio.wait_for(
                self.loop.sock_recvfrom(sock, 4096), 3
            )
        finally:
            sock.close()
        return data

    async def test_matched_name_is_intercepted(self) -> None:
        packet = await self._udp("github.com")
        self.assertEqual(_answer_addresses(packet), ["127.0.0.1"])
        packet = await self._udp("someone.github.io")
        self.assertEqual(_answer_addresses(packet), ["127.0.0.1"])
        packet = await self._udp("github.com", 28)
        self.assertEqual(_answer_addresses(packet), [])
        self.assertEqual(self.interceptor.intercepted, 3)

    async def test_other_names_are_forwarded(self) -> None:
        packet = await self._udp("example.com")
        self.assertEqual(_answer_addresses(packet), ["9.9.9.9"])
        self.assertGreaterEqual(self.interceptor.forwarded, 1)

    async def test_ssh_fallback_name_is_not_intercepted(self) -> None:
        packet = await self._udp("ssh.github.com")
        self.assertEqual(_answer_addresses(packet), ["9.9.9.9"])

    async def test_tcp_query(self) -> None:
        _tid, query = _build_query("raw.githubusercontent.com")
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(struct.pack(">H", len(query)) + query)
            await writer.drain()
            size = struct.unpack(">H", await reader.readexactly(2))[0]
            packet = await reader.readexactly(size)
        finally:
            writer.close()
            await asyncio.sleep(0.02)
        self.assertEqual(_answer_addresses(packet), ["127.0.0.1"])


class MalformedTest(unittest.TestCase):
    def test_empty_query_raises(self) -> None:
        with self.assertRaises(DnsError):
            dnsserver._question(b"")


if __name__ == "__main__":
    unittest.main()
