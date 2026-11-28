"""Tests du sniffer passif : trames reseau, reassemblage TCP, pcap.

Lancement :  python3 -m unittest discover -s tests -v
"""

import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modbus_decoder import decode_pdu, encode_response_pdu
from recorder import Recorder
from sniffer_engine import (
    StreamAssembler,
    TransactionPairer,
    parse_ethernet,
    parse_ipv4,
    parse_tcp,
    process_pcap_file,
)


def eth(payload, src=b"\x00\x11\x22\x33\x44\x55", dst=b"\x66\x77\x88\x99\xaa\xbb"):
    return dst + src + struct.pack("!H", 0x0800) + payload


def ipv4(src, dst, payload, proto=6):
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto,
                         0, socket_inet_aton(src), socket_inet_aton(dst))
    return header + payload


def socket_inet_aton(ip):
    import socket
    return socket.inet_aton(ip)


def tcp_seg(sport, dport, seq, payload, flags=0x18, ack=1):
    offset_flags = (5 << 12) | flags
    return struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags,
                       8192, 0, 0) + payload


def split_chunks(data, sizes):
    chunks, pos = [], 0
    for size in sizes:
        chunks.append(data[pos:pos + size])
        pos += size
    if pos < len(data):
        chunks.append(data[pos:])
    return [c for c in chunks if c]


class AssemblerTests(unittest.TestCase):
    def build_stream(self, frames, tid_start=1):
        return b"".join(
            struct.pack("!HHHB", tid_start + i, 0, len(pdu) + 1, unit) + pdu
            for i, (unit, pdu) in enumerate(frames))

    def test_in_order_single_segment(self):
        stream = self.build_stream([(1, b"\x03\x00\x64\x00\x02")])
        asm = StreamAssembler()
        asm.next_seq = 1000
        frames = asm.feed(1000, stream)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0], (1, 1, b"\x03\x00\x64\x00\x02"))

    def test_split_across_segments(self):
        stream = self.build_stream([(1, b"\x03\x00\x64\x00\x02")])
        asm = StreamAssembler()
        out = []
        out += asm.feed(1000, stream[:5])
        out += asm.feed(1005, stream[5:])
        self.assertEqual(len(out), 1)

    def test_out_of_order(self):
        stream = self.build_stream([(1, b"\x03\x00\x64\x00\x02")])
        asm = StreamAssembler()
        asm.next_seq = 1000
        out = asm.feed(1010, stream[10:]) + asm.feed(1000, stream[:10])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0][2], b"\x03\x00\x64\x00\x02")

    def test_multiple_frames_one_segment(self):
        stream = self.build_stream([
            (1, b"\x03\x00\x64\x00\x02"),
            (2, b"\x04\x00\x00\x00\x01"),
        ], tid_start=10)
        asm = StreamAssembler()
        frames = asm.feed(5000, stream)
        self.assertEqual([f[0] for f in frames], [10, 11])
        self.assertEqual([f[1] for f in frames], [1, 2])


class MultiSlaveSniffTests(unittest.TestCase):
    """Maître 192.168.1.5 dialoguant avec 3 esclaves sur le port 502."""

    MASTER = "192.168.1.5"
    SLAVES = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    MPORT = 44444

    def build_exchange(self, slave_ip, unit, tid, req_pdu, seq_c, seq_s):
        packets = []
        req_frame = struct.pack("!HHHB", tid, 0, len(req_pdu) + 1, unit) + req_pdu
        resp_pdu = encode_response_pdu(decode_pdu(req_pdu))
        resp_frame = struct.pack("!HHHB", tid, 0, len(resp_pdu) + 1, unit) \
            + resp_pdu
        packets.append(eth(ipv4(self.MASTER, slave_ip,
                                tcp_seg(self.MPORT, 502, seq_c, req_frame))))
        packets.append(eth(ipv4(slave_ip, self.MASTER,
                                tcp_seg(502, self.MPORT, seq_s, resp_frame))))
        return packets, resp_pdu

    def setUp(self):
        self.recorder = Recorder()
        self.engine = type(self)._make_engine(self.recorder)
        self.expected = []
        seq_c = {ip: 1000 for ip in self.SLAVES}
        seq_s = {ip: 5000 for ip in self.SLAVES}
        exchanges = [
            (self.SLAVES[0], 1, 1, struct.pack("!BHH", 0x03, 100, 2)),
            (self.SLAVES[1], 2, 1, struct.pack("!BHH", 0x03, 0, 1)),
            (self.SLAVES[2], 3, 1, struct.pack("!BHH", 0x06, 42, 777)),
            (self.SLAVES[0], 1, 2, struct.pack("!BHH", 0x03, 100, 2)),
        ]
        self.packets = []
        for slave_ip, unit, tid, req_pdu in exchanges:
            pkts, resp_pdu = self.build_exchange(slave_ip, unit, tid, req_pdu,
                                                 seq_c[slave_ip],
                                                 seq_s[slave_ip])
            self.packets += pkts
            self.expected.append((slave_ip, unit, req_pdu, resp_pdu))
            seq_c[slave_ip] += len(req_pdu) + 7
            seq_s[slave_ip] += len(resp_pdu) + 7
        for pkt in self.packets:
            self.engine.process_frame(pkt)

    @classmethod
    def _make_engine(cls, recorder):
        from sniffer_engine import SnifferEngine
        return SnifferEngine(ports=(502,), recorder=recorder)

    def test_all_slaves_captured(self):
        txs = self.recorder.snapshot()
        self.assertEqual(len(txs), 4)
        for tx, (slave_ip, unit, req_pdu, resp_pdu) in zip(txs, self.expected):
            self.assertEqual(tx["unit"], unit)
            self.assertEqual(tx["request"]["pdu_hex"], req_pdu.hex())
            self.assertEqual(tx["response"]["pdu_hex"], resp_pdu.hex())
            self.assertTrue(tx["slave"].startswith(slave_ip + ":"),
                            f"esclave attendu {slave_ip}, obtenu {tx['slave']}")
            self.assertTrue(tx["master"].startswith(self.MASTER + ":"))

    def test_response_values_decoded(self):
        txs = self.recorder.snapshot()
        self.assertEqual(txs[0]["response"]["kind"], "read_response")
        self.assertEqual(txs[2]["request"]["values"], [777])

    def test_non_modbus_traffic_ignored(self):
        count = self.recorder.count()
        self.engine.process_frame(
            eth(ipv4(self.MASTER, "10.0.0.9", tcp_seg(55555, 443, 1, b"\x16\x03"))))
        self.assertEqual(self.recorder.count(), count)

    def test_pcap_roundtrip(self):
        pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for i, pkt in enumerate(self.packets):
            pcap += struct.pack("<IIII", i, 0, len(pkt), len(pkt)) + pkt
        fd, path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            with open(path, "wb") as fh:
                fh.write(pcap)
            recorder2 = Recorder()
            engine2 = type(self)._make_engine(recorder2)
            imported = engine2.import_pcap(path)
            self.assertEqual(imported, 4)
            self.assertEqual(recorder2.snapshot(), self.recorder.snapshot())
        finally:
            os.unlink(path)

    def test_pcap_linux_cooked(self):
        packets_sll = []
        for pkt in self.packets:
            ethertype = struct.unpack("!H", pkt[12:14])[0]
            sll = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, ethertype) \
                + pkt[14:]
            packets_sll.append(sll)
        pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 113)
        for i, pkt in enumerate(packets_sll):
            pcap += struct.pack("<IIII", i, 0, len(pkt), len(pkt)) + pkt
        fd, path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            with open(path, "wb") as fh:
                fh.write(pcap)
            recorder2 = Recorder()
            engine2 = type(self)._make_engine(recorder2)
            self.assertEqual(engine2.import_pcap(path), 4)
        finally:
            os.unlink(path)


class PairerUnitTests(unittest.TestCase):
    def test_unmatched_response_ignored(self):
        pairer = TransactionPairer((502,))
        result = pairer.feed_frame(("c", 1, "s", 502), "resp", 99, 1,
                                   b"\x03\x02\x00\x2a")
        self.assertIsNone(result)
        self.assertEqual(pairer.recorder.count(), 0)

    def test_pending_overflow_cleared(self):
        pairer = TransactionPairer((502,))
        for tid in range(2000):
            pairer.feed_frame(("c", 1, "s", 502), "req", tid, 1,
                              b"\x03\x00\x64\x00\x01")
        self.assertLessEqual(len(pairer.pending[("c", 1, "s", 502)]), 1024)
        self.assertNotIn(0, pairer.pending[("c", 1, "s", 502)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
