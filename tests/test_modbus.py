"""Tests unitaires du decodeur + test d'integration de bout en bout.

Lancement :  python3 -m unittest discover -s tests -v
"""

import json
import os
import socket
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modbus_decoder import (
    ModbusFrameError,
    decode_pdu,
    encode_mbap,
    encode_response_pdu,
    read_frame,
)
from proxy_engine import ProxyEngine, VirtualSlave
from recorder import Recorder
from replay_engine import ReplayEngine


class DecoderTests(unittest.TestCase):
    def test_read_holding_registers(self):
        info = decode_pdu(struct.pack(">BHH", 0x03, 0, 2))
        self.assertEqual(info["kind"], "read")
        self.assertEqual((info["address"], info["quantity"]), (0, 2))
        self.assertEqual(info["name"], "Read Holding Registers")

    def test_write_single_register(self):
        info = decode_pdu(struct.pack(">BHH", 0x06, 10, 1234))
        self.assertEqual(info["kind"], "write")
        self.assertEqual(info["values"], [1234])

    def test_write_multiple_registers_roundtrip(self):
        pdu = struct.pack(">BHHB", 0x10, 5, 2, 4) + struct.pack(">HH", 100, 200)
        info = decode_pdu(pdu)
        resp = encode_response_pdu(info)
        self.assertEqual(resp, struct.pack(">BHH", 0x10, 5, 2))

    def test_exception(self):
        info = decode_pdu(bytes([0x83, 0x02]))
        self.assertEqual(info["exception"], 2)
        self.assertIn("address", info["exception_name"].lower())

    def test_unknown_function(self):
        with self.assertRaises(ModbusFrameError):
            decode_pdu(bytes([0x42]))

    def test_truncated(self):
        with self.assertRaises(ModbusFrameError):
            decode_pdu(bytes([0x03, 0x00]))


class VirtualSlaveTests(unittest.TestCase):
    def setUp(self):
        self.slave = VirtualSlave()
        self.slave.holding_registers[100:104] = [1, 2, 3, 4]

    def test_read_registers(self):
        resp, info = self.slave.handle(1, struct.pack(">BHH", 0x03, 100, 4))
        self.assertEqual(info["values"], [1, 2, 3, 4])
        self.assertEqual(resp[0], 0x03)
        self.assertEqual(resp[1], 8)

    def test_write_then_read(self):
        self.slave.handle(1, struct.pack(">BHH", 0x06, 200, 999))
        _, info = self.slave.handle(1, struct.pack(">BHH", 0x03, 200, 1))
        self.assertEqual(info["values"], [999])

    def test_out_of_range_gives_exception(self):
        resp, _ = self.slave.handle(1, struct.pack(">BHH", 0x03, 9999, 10))
        self.assertEqual(resp[0], 0x83)
        self.assertEqual(resp[1], 0x02)

    def test_coil_write(self):
        self.slave.handle(1, struct.pack(">BHH", 0x05, 3, 0xFF00))
        _, info = self.slave.handle(1, struct.pack(">BHH", 0x01, 3, 1))
        self.assertEqual(info["values"], [1])


class ModbusTestClient:
    """Mini client maitre pour les tests."""

    def __init__(self, port, host="127.0.0.1"):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.next_id = 0

    def request(self, unit, pdu):
        self.next_id += 1
        self.sock.sendall(encode_mbap(self.next_id, unit, pdu))
        frame = read_frame(self.sock)
        if frame is None:
            raise ConnectionError("pas de reponse du serveur")
        txid, runit, resp = frame
        if txid != self.next_id or runit != unit:
            raise ConnectionError("entete MBAP incoherent")
        return resp

    def close(self):
        self.sock.close()


class EndToEndTests(unittest.TestCase):
    """Scenario complet : maitre -> proxy (capture) -> rejeu."""

    @classmethod
    def setUpClass(cls):
        cls.replay = None
        cls.recorder = Recorder()
        cls.proxy = ProxyEngine(15020, recorder=cls.recorder)
        cls.proxy.start()
        time.sleep(0.2)

        client = ModbusTestClient(15020)
        client.request(1, struct.pack(">BHH", 0x03, 100, 4))
        client.request(1, struct.pack(">BHH", 0x06, 100, 42))
        client.request(1, struct.pack(">BHH", 0x03, 100, 4))
        client.request(2, struct.pack(">BHH", 0x04, 0, 2))
        client.request(1, struct.pack(">BHH", 0x05, 7, 0xFF00))
        client.request(1, struct.pack(">BHH", 0x01, 7, 1))
        client.request(1, struct.pack(">BHHB", 0x10, 50, 2, 4)
                       + struct.pack(">HH", 17, 34))
        client.request(1, struct.pack(">BHH", 0x03, 50, 2))
        client.close()
        time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        if cls.replay:
            cls.replay.stop()

    def test_01_recording_captured(self):
        txs = self.recorder.snapshot()
        self.assertEqual(len(txs), 8)
        self.assertEqual(txs[1]["request"]["fc"], 6)
        self.assertEqual(txs[2]["response"]["values"], [42, 0, 0, 0])
        self.assertEqual(txs[3]["unit"], 2)

    def test_02_save_and_load(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            self.recorder.save(path)
            loaded = Recorder.load(path)
            self.assertEqual(len(loaded.snapshot()), 8)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertIn("meta", data)
            self.assertIn("transactions", data)
        finally:
            os.unlink(path)

    def test_03_replay_reproduces_responses(self):
        type(self).replay = ReplayEngine(15021, self.recorder, mode="sequence")
        self.replay.start()
        time.sleep(0.2)

        client = ModbusTestClient(15021)
        self.addCleanup(client.close)
        for tx in self.recorder.snapshot():
            resp = client.request(tx["unit"],
                                  bytes.fromhex(tx["request"]["pdu_hex"]))
            self.assertEqual(resp, bytes.fromhex(tx["response"]["pdu_hex"]),
                             f"reponse differente pour {tx['request']}")
        self.assertEqual(self.replay.served_count, 8)

    def test_04_replay_unknown_request_gives_exception(self):
        if not (type(self).replay and self.replay.running):
            self.skipTest("serveur de rejeu non demarre")
        client = ModbusTestClient(15021)
        self.addCleanup(client.close)
        resp = client.request(1, struct.pack(">BHH", 0x03, 900, 1))
        self.assertEqual(resp[0], 0x83)
        self.assertEqual(resp[1], 0x02)

    def test_05_replay_match_mode(self):
        replay = ReplayEngine(15022, self.recorder, mode="match")
        replay.start()
        self.addCleanup(replay.stop)
        time.sleep(0.2)

        client = ModbusTestClient(15022)
        self.addCleanup(client.close)
        first = self.recorder.snapshot()[0]
        resp = client.request(first["unit"],
                              bytes.fromhex(first["request"]["pdu_hex"]))
        self.assertEqual(resp, bytes.fromhex(first["response"]["pdu_hex"]))
        unknown = client.request(1, struct.pack(">BHH", 0x03, 500, 1))
        self.assertEqual(unknown[0], 0x83)


if __name__ == "__main__":
    unittest.main(verbosity=2)
