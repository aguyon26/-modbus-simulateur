"""Proxy Modbus TCP avec capture, et esclave virtuel integre.

Le proxy s'intercale entre un maitre et un esclave :
  maitre -> proxy (capture) -> esclave reel
Si aucun esclave amont n'est configure, un esclave virtuel integre
repond aux requetes, ce qui permet de tester sans materiel.
"""

import socket
import struct
import threading

from modbus_decoder import (
    ModbusFrameError,
    decode_pdu,
    encode_exception_pdu,
    encode_mbap,
    encode_response_pdu,
    read_frame,
)
from recorder import Recorder

VIRTUAL_BLOCK_SIZE = 1000


class VirtualSlave:
    """Esclave Modbus virtuel avec 4 zones memoire."""

    def __init__(self, unit=1):
        self.unit = unit
        self.lock = threading.Lock()
        self.coils = [0] * VIRTUAL_BLOCK_SIZE
        self.discrete_inputs = [0] * VIRTUAL_BLOCK_SIZE
        self.holding_registers = [0] * VIRTUAL_BLOCK_SIZE
        self.input_registers = [0] * VIRTUAL_BLOCK_SIZE

    def handle(self, unit, pdu):
        try:
            info = self._dispatch(pdu)
        except ModbusFrameError as exc:
            return encode_exception_pdu(pdu[0], 0x03), {"error": str(exc)}
        except (struct.error, IndexError):
            return encode_exception_pdu(pdu[0], 0x02), {"error": "adresse invalide"}
        return encode_response_pdu(info), info

    def _dispatch(self, pdu):
        fc = pdu[0]
        zones = {
            0x01: self.coils,
            0x02: self.discrete_inputs,
            0x03: self.holding_registers,
            0x04: self.input_registers,
        }
        if fc in zones:
            if len(pdu) < 5:
                raise ModbusFrameError("requete tronquee")
            addr, qty = struct.unpack(">HH", pdu[1:5])
            with self.lock:
                self._check_range(zones[fc], addr, qty)
                values = zones[fc][addr:addr + qty]
            return {"fc": fc, "address": addr, "quantity": qty, "values": values}

        if fc in (0x05, 0x06):
            if len(pdu) < 5:
                raise ModbusFrameError("requete tronquee")
            addr, value = struct.unpack(">HH", pdu[1:5])
            zone = self.coils if fc == 0x05 else self.holding_registers
            with self.lock:
                self._check_range(zone, addr, 1)
                zone[addr] = 1 if (fc == 0x05 and value == 0xFF00) else value
            return {"fc": fc, "address": addr, "quantity": 1,
                    "values": [zone[addr]]}

        if fc in (0x0F, 0x10):
            if len(pdu) < 6:
                raise ModbusFrameError("requete tronquee")
            addr, qty, byte_count = struct.unpack(">HHB", pdu[1:6])
            zone = self.coils if fc == 0x0F else self.holding_registers
            with self.lock:
                self._check_range(zone, addr, qty)
                for i in range(qty):
                    if fc == 0x0F:
                        zone[addr + i] = 1 if (pdu[6 + i // 8] >> (i % 8)) & 1 else 0
                    else:
                        zone[addr + i] = struct.unpack(
                            ">H", pdu[6 + 2 * i:8 + 2 * i])[0]
            return {"fc": fc, "address": addr, "quantity": qty,
                    "values": zone[addr:addr + qty]}

        raise ModbusFrameError(f"code fonction non supporte : 0x{fc:02X}")

    @staticmethod
    def _check_range(zone, addr, qty):
        if qty < 1 or addr + qty > len(zone):
            raise IndexError("adresse hors limites")


class ProxyEngine:
    """Serveur TCP de capture, avec rejeu en direct ou esclave virtuel."""

    def __init__(self, listen_port, upstream_host=None, upstream_port=None,
                 recorder=None):
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.recorder = recorder or Recorder()
        self.virtual_slave = VirtualSlave() if upstream_host is None else None
        self._server = None
        self._thread = None
        self._lock = threading.Lock()
        self.running = False
        self.error = None
        self.client_count = 0

    def start(self):
        with self._lock:
            if self.running:
                return
            self._server = socket.create_server(("0.0.0.0", self.listen_port))
            self.running = True
            self.error = None
            self._thread = threading.Thread(target=self._accept_loop, daemon=True)
            self._thread.start()
            self.recorder.set_meta(
                source="proxy",
                listen_port=self.listen_port,
                upstream=(f"{self.upstream_host}:{self.upstream_port}"
                          if self.upstream_host else "esclave virtuel"),
            )

    def stop(self):
        with self._lock:
            self.running = False
            if self._server:
                self._server.close()
                self._server = None

    def _accept_loop(self):
        while self.running:
            try:
                client, addr = self._server.accept()
            except OSError:
                break
            self.client_count += 1
            threading.Thread(
                target=self._handle_client, args=(client, addr), daemon=True
            ).start()

    def _handle_client(self, client, addr):
        upstream = None
        try:
            if self.upstream_host:
                upstream = socket.create_connection(
                    (self.upstream_host, self.upstream_port), timeout=5)
            while self.running:
                frame = read_frame(client)
                if frame is None:
                    break
                _, unit, request_pdu = frame
                request_info = self._safe_decode(request_pdu, is_response=False)

                response_pdu = self._forward(unit, request_pdu, upstream)
                response_info = self._safe_decode(response_pdu, is_response=True)

                self.recorder.add(unit, request_pdu, response_pdu,
                                  request_info, response_info)
                client.sendall(encode_mbap(frame[0], unit, response_pdu))
        except (ModbusFrameError, OSError, struct.error):
            pass
        finally:
            if upstream:
                upstream.close()
            client.close()

    def _forward(self, unit, request_pdu, upstream):
        if upstream is not None:
            upstream.sendall(encode_mbap(0, unit, request_pdu))
            frame = read_frame(upstream)
            if frame is None:
                raise OSError("esclave amont deconnecte")
            return frame[2]
        return self.virtual_slave.handle(unit, request_pdu)[0]

    @staticmethod
    def _safe_decode(pdu, is_response=False):
        try:
            return decode_pdu(pdu, is_response=is_response)
        except ModbusFrameError:
            return {"error": "trame non decodee", "fc": pdu[0] if pdu else None}
