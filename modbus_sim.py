#!/usr/bin/env python3
"""Simulateur Modbus TCP — Capture & Rejeu (version mono-fichier).

Executable autonome, sans dependance : Python 3.8+ suffit.

  python3 modbus_sim.py              # tableau de bord sur http://localhost:8080
  python3 modbus_sim.py --port 9000

Genere par build_singlefile.py — ne pas modifier a la main.
"""

import argparse
import json
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

"""Decodage / encodage des trames Modbus TCP (MBAP + PDU)."""

import struct

FUNCTION_NAMES = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
}

EXCEPTION_NAMES = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Server Device Failure",
    0x05: "Acknowledge",
    0x06: "Server Device Busy",
    0x08: "Memory Parity Error",
    0x0A: "Gateway Path Unavailable",
    0x0B: "Gateway Target Device Failed to Respond",
}

READ_FUNCTION_CODES = {0x01, 0x02, 0x03, 0x04}
WRITE_FUNCTION_CODES = {0x05, 0x06, 0x0F, 0x10}


class ModbusFrameError(ValueError):
    """Trame invalide ou non supportee."""


def decode_pdu(pdu: bytes, is_response: bool = False) -> dict:
    """Decode une PDU (sans le MBAP) en dictionnaire lisible.

    Les reponses de lecture ont une structure differente des requetes :
    fc, bytecount, donnees (au lieu de fc, adresse, quantite).
    """
    if not pdu:
        raise ModbusFrameError("PDU vide")
    fc = pdu[0]

    if fc & 0x80:
        code = pdu[1] if len(pdu) > 1 else 0
        return {
            "fc": fc & 0x7F,
            "exception": code,
            "exception_name": EXCEPTION_NAMES.get(code, f"Code inconnu ({code})"),
            "kind": "exception",
            "values": [],
        }

    name = FUNCTION_NAMES.get(fc)
    if name is None:
        raise ModbusFrameError(f"Code fonction non supporte : 0x{fc:02X}")

    out = {"fc": fc, "name": name, "exception": None, "exception_name": None}

    if fc in READ_FUNCTION_CODES:
        if is_response:
            if len(pdu) < 2:
                raise ModbusFrameError("Reponse de lecture tronquee")
            byte_count = pdu[1]
            data = pdu[2:2 + byte_count]
            if fc in (0x01, 0x02):
                qty = byte_count * 8
                values = [1 if (data[i // 8] >> (i % 8)) & 1 else 0
                          for i in range(qty)]
            else:
                qty = byte_count // 2
                values = list(struct.unpack(f">{qty}H", data)) if qty else []
            out.update(kind="read_response", address=None, quantity=qty,
                       values=values)
            return out
        if len(pdu) < 5:
            raise ModbusFrameError("Trame de lecture tronquee")
        addr, qty = struct.unpack(">HH", pdu[1:5])
        out.update(kind="read", address=addr, quantity=qty, values=[])
        return out

    if fc in (0x05, 0x06):
        if len(pdu) < 5:
            raise ModbusFrameError("Trame d'ecriture simple tronquee")
        addr, value = struct.unpack(">HH", pdu[1:5])
        if fc == 0x05:
            value = 1 if value == 0xFF00 else 0
        out.update(kind="write", address=addr, quantity=1, values=[value])
        return out

    if fc in (0x0F, 0x10) and is_response:
        if len(pdu) < 5:
            raise ModbusFrameError("Reponse d'ecriture tronquee")
        addr, qty = struct.unpack(">HH", pdu[1:5])
        out.update(kind="write_response", address=addr, quantity=qty, values=[])
        return out

    if fc in (0x0F, 0x10):
        if len(pdu) < 6:
            raise ModbusFrameError("Trame d'ecriture multiple tronquee")
        addr, qty, byte_count = struct.unpack(">HHB", pdu[1:6])
        values = _decode_data(fc, qty, pdu[6:6 + byte_count])
        out.update(kind="write", address=addr, quantity=qty, values=values)
        return out

    raise ModbusFrameError(f"Code fonction non supporte : 0x{fc:02X}")


def _decode_data(fc: int, qty: int, data: bytes) -> list:
    if fc == 0x0F:
        return [1 if (data[i // 8] >> (i % 8)) & 1 else 0 for i in range(qty)]
    if fc == 0x10:
        return list(struct.unpack(f">{qty}H", data))
    return []


def _encode_data(fc: int, values: list) -> bytes:
    if fc == 0x0F:
        out = bytearray((len(values) + 7) // 8)
        for i, v in enumerate(values):
            if v:
                out[i // 8] |= 1 << (i % 8)
        return bytes(out)
    return struct.pack(f">{len(values)}H", *values)


def encode_response_pdu(request: dict) -> bytes:
    """Construit la PDU de reponse correspondant a une requete decodee."""
    fc = request["fc"]

    if fc in READ_FUNCTION_CODES:
        values = request["values"]
        if fc in (0x01, 0x02):
            data = _encode_data(0x0F, values)
            return struct.pack(">BB", fc, len(data)) + data
        return struct.pack(">BB", fc, 2 * len(values)) + struct.pack(
            f">{len(values)}H", *values
        )

    if fc in (0x05, 0x06):
        value = request["values"][0]
        wire = 0xFF00 if (fc == 0x05 and value) else value
        return struct.pack(">BHH", fc, request["address"], wire)

    if fc in (0x0F, 0x10):
        return struct.pack(">BHH", fc, request["address"], request["quantity"])

    raise ModbusFrameError(f"Code fonction non supporte : 0x{fc:02X}")


def encode_exception_pdu(fc: int, code: int) -> bytes:
    return struct.pack(">BB", fc | 0x80, code)


def encode_mbap(transaction_id: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", transaction_id, 0, len(pdu) + 1, unit) + pdu


def read_frame(sock) -> tuple:
    """Lit une trame Modbus TCP complete sur un socket.

    Retourne (transaction_id, unit, pdu) ou None si la connexion est fermee.
    """
    header = _recv_exact(sock, 7)
    if header is None:
        return None
    transaction_id, protocol_id, length, unit = struct.unpack(">HHHB", header)
    if protocol_id != 0:
        raise ModbusFrameError(f"Identifiant de protocole invalide : {protocol_id}")
    if length < 2 or length > 260:
        raise ModbusFrameError(f"Longueur MBAP invalide : {length}")
    pdu = _recv_exact(sock, length - 1)
    if pdu is None:
        return None
    return transaction_id, unit, pdu


def _recv_exact(sock, size: int):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


"""Enregistrement des echanges maitre/esclave."""

import json
import threading
import time


class Recorder:
    """Stocke les transactions capturees et gere leur persistance."""

    def __init__(self):
        self._lock = threading.Lock()
        self._transactions = []
        self._t0 = time.time()
        self.meta = {}

    def set_meta(self, **kwargs):
        with self._lock:
            self.meta = kwargs

    def add(self, unit, request_pdu, response_pdu, request_info, response_info,
            **extra):
        with self._lock:
            self._transactions.append({
                "t": round(time.time() - self._t0, 3),
                "unit": unit,
                "request": {
                    "pdu_hex": request_pdu.hex(),
                    **request_info,
                },
                "response": {
                    "pdu_hex": response_pdu.hex(),
                    **response_info,
                },
                **extra,
            })

    def snapshot(self):
        with self._lock:
            return list(self._transactions)

    def count(self):
        with self._lock:
            return len(self._transactions)

    def clear(self):
        with self._lock:
            self._transactions = []
            self._t0 = time.time()

    def to_dict(self):
        with self._lock:
            return {
                "meta": dict(self.meta, created=time.strftime("%Y-%m-%dT%H:%M:%S")),
                "transactions": list(self._transactions),
            }

    def save(self, path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)
        return path

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        rec = cls()
        rec.meta = data.get("meta", {})
        rec._transactions = data.get("transactions", [])
        return rec


"""Proxy Modbus TCP avec capture, et esclave virtuel integre.

Le proxy s'intercale entre un maitre et un esclave :
  maitre -> proxy (capture) -> esclave reel
Si aucun esclave amont n'est configure, un esclave virtuel integre
repond aux requetes, ce qui permet de tester sans materiel.
"""

import socket
import struct
import threading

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


"""Serveur de rejeu : rejoue les reponses enregistrees.

Le serveur de rejeu agit comme un esclave Modbus TCP qui repond
exactement comme l'esclave capture. Chaque requete entrante est
appariee aux transactions enregistrees :
  1. correspondance exacte (meme unite + meme PDU requete)
  2. meme code fonction et meme unite, adresse la plus proche
  3. sinon : exception "Illegal Data Address" (0x02)
"""

import socket
import threading


class ReplayEngine:
    """Rejoue un enregistrement sur un port TCP, comme un esclave.

    mode "match" : chaque requete est appariee a la premiere transaction
    enregistree identique (meme unite + meme PDU requete).
    mode "sequence" : les reponses enregistrees sont servies dans l'ordre
    du scenerio, ce qui reproduit fidelement la sequence capturee.
    Dans les deux modes, une requete sans reponse correspondante provoque
    une exception "Illegal Data Address" (0x02).
    """

    def __init__(self, listen_port, recording: Recorder, mode="match"):
        self.listen_port = listen_port
        self.recording = recording
        self.mode = mode if mode in ("match", "sequence") else "match"
        self._cursor = 0
        self._server = None
        self._thread = None
        self._lock = threading.Lock()
        self.running = False
        self.error = None
        self.served_count = 0

    def start(self):
        with self._lock:
            if self.running:
                return
            self._server = socket.create_server(("0.0.0.0", self.listen_port))
            self.running = True
            self.error = None
            self._thread = threading.Thread(target=self._accept_loop, daemon=True)
            self._thread.start()

    def stop(self):
        with self._lock:
            self.running = False
            if self._server:
                self._server.close()
                self._server = None

    def _accept_loop(self):
        while self.running:
            try:
                client, _ = self._server.accept()
            except OSError:
                break
            threading.Thread(
                target=self._handle_client, args=(client,), daemon=True
            ).start()

    def _handle_client(self, client):
        try:
            while self.running:
                frame = read_frame(client)
                if frame is None:
                    break
                transaction_id, unit, request_pdu = frame
                response_pdu = self._find_response(unit, request_pdu)
                self.served_count += 1
                client.sendall(encode_mbap(transaction_id, unit, response_pdu))
        except (ModbusFrameError, OSError):
            pass
        finally:
            client.close()

    def _find_response(self, unit, request_pdu):
        transactions = self.recording.snapshot()

        if self.mode == "sequence":
            with self._lock:
                idx = self._cursor
                self._cursor += 1
            if idx < len(transactions):
                return bytes.fromhex(transactions[idx]["response"]["pdu_hex"])
            return encode_exception_pdu(request_pdu[0], 0x02)

        for tx in transactions:
            if tx["unit"] == unit and tx["request"]["pdu_hex"] == request_pdu.hex():
                return bytes.fromhex(tx["response"]["pdu_hex"])

        return encode_exception_pdu(request_pdu[0], 0x02)


"""Sniffer passif Modbus TCP : capture des echanges sur le reseau.

Capture les trames Modbus TCP transitant sur une interface reseau
(necessite les privileges root : port miroir SPAN du switch ou TAP reseau),
ou importe un fichier pcap (tcpdump / Wireshark) pour analyse hors ligne.

Architecture :
  paquets bruts -> parse_ethernet/ipv4/tcp -> StreamAssembler (reassemblage
  TCP par flux) -> TransactionPairer (appariement requete/reponse par
  transaction ID et connexion) -> Recorder.

Multi-esclaves : chaque connexion (maitre -> esclave) est suivie
independamment ; les transactions sont etiquetees avec l'adresse IP
de l'esclave, ce qui permet de capturer plusieurs serveurs a la fois.

NB : sur un switch, le mode promiscuous ne suffit pas pour voir le trafic
des autres ports. Il faut un port miroir (SPAN) sur le switch, un TAP
reseau, ou capturer sur le maître/esclave lui-meme.
"""

import socket
import struct
import threading
import time

DEFAULT_PORTS = (502,)
MAX_STREAM_BUFFER = 262144
MAX_PENDING = 1024

ETH_P_IPV4 = 0x0800
ETH_P_VLAN = 0x8100
IPPROTO_TCP = 6

FIN = 0x01
SYN = 0x02
RST = 0x04


def parse_ethernet(frame):
    """Retourne (src_mac, dst_mac, ethertype, payload)."""
    if len(frame) < 14:
        return None
    dst_mac, src_mac, ethertype = struct.unpack("!6s6sH", frame[:14])
    payload = frame[14:]
    while ethertype == ETH_P_VLAN:
        if len(payload) < 4:
            return None
        ethertype = struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]
    return (src_mac.hex(":"), dst_mac.hex(":"), ethertype, payload)


def parse_ipv4(packet):
    """Retourne (src_ip, dst_ip, proto, payload) ou None."""
    if len(packet) < 20:
        return None
    version_ihl = packet[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    total_length = struct.unpack("!H", packet[2:4])[0]
    proto = packet[9]
    if ihl < 20 or len(packet) < ihl:
        return None
    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])
    end = min(total_length, len(packet)) if total_length >= ihl else len(packet)
    return src, dst, proto, packet[ihl:end]


def parse_tcp(segment):
    """Retourne (sport, dport, seq, flags, payload) ou None."""
    if len(segment) < 20:
        return None
    sport, dport, seq = struct.unpack("!HHI", segment[:8])
    offset_flags = struct.unpack("!H", segment[12:14])[0]
    data_offset = (offset_flags >> 12) * 4
    flags = offset_flags & 0x01FF
    if data_offset < 20 or len(segment) < data_offset:
        return None
    return sport, dport, seq, flags, segment[data_offset:]


class StreamAssembler:
    """Reassemblage TCP d'un flux unidirectionnel par numero de sequence."""

    def __init__(self):
        self.next_seq = None
        self.buffer = {}
        self.data = b""
        self.closed = False

    def feed(self, seq, payload, syn=False):
        if syn:
            self.next_seq = (seq + 1) & 0xFFFFFFFF
            if payload:
                self._accept(seq + 1, payload)
        elif payload:
            self._accept(seq, payload)
        return self.pop_frames()

    def _accept(self, seq, payload):
        if self.next_seq is None:
            self.next_seq = seq
        if seq == self.next_seq:
            self.data += payload
            self.next_seq = (self.next_seq + len(payload)) & 0xFFFFFFFF
            self._drain_buffer()
        elif self._after(seq, self.next_seq):
            self.buffer[seq] = payload
        else:
            for start in sorted(self.buffer):
                if self._covers(start, self.buffer[start], seq, payload):
                    return
            self.buffer[seq] = payload
        if len(self.data) > MAX_STREAM_BUFFER:
            self.data = b""

    def _drain_buffer(self):
        progressed = True
        while progressed and self.buffer:
            progressed = False
            for start in sorted(self.buffer):
                if start == self.next_seq:
                    payload = self.buffer.pop(start)
                    self.data += payload
                    self.next_seq = (self.next_seq + len(payload)) & 0xFFFFFFFF
                    progressed = True
                    break

    def pop_frames(self):
        """Extrait les trames MBAP completes du flux reassemble."""
        frames = []
        while True:
            if len(self.data) < 7:
                break
            transaction_id, protocol_id, length, unit = struct.unpack(
                "!HHHB", self.data[:7])
            if protocol_id != 0 or length < 2 or length > 260:
                self.data = b""
                break
            frame_size = 6 + length
            if len(self.data) < frame_size:
                break
            pdu = self.data[7:frame_size]
            self.data = self.data[frame_size:]
            frames.append((transaction_id, unit, pdu))
        return frames

    @staticmethod
    def _after(a, b):
        return ((a - b) & 0xFFFFFFFF) < 0x80000000

    def _covers(self, start1, data1, start2, data2):
        end1 = start1 + len(data1)
        return start1 <= start2 and (start2 + len(data2)) <= end1


class TransactionPairer:
    """Apparie requetes et reponses Modbus par connexion et transaction ID."""

    def __init__(self, modbus_ports=DEFAULT_PORTS, recorder=None):
        self.modbus_ports = tuple(modbus_ports)
        self.recorder = recorder or Recorder()
        self.pending = {}
        self.transaction_count = 0

    def is_request(self, dport):
        return dport in self.modbus_ports

    def feed_frame(self, conn_key, direction, transaction_id, unit, pdu):
        """direction : "req" (client->serveur) ou "resp".

        conn_key = (ip_client, port_client, ip_serveur, port_serveur).
        Retourne la transaction completee ou None.
        """
        pending = self.pending.setdefault(conn_key, {})
        if direction == "req":
            if len(pending) >= MAX_PENDING:
                pending.clear()
            try:
                info = decode_pdu(pdu)
            except ModbusFrameError:
                info = {"error": "trame non decodee", "fc": pdu[0] if pdu else None}
            pending[transaction_id] = (unit, pdu, info, time.time())
            return None

        entry = pending.pop(transaction_id, None)
        if entry is None:
            return None
        req_unit, req_pdu, req_info, _ = entry
        try:
            resp_info = decode_pdu(pdu, is_response=True)
        except ModbusFrameError:
            resp_info = {"error": "trame non decodee",
                         "fc": pdu[0] if pdu else None}
        self.transaction_count += 1
        self.recorder.add(req_unit, req_pdu, pdu, req_info, resp_info,
                          master=f"{conn_key[0]}:{conn_key[1]}",
                          slave=f"{conn_key[2]}:{conn_key[3]}")
        return req_unit


class SnifferEngine:
    """Capture live (AF_PACKET) ou import pcap, alimente un Recorder."""

    def __init__(self, interface=None, ports=DEFAULT_PORTS, recorder=None):
        self.interface = interface
        self.ports = tuple(ports) or DEFAULT_PORTS
        self.recorder = recorder or Recorder()
        self.pairer = TransactionPairer(self.ports, self.recorder)
        self.streams = {}
        self.packet_count = 0
        self.frame_count = 0
        self.running = False
        self.error = None
        self._socket = None
        self._thread = None
        self._lock = threading.Lock()

    def start(self):
        if not hasattr(socket, "AF_PACKET"):
            self.error = ("capture live non supportee sur ce systeme : "
                          "utilisez l'import pcap")
            raise OSError(self.error)
        try:
            self._socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                         socket.ntohs(0x0003))
            if self.interface and self.interface != "any":
                self._socket.bind((self.interface, socket.ntohs(0x0003)))
        except PermissionError:
            self.error = ("priveges root requis pour la capture live : "
                          "relancez avec sudo, ou utilisez l'import pcap")
            raise
        except OSError as exc:
            self.error = f"interface '{self.interface}' indisponible : {exc}"
            raise
        self.running = True
        self.error = None
        self.recorder.set_meta(
            source="sniffer", interface=self.interface or "any",
            ports=list(self.ports),
            note="capture passive — port miroir (SPAN) requis pour le trafic du switch",
        )
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        if self._socket:
            self._socket.close()
            self._socket = None

    def _loop(self):
        while self.running:
            try:
                frame = self._socket.recv(65535)
            except OSError:
                break
            self.process_frame(frame)

    def process_frame(self, frame):
        eth = parse_ethernet(frame)
        if eth is None or eth[2] != ETH_P_IPV4:
            return
        ip = parse_ipv4(eth[3])
        if ip is None or ip[2] != IPPROTO_TCP:
            return
        src_ip, dst_ip, _, segment = ip
        tcp = parse_tcp(segment)
        if tcp is None:
            return
        sport, dport, seq, flags, payload = tcp
        if not (sport in self.ports or dport in self.ports):
            return
        with self._lock:
            self.packet_count += 1
            self._feed_stream(src_ip, sport, dst_ip, dport, seq, flags, payload)

    def _feed_stream(self, src_ip, sport, dst_ip, dport, seq, flags, payload):
        is_request = dport in self.ports
        client = (src_ip, sport) if is_request else (dst_ip, dport)
        server = (dst_ip, dport) if is_request else (src_ip, sport)
        conn_key = client + server
        forward = is_request
        key = (conn_key, forward)
        assembler = self.streams.setdefault(key, StreamAssembler())
        frames = assembler.feed(seq, payload, syn=bool(flags & SYN))
        if flags & (FIN | RST):
            self.streams.pop(key, None)
            self.pairer.pending.pop(conn_key, None)
        for transaction_id, unit, pdu in frames:
            self.frame_count += 1
            self.pairer.feed_frame(
                conn_key, "req" if forward else "resp", transaction_id, unit, pdu)

    def import_pcap(self, path):
        """Analyse un fichier pcap (Ethernet ou Linux SLL) hors ligne."""
        before = self.recorder.count()
        process_pcap_file(path, self)
        self.recorder.set_meta(
            source="pcap", file=path, ports=list(self.ports),
            note="import hors ligne",
        )
        return self.recorder.count() - before


def process_pcap_file(path, engine):
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        raise ValueError("fichier pcap invalide (trop court)")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        raise ValueError("format pcap non reconnu")
    linktype = struct.unpack(f"{endian}I", data[20:24])[0]
    offset = 24
    count = 0
    while offset + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[offset:offset + 16])
        offset += 16
        packet = data[offset:offset + incl_len]
        offset += incl_len
        if linktype == 1:
            frame = packet
        elif linktype == 113 and len(packet) >= 16:
            ethertype = struct.unpack("!H", packet[14:16])[0]
            frame = (b"\x00" * 12 + struct.pack("!H", ethertype)
                     + packet[16:])
        else:
            continue
        before = engine.frame_count
        engine.process_frame(frame)
        if engine.frame_count > before:
            count += 1
    return count


"""Application web : API JSON + tableau de bord.

Lance avec :  python3 app.py [--port 8080]
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SAVE_DIR = os.path.join(ROOT, "captures")

EMBEDDED_INDEX_HTML = None

MANIFEST_JSON = {
    "name": "Simulateur Modbus TCP",
    "short_name": "ModbusSim",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#0f1420",
    "theme_color": "#0f1420",
    "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}],
}

ICON_SVG = ("""<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>"""
            """<rect width='64' height='64' rx='12' fill='#171e2e'/>"""
            """<circle cx='20' cy='20' r='6' fill='#4f8cff'/>"""
            """<circle cx='44' cy='44' r='6' fill='#2ecc71'/>"""
            """<path d='M20 26v10a8 8 0 0 0 8 8h10' stroke='#8792ad'"""
            """ stroke-width='3' fill='none'/></svg>""")


def _index_html():
    if EMBEDDED_INDEX_HTML:
        return EMBEDDED_INDEX_HTML.encode("utf-8")
    with open(os.path.join(ROOT, "static", "index.html"), "rb") as fh:
        return fh.read()


class AppState:
    """Etat partage : moteurs de capture et de rejeu."""

    def __init__(self):
        self.lock = threading.Lock()
        self.proxy = None
        self.sniff = None
        self.replay = None
        self.loaded_recording = None
        self.loaded_path = None

    def status(self):
        with self.lock:
            proxy = self.proxy
            replay = self.replay
            return {
                "capture": {
                    "running": bool(proxy and proxy.running),
                    "listen_port": proxy.listen_port if proxy else None,
                    "upstream": (f"{proxy.upstream_host}:{proxy.upstream_port}"
                                 if proxy and proxy.upstream_host
                                 else ("esclave virtuel" if proxy else None)),
                    "transactions": proxy.recorder.count() if proxy else 0,
                    "clients": proxy.client_count if proxy else 0,
                    "error": proxy.error if proxy else None,
                },
                "sniff": {
                    "running": bool(self.sniff and self.sniff.running),
                    "interface": (self.sniff.interface or "any")
                                 if self.sniff else None,
                    "ports": list(self.sniff.ports) if self.sniff else None,
                    "packets": self.sniff.packet_count if self.sniff else 0,
                    "frames": self.sniff.frame_count if self.sniff else 0,
                    "transactions": self.sniff.recorder.count()
                                    if self.sniff else 0,
                    "error": self.sniff.error if self.sniff else None,
                },
                "replay": {
                    "running": bool(replay and replay.running),
                    "listen_port": replay.listen_port if replay else None,
                    "mode": replay.mode if replay else None,
                    "served": replay.served_count if replay else 0,
                    "source": self.loaded_path,
                    "error": replay.error if replay else None,
                },
                "loaded": {
                    "path": self.loaded_path,
                    "transactions": (len(self.loaded_recording.snapshot())
                                     if self.loaded_recording else 0),
                },
            }


STATE = AppState()


def start_capture(listen_port, upstream_host=None, upstream_port=None):
    with STATE.lock:
        if STATE.proxy and STATE.proxy.running:
            raise ValueError("une capture est deja en cours")
        recorder = Recorder()
        STATE.proxy = ProxyEngine(listen_port, upstream_host, upstream_port,
                                  recorder)
        STATE.proxy.start()
    return STATE.status()


def stop_capture():
    with STATE.lock:
        if STATE.proxy:
            STATE.proxy.stop()
            STATE.loaded_recording = STATE.proxy.recorder
            STATE.loaded_path = "derniere capture"
    return STATE.status()


def start_replay(listen_port, source_path=None, mode="match"):
    with STATE.lock:
        if STATE.replay and STATE.replay.running:
            raise ValueError("un rejeu est deja en cours")
        if source_path:
            STATE.loaded_recording = Recorder.load(source_path)
            STATE.loaded_path = source_path
        if not STATE.loaded_recording:
            raise ValueError("aucun enregistrement charge : capturez ou "
                             "chargez un fichier d'abord")
        STATE.replay = ReplayEngine(listen_port, STATE.loaded_recording, mode)
        STATE.replay.start()
    return STATE.status()


def stop_replay():
    with STATE.lock:
        if STATE.replay:
            STATE.replay.stop()
    return STATE.status()


def start_sniff(interface=None, ports=None):
    with STATE.lock:
        if STATE.sniff and STATE.sniff.running:
            raise ValueError("une capture reseau est deja en cours")
        STATE.sniff = SnifferEngine(interface or None, tuple(ports or DEFAULT_PORTS))
        try:
            STATE.sniff.start()
        except (OSError, PermissionError):
            raise ValueError(STATE.sniff.error)
    return STATE.status()


def stop_sniff():
    with STATE.lock:
        if STATE.sniff:
            STATE.sniff.stop()
    return STATE.status()


def import_pcap(path):
    with STATE.lock:
        if STATE.sniff and STATE.sniff.running:
            raise ValueError("arretez la capture reseau avant d'importer")
        STATE.sniff = SnifferEngine()
        try:
            count = STATE.sniff.import_pcap(path)
        except (OSError, ValueError) as exc:
            raise ValueError(f"import pcap impossible : {exc}")
        STATE.sniff.running = False
        return {"imported": count, "transactions": STATE.sniff.recorder.count(),
                "path": path}


def sniff_save(path):
    with STATE.lock:
        if not (STATE.sniff and STATE.sniff.recorder.count()):
            raise ValueError("aucune capture reseau a sauvegarder")
        full = path if os.path.isabs(path) else os.path.join(ROOT, path)
        os.makedirs(os.path.dirname(full) or ".", exist_ok=True)
        STATE.sniff.recorder.save(full)
        return {"saved": full,
                "transactions": STATE.sniff.recorder.count()}


def list_network_interfaces():
    try:
        return sorted(os.listdir("/sys/class/net"))
    except OSError:
        return ["any"]


def load_recording(path):
    with STATE.lock:
        STATE.loaded_recording = Recorder.load(path)
        STATE.loaded_path = path
    return STATE.status()


def save_capture(path):
    with STATE.lock:
        if not STATE.proxy:
            raise ValueError("aucune capture en cours")
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        STATE.proxy.recorder.save(path)
        return {"saved": path, "transactions": STATE.proxy.recorder.count()}


def get_exchanges(since=0, source="capture"):
    if source == "sniff":
        with STATE.lock:
            engine = STATE.sniff
            if not engine:
                return {"transactions": [], "total": 0, "running": False}
            txs = engine.recorder.snapshot()
        return {"transactions": txs[since:], "total": len(txs),
                "running": engine.running}
    with STATE.lock:
        if not STATE.proxy:
            return {"transactions": [], "total": 0, "running": False}
        txs = STATE.proxy.recorder.snapshot()
    return {
        "transactions": txs[since:],
        "total": len(txs),
        "running": STATE.proxy.running if STATE.proxy else False,
    }


def get_loaded_transactions():
    with STATE.lock:
        if not STATE.loaded_recording:
            return {"transactions": [], "total": 0}
        txs = STATE.loaded_recording.snapshot()
    return {"transactions": txs, "total": len(txs)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, body, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, content_type):
        try:
            with open(path, "rb") as fh:
                body = fh.read()
        except OSError:
            self._send(404, {"error": "fichier introuvable"})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path
        if route == "/":
            return self._send_bytes(_index_html(), "text/html; charset=utf-8")
        if route == "/manifest.webmanifest":
            return self._send(200, MANIFEST_JSON)
        if route == "/icon.svg":
            return self._send_bytes(ICON_SVG.encode("utf-8"), "image/svg+xml")
        if route == "/api/status":
            return self._send(200, STATE.status())
        if route == "/api/exchanges":
            qs = parse_qs(parsed.query)
            since = int(qs.get("since", ["0"])[0])
            source = qs.get("source", ["capture"])[0]
            return self._send(200, get_exchanges(since, source))
        if route == "/api/sniff/interfaces":
            return self._send(200, {"interfaces": list_network_interfaces()})
        if route == "/api/loaded":
            return self._send(200, get_loaded_transactions())
        return self._send(404, {"error": "route inconnue"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._send(400, {"error": "JSON invalide"})

        route = urlparse(self.path).path
        try:
            if route == "/api/capture/start":
                return self._send(200, start_capture(
                    int(payload["listen_port"]),
                    payload.get("upstream_host") or None,
                    int(payload["upstream_port"]) if payload.get("upstream_port") else None,
                ))
            if route == "/api/capture/stop":
                return self._send(200, stop_capture())
            if route == "/api/capture/save":
                path = payload.get("path") or os.path.join(
                    DEFAULT_SAVE_DIR, "capture.json")
                return self._send(200, save_capture(os.path.join(ROOT, path)
                                                    if not os.path.isabs(path)
                                                    else path))
            if route == "/api/sniff/start":
                ports = payload.get("ports") or None
                return self._send(200, start_sniff(
                    payload.get("interface") or None,
                    [int(p) for p in ports] if ports else None,
                ))
            if route == "/api/sniff/stop":
                return self._send(200, stop_sniff())
            if route == "/api/sniff/import":
                path = payload.get("path", "")
                full = path if os.path.isabs(path) else os.path.join(ROOT, path)
                return self._send(200, import_pcap(full))
            if route == "/api/sniff/save":
                path = payload.get("path") or "captures/sniff.json"
                return self._send(200, sniff_save(path))
            if route == "/api/replay/start":
                return self._send(200, start_replay(
                    int(payload["listen_port"]),
                    payload.get("source_path") or None,
                    payload.get("mode") or "match",
                ))
            if route == "/api/replay/stop":
                return self._send(200, stop_replay())
            if route == "/api/load":
                path = payload.get("path", "")
                full = path if os.path.isabs(path) else os.path.join(ROOT, path)
                return self._send(200, load_recording(full))
            return self._send(404, {"error": "route inconnue"})
        except (ValueError, KeyError, OSError) as exc:
            return self._send(400, {"error": str(exc)})


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Simulateur Modbus TCP")
    parser.add_argument("--port", type=int, default=8080,
                        help="port du tableau de bord (defaut : 8080)")
    args = parser.parse_args()

    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"Tableau de bord : http://localhost:{args.port}")
    server.serve_forever()


EMBEDDED_INDEX_HTML = r'''<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simulateur Modbus TCP</title>
<meta name="theme-color" content="#0f1420">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<style>
  :root {
    --bg: #0f1420; --panel: #171e2e; --panel2: #1d2740; --border: #2a3550;
    --text: #dbe2f0; --muted: #8792ad; --accent: #4f8cff; --ok: #2ecc71;
    --warn: #f39c12; --err: #e74c3c; --write: #b07cff; --read: #4fc3ff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg); color: var(--text); font: 14px/1.45
    "Segoe UI", system-ui, sans-serif; padding: 20px;
  }
  h1 { font-size: 20px; margin-bottom: 4px; }
  .subtitle { color: var(--muted); margin-bottom: 18px; }
  .grid { display: grid; grid-template-columns: 320px 1fr; gap: 16px; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
  @media (pointer: coarse) {
    button, input, select { min-height: 44px; font-size: 15px; }
    body { padding: 12px; }
    td, th { padding: 9px 8px; }
  }
  .panel {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; padding: 16px; margin-bottom: 16px;
  }
  .panel h2 { font-size: 15px; margin-bottom: 12px; display: flex;
    align-items: center; gap: 8px; }
  label { display: block; color: var(--muted); font-size: 12px;
    margin: 10px 0 4px; }
  input {
    width: 100%; padding: 8px 10px; border-radius: 6px; color: var(--text);
    background: var(--panel2); border: 1px solid var(--border); font-size: 13px;
  }
  input:focus { outline: 1px solid var(--accent); }
  .row { display: flex; gap: 8px; }
  .row > * { flex: 1; }
  button {
    padding: 9px 14px; border: none; border-radius: 6px; cursor: pointer;
    font-weight: 600; font-size: 13px; color: #fff; background: var(--accent);
    margin-top: 12px; width: 100%;
  }
  button.stop { background: var(--err); }
  button.secondary { background: var(--panel2); border: 1px solid var(--border);
    color: var(--text); }
  button:disabled { opacity: .45; cursor: not-allowed; }
  .status { display: inline-flex; align-items: center; gap: 6px;
    font-size: 12px; padding: 3px 10px; border-radius: 20px;
    background: var(--panel2); border: 1px solid var(--border); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--muted); }
  .dot.on { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
  .dot.err { background: var(--err); }
  .stats { display: flex; gap: 16px; margin-top: 10px; font-size: 12px;
    color: var(--muted); flex-wrap: wrap; }
  .stats b { color: var(--text); font-size: 15px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: var(--muted); font-weight: 600; font-size: 11px;
    text-transform: uppercase; letter-spacing: .04em; padding: 8px 10px;
    border-bottom: 1px solid var(--border); position: sticky; top: 0;
    background: var(--panel); }
  td { padding: 7px 10px; border-bottom: 1px solid #202a42; vertical-align: top; }
  tr:hover td { background: #1a2338; }
  .fc-read { color: var(--read); } .fc-write { color: var(--write); }
  .fc-exc { color: var(--err); font-weight: 600; }
  .hex { color: var(--muted); font-family: Consolas, monospace; font-size: 11px; }
  .empty { color: var(--muted); text-align: center; padding: 30px 0; }
  .tablewrap { max-height: 62vh; overflow: auto; border: 1px solid var(--border);
    border-radius: 8px; }
  .errbox { background: #3a1b21; border: 1px solid var(--err); color: #ffb3ab;
    border-radius: 6px; padding: 8px 10px; margin-top: 10px; font-size: 12px;
    display: none; }
  .toast { position: fixed; bottom: 20px; right: 20px; background: var(--panel2);
    border: 1px solid var(--accent); padding: 10px 16px; border-radius: 8px;
    display: none; }
</style>
</head>
<body>
<h1>Simulateur Modbus TCP</h1>
<div class="subtitle">Capture des échanges maître/esclaves via un proxy, puis rejeu des réponses enregistrées.</div>

<div class="grid">
  <div>
    <div class="panel">
      <h2><span class="status"><span class="dot" id="capDot"></span><span id="capState">Arrêt</span></span> Capture (proxy)</h2>
      <label>Port d'écoute du proxy</label>
      <input id="capPort" type="number" value="5020">
      <label>Esclave amont (vide = esclave virtuel intégré)</label>
      <div class="row">
        <input id="upHost" placeholder="hôte, ex : 192.168.1.10">
        <input id="upPort" type="number" placeholder="502">
      </div>
      <button id="capStart">Démarrer la capture</button>
      <button id="capStop" class="stop" disabled>Arrêter</button>
      <div class="errbox" id="capErr"></div>
      <label>Chemin du fichier d'enregistrement</label>
      <div class="row">
        <input id="savePath" value="captures/capture.json">
        <button id="capSave" class="secondary" style="margin:0">Enregistrer</button>
      </div>
      <div class="stats">
        <span><b id="capTx">0</b><br>transactions</span>
        <span><b id="capCli">0</b><br>clients</span>
      </div>
    </div>

    <div class="panel">
      <h2><span class="status"><span class="dot" id="repDot"></span><span id="repState">Arrêt</span></span> Rejeu (esclave)</h2>
      <label>Port d'écoute du rejeu</label>
      <input id="repPort" type="number" value="5021">
      <label>Fichier à rejouer (vide = dernière capture)</label>
      <input id="repSource" placeholder="captures/capture.json">
      <label>Mode de rejeu</label>
      <select id="repMode" style="width:100%;padding:8px 10px;border-radius:6px;color:var(--text);background:var(--panel2);border:1px solid var(--border);font-size:13px">
        <option value="sequence">Séquentiel — rejoue le scénario dans l'ordre</option>
        <option value="match">Correspondance exacte — répond aux requêtes identiques</option>
      </select>
      <button id="repStart">Démarrer le rejeu</button>
      <button id="repStop" class="stop" disabled>Arrêter</button>
      <div class="errbox" id="repErr"></div>
      <div class="stats">
        <span><b id="repServed">0</b><br>réponses servies</span>
        <span><b id="repLoaded">0</b><br>trames chargées</span>
      </div>
    </div>

    <div class="panel">
      <h2><span class="status"><span class="dot" id="snifDot"></span><span id="snifState">Arrêt</span></span> Sniffer réseau (passif)</h2>
      <label>Interface réseau</label>
      <select id="snifIface" style="width:100%;padding:8px 10px;border-radius:6px;color:var(--text);background:var(--panel2);border:1px solid var(--border);font-size:13px"></select>
      <label>Ports Modbus (séparés par des virgules)</label>
      <input id="snifPorts" value="502">
      <button id="snifStart">Démarrer la capture réseau</button>
      <button id="snifStop" class="stop" disabled>Arrêter</button>
      <div class="errbox" id="snifErr"></div>
      <label>Chemin d'enregistrement JSON</label>
      <div class="row">
        <input id="snifPath" value="captures/sniff.json">
        <button id="snifSave" class="secondary" style="margin:0">Enregistrer</button>
      </div>
      <label>Importer un fichier pcap (tcpdump / Wireshark, sans privilèges)</label>
      <div class="row">
        <input id="pcapPath" placeholder="captures/capture.pcap">
        <button id="pcapImport" class="secondary" style="margin:0">Importer</button>
      </div>
      <div class="stats">
        <span><b id="snifPkt">0</b><br>paquets TCP</span>
        <span><b id="snifTx">0</b><br>transactions</span>
      </div>
    </div>
  </div>

  <div class="panel">
    <h2>Échanges capturés
      <span class="row" style="margin-left:12px;gap:6px;max-width:200px">
        <button id="srcProxy" class="secondary" style="margin:0;min-height:30px;font-size:12px">Proxy</button>
        <button id="srcSniff" class="secondary" style="margin:0;min-height:30px;font-size:12px">Réseau</button>
      </span>
      <span class="status" id="liveBadge" style="margin-left:auto">proxy</span></h2>
    <div class="tablewrap">
      <table>
        <thead><tr>
          <th>#</th><th>t (s)</th><th>Esclave</th><th>Chemin réseau</th><th>Fonction</th>
          <th>Adresse</th><th>Qté</th><th>Requête</th><th>Réponse</th><th>HEX</th>
        </tr></thead>
        <tbody id="txBody"><tr><td colspan="10" class="empty">Aucun échange. Démarrez une capture (proxy ou réseau) puis faites dialoguer votre maître et ses esclaves.</td></tr></tbody>
      </table>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let shown = 0;
let source = "capture";
const $ = id => document.getElementById(id);

function setErr(id, msg) {
  const el = $(id);
  el.textContent = msg || ""; el.style.display = msg ? "block" : "none";
}
function toast(msg) {
  const t = $("toast"); t.textContent = msg; t.style.display = "block";
  setTimeout(() => t.style.display = "none", 2500);
}
async function post(url, body = {}) {
  const r = await fetch(url, {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || "erreur");
  return data;
}
function fcClass(info) {
  if (info.exception) return "fc-exc";
  return [5, 6, 15, 16].includes(info.fc) ? "fc-write" : "fc-read";
}
function fmtInfo(info) {
  if (info.error) return "⚠ " + info.error;
  if (info.exception) return "Exception " + info.exception + " — " + info.exception_name;
  if (info.kind === "read") return "—";
  const vals = info.values || [];
  const preview = vals.slice(0, 6).join(", ");
  return vals.length > 6 ? preview + " …" : preview;
}
function fmtName(info) {
  if (info.error) return "inconnu";
  if (info.exception) return info.name + " ⚠";
  return info.name || ("FC " + info.fc);
}
function renderTx(txs, startIdx) {
  const body = $("txBody");
  if (shown === 0 && txs.length === 0) return;
  if (shown === 0) body.innerHTML = "";
  txs.forEach((tx, i) => {
    const req = tx.request, resp = tx.response;
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${startIdx + i + 1}</td>
      <td>${tx.t.toFixed(2)}</td>
      <td>${tx.unit}</td>
      <td class="hex">${tx.master ? tx.master + " → " : "proxy → "}${tx.slave || "esclave virtuel"}</td>
      <td class="${fcClass(req)}">${fmtName(req)}</td>
      <td>${req.address ?? "—"}</td>
      <td>${req.quantity ?? "—"}</td>
      <td>${fmtInfo(req)}</td>
      <td class="${resp.exception ? "fc-exc" : ""}">${fmtInfo(resp)}</td>
      <td class="hex" title="req: ${req.pdu_hex}&#10;rep: ${resp.pdu_hex}">${req.pdu_hex}<br>${resp.pdu_hex}</td>`;
    body.appendChild(row);
  });
  shown = startIdx + txs.length;
  $("capTx").textContent = shown;
}

async function pollStatus() {
  try {
    const s = await (await fetch("/api/status")).json();
    const c = s.capture, r = s.replay;
    $("capDot").className = "dot" + (c.running ? " on" : "");
    $("capState").textContent = c.running ? "Actif" : "Arrêt";
    $("capStart").disabled = c.running;
    $("capStop").disabled = !c.running;
    $("capTx").textContent = Math.max(shown, c.transactions);
    $("capCli").textContent = c.clients;
    setErr("capErr", c.error);

    $("repDot").className = "dot" + (r.running ? " on" : "");
    $("repState").textContent = r.running ? "Actif" : "Arrêt";
    $("repStart").disabled = r.running;
    $("repStop").disabled = !r.running;
    $("repServed").textContent = r.served;
    $("repLoaded").textContent = s.loaded.transactions;
    setErr("repErr", r.error);

    const sn = s.sniff;
    $("snifDot").className = "dot" + (sn.running ? " on" : "");
    $("snifState").textContent = sn.running ? "Actif" : "Arrêt";
    $("snifStart").disabled = sn.running;
    $("snifStop").disabled = !sn.running;
    $("snifPkt").textContent = sn.packets;
    $("snifTx").textContent = sn.transactions;
    setErr("snifErr", sn.error);
  } catch (e) { /* serveur indisponible */ }
}

async function pollExchanges() {
  try {
    const data = await (await fetch(`/api/exchanges?since=${shown}&source=${source}`)).json();
    if (data.total < shown) { shown = 0; $("txBody").innerHTML = ""; }
    renderTx(data.transactions, data.total - data.transactions.length);
  } catch (e) { /* ignore */ }
}

function setSource(s) {
  source = s; shown = 0; $("txBody").innerHTML = "";
  $("srcProxy").style.borderColor = s === "capture" ? "var(--accent)" : "var(--border)";
  $("srcSniff").style.borderColor = s === "sniff" ? "var(--accent)" : "var(--border)";
  $("liveBadge").textContent = s === "capture" ? "proxy" : "réseau";
}
$("srcProxy").onclick = () => setSource("capture");
$("srcSniff").onclick = () => setSource("sniff");
setSource("capture");

$("capStart").onclick = async () => {
  try {
    await post("/api/capture/start", {
      listen_port: +$("capPort").value,
      upstream_host: $("upHost").value.trim(),
      upstream_port: +$("upPort").value || null,
    });
    shown = 0; $("txBody").innerHTML = "";
    toast("Capture démarrée");
  } catch (e) { setErr("capErr", e.message); }
};
$("capStop").onclick = async () => {
  try { await post("/api/capture/stop"); toast("Capture arrêtée"); }
  catch (e) { setErr("capErr", e.message); }
};
$("capSave").onclick = async () => {
  try {
    const r = await post("/api/capture/save", {path: $("savePath").value.trim()});
    toast(r.transactions + " transactions enregistrées dans " + r.saved);
  } catch (e) { setErr("capErr", e.message); }
};
$("repStart").onclick = async () => {
  try {
    const src = $("repSource").value.trim();
    if (src) await post("/api/load", {path: src});
    await post("/api/replay/start", {listen_port: +$("repPort").value,
      mode: $("repMode").value});
    toast("Rejeu démarré");
  } catch (e) { setErr("repErr", e.message); }
};
$("repStop").onclick = async () => {
  try { await post("/api/replay/stop"); toast("Rejeu arrêté"); }
  catch (e) { setErr("repErr", e.message); }
};

async function loadInterfaces() {
  try {
    const d = await (await fetch("/api/sniff/interfaces")).json();
    const sel = $("snifIface");
    sel.innerHTML = "";
    ["any", ...d.interfaces.filter(i => i !== "any")].forEach(i => {
      const o = document.createElement("option"); o.value = i; o.textContent = i;
      sel.appendChild(o);
    });
  } catch (e) { /* ignore */ }
}
$("snifStart").onclick = async () => {
  try {
    const ports = $("snifPorts").value.split(",").map(s => +s.trim()).filter(Boolean);
    await post("/api/sniff/start", {interface: $("snifIface").value, ports});
    toast("Capture réseau démarrée");
  } catch (e) { setErr("snifErr", e.message); }
};
$("snifStop").onclick = async () => {
  try { await post("/api/sniff/stop"); toast("Capture réseau arrêtée"); }
  catch (e) { setErr("snifErr", e.message); }
};
$("snifSave").onclick = async () => {
  try {
    const r = await post("/api/sniff/save", {path: $("snifPath").value.trim()});
    toast(r.transactions + " transactions enregistrées dans " + r.saved);
  } catch (e) { setErr("snifErr", e.message); }
};
$("pcapImport").onclick = async () => {
  try {
    const r = await post("/api/sniff/import", {path: $("pcapPath").value.trim()});
    toast(r.imported + " trames importées, " + r.transactions + " transactions");
  } catch (e) { setErr("snifErr", e.message); }
};
loadInterfaces();

setInterval(pollStatus, 1000);
setInterval(pollExchanges, 700);
pollStatus();
</script>
</body>
</html>
'''


if __name__ == "__main__":
    main()
