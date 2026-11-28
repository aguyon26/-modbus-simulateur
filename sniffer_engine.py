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

from modbus_decoder import ModbusFrameError, decode_pdu
from recorder import Recorder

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
