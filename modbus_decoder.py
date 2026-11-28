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
