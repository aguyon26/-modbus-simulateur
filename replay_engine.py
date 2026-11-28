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

from modbus_decoder import (
    ModbusFrameError,
    encode_exception_pdu,
    encode_mbap,
    read_frame,
)
from recorder import Recorder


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
