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
