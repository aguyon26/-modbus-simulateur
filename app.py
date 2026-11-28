"""Application web : API JSON + tableau de bord.

Lance avec :  python3 app.py [--port 8080]
"""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from proxy_engine import ProxyEngine
from recorder import Recorder
from replay_engine import ReplayEngine
from sniffer_engine import DEFAULT_PORTS, SnifferEngine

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


if __name__ == "__main__":
    main()
