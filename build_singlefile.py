"""Genere modbus_sim.py : executable mono-fichier, sans dependance.

Usage :  python3 build_singlefile.py
Resultat : modbus_sim.py (a copier sur smartphone ou PC, lancement :
           python3 modbus_sim.py [--port 8080])
"""

import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))

MODULES = [
    "modbus_decoder.py",
    "recorder.py",
    "proxy_engine.py",
    "replay_engine.py",
    "sniffer_engine.py",
    "app.py",
]

CROSS_IMPORTS = re.compile(
    r"^\s*from (modbus_decoder|recorder|proxy_engine|replay_engine|"
    r"sniffer_engine) import "
    r"(?:\((?:[^)]*)\)|[^\n]*)\n?",
    re.MULTILINE,
)

HEADER = '''#!/usr/bin/env python3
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

'''


def main():
    parts = [HEADER]
    for module in MODULES:
        with open(os.path.join(ROOT, module), encoding="utf-8") as fh:
            code = fh.read()
        code = CROSS_IMPORTS.sub("", code)
        code = re.sub(r'\n*if __name__ == "__main__":\n    main\(\)\s*$', "", code)
        parts.append(code.rstrip() + "\n\n\n")

    with open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8") as fh:
        html = fh.read()
    assert "'''" not in html, "l'HTML ne doit pas contenir de triple quotes"
    parts.append(f'EMBEDDED_INDEX_HTML = r\'\'\'{html}\'\'\'\n\n\n')
    parts.append('if __name__ == "__main__":\n    main()\n')

    with open(os.path.join(ROOT, "modbus_sim.py"), "w", encoding="utf-8") as fh:
        fh.write("".join(parts))

    size = os.path.getsize(os.path.join(ROOT, "modbus_sim.py"))
    print(f"OK : modbus_sim.py genere ({size} octets)")


if __name__ == "__main__":
    main()
