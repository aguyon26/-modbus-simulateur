# Simulateur Modbus TCP — Capture & Rejeu

> 📘 **Guide d'utilisation pas à pas** : voir [GUIDE.md](GUIDE.md)
> (premier test en 3 minutes, capture via proxy/SPAN/TAP/pcap, rejeu,
> dépannage).

Outil complet en **Python pur (aucune dépendance)** pour :

1. **Capturer** les échanges entre un maître et des esclaves Modbus TCP via un proxy transparent
2. **Sniffer** le trafic Modbus TCP directement sur le réseau (port miroir SPAN, TAP, ou import pcap) — plusieurs esclaves à la fois
3. **Visualiser** les échanges en direct dans une interface web
4. **Rejouer** les réponses enregistrées comme si les esclaves réels étaient encore là

```
                 ┌──────────────────────────────┐
   maître  ───►  │  PROXY (port 5020)           │ ───►  esclave réel
                 │  capture toutes les trames   │      (optionnel)
                 └──────────────────────────────┘
                 ┌──────────────────────────────┐
   maître  ───►  │  REJEU (port 5021)           │  ✗ aucun esclave requis :
                 │  sert les réponses enregistrées │   le scénario est rejoué
                 └──────────────────────────────┘
```

## Démarrage

```bash
python3 app.py                # tableau de bord sur http://localhost:8080
python3 app.py --port 9000    # autre port
```

Ouvrir **http://localhost:8080** dans un navigateur.

### Capturer

1. **Sans matériel** : laisser « Esclave amont » vide → l'**esclave virtuel intégré**
   (4 zones de 1000 mots/bits, Unit ID au choix) répond au maître.
   Pointer le maître sur `localhost:5020`.
2. **Avec un esclave réel** : renseigner son hôte/port (ex. `192.168.1.10:502`) →
   le proxy laisse passer le trafic tout en l'enregistrant.
3. Les échanges apparaissent en direct (fonction, adresse, valeurs, hexadécimal).
4. Cliquer **Enregistrer** pour sauvegarder dans `captures/capture.json`.

### Rejouer

- **Séquentiel** : rejoue les réponses dans l'ordre exact du scénario capturé
  (idéal pour reproduire une séquence complète).
- **Correspondance exacte** : répond à chaque requête identique à une requête
  enregistrée (idéal pour simuler un esclave en poll permanent).
- Toute requête sans correspondance renvoie l'exception Modbus **0x02**
  (Illegal Data Address).

## Sniffer réseau passif (multi-esclaves)

Trois façons d'« aspirer » les échanges qui circulent sur le réseau :

### 1. Capture live sur une interface (privilèges root requis)

Lance l'outil avec `sudo` et démarre la capture réseau dans l'interface
(interface, ports Modbus — 502 par défaut). Chaque connexion maître→esclave
est suivie indépendamment : les transactions sont étiquetées avec l'IP de
l'esclave, donc **plusieurs esclaves sont capturés en même temps**.

```bash
sudo python3 app.py            # ou sudo python3 modbus_sim.py
```

### 2. Import d'un fichier pcap (sans privilèges)

Capture au préalable avec tcpdump ou Wireshark, puis importe le fichier :

```bash
sudo tcpdump -i eth0 -w capture.pcap port 502
# puis : interface web -> panneau Sniffer -> Importer un fichier pcap
```

### 3. Port miroir (SPAN) — le point clé sur un switch

> ⚠️ Sur un switch, le mode promiscuous **ne suffit pas** : un switch n'envoie
> les trames unicast qu'au port de destination. Pour voir tout le trafic :
> - configure un **port miroir (SPAN)** sur le switch vers la machine qui exécute le sniffer, ou
> - utilise un **TAP réseau** physique, ou
> - capture directement sur le maître ou l'esclave lui-même.

Le rejeu fonctionne ensuite comme pour le proxy : enregistre la capture
réseau en JSON, charge-la dans le panneau Rejeu — le serveur de rejeu répond
alors pour **tous les esclaves capturés** (appariement par Unit ID).

## Fonctions Modbus supportées

| Code | Fonction | Sens |
|------|----------|------|
| 0x01 | Read Coils | lecture |
| 0x02 | Read Discrete Inputs | lecture |
| 0x03 | Read Holding Registers | lecture |
| 0x04 | Read Input Registers | lecture |
| 0x05 | Write Single Coil | écriture |
| 0x06 | Write Single Register | écriture |
| 0x0F | Write Multiple Coils | écriture |
| 0x10 | Write Multiple Registers | écriture |

Les exceptions (0x01–0x0B) sont décodées et affichées.

## API HTTP

| Route | Méthode | Description |
|---|---|---|
| `/api/status` | GET | état des moteurs capture/rejeu |
| `/api/exchanges?since=N` | GET | nouvelles transactions capturées |
| `/api/capture/start` | POST | `{listen_port, upstream_host?, upstream_port?}` |
| `/api/capture/stop` | POST | arrête la capture |
| `/api/capture/save` | POST | `{path}` sauvegarde le JSON |
| `/api/load` | POST | `{path}` charge un enregistrement |
| `/api/replay/start` | POST | `{listen_port, source_path?, mode: match\|sequence}` |
| `/api/replay/stop` | POST | arrête le rejeu |

## Format d'enregistrement (JSON)

```json
{
  "meta": {"source": "proxy", "listen_port": 5020, "upstream": "esclave virtuel"},
  "transactions": [
    {
      "t": 0.512, "unit": 1,
      "request":  {"pdu_hex": "0300640002", "fc": 3, "name": "Read Holding Registers", "address": 100, "quantity": 2},
      "response": {"pdu_hex": "030401f40000", "values": [500, 0]}
    }
  ]
}
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Couvre : décodage des trames, esclave virtuel, capture proxy multi-esclaves,
sauvegarde/chargement JSON, et rejeu en modes séquentiel et correspondance.

## Exécutable mono-fichier & smartphone

`python3 build_singlefile.py` génère **`modbus_sim.py`** : un exécutable unique
(~40 Ko) contenant tout — serveur, proxy, esclave virtuel, rejeu et interface
embarquée. Aucune installation, aucun module externe : Python 3.8+ suffit.

### Android

**Option 1 — Pydroid 3 (le plus simple)**
1. Installer [Pydroid 3](https://play.google.com/store/apps/details?id=ru.iiec.pydroid3) depuis le Play Store
2. Copier `modbus_sim.py` sur le téléphone, l'ouvrir dans Pydroid 3, appuyer sur ▶
3. Ouvrir `http://localhost:8080` dans Chrome

**Option 2 — Termux**
```bash
pkg install python
cd /sdcard/Download && python3 modbus_sim.py
```
Puis `http://localhost:8080` dans le navigateur. Avec le mode "app" du
navigateur (Ajouter à l'écran d'accueil), l'interface s'utilise comme une
application native.

Le maître Modbus (PC, SCADA, automate) se connecte alors à
`IP_DU_TELEPHONE:5020` (capture) ou `IP_DU_TELEPHONE:5021` (rejeu) — les deux
appareils doivent être sur le même réseau Wi-Fi.

### iPhone / iPad

Via [a-Shell](https://apps.apple.com/app/a-shell/id1473805435) ou
[Pyto](https://apps.apple.com/app/pyto-ide/id1436650069) :
`python modbus_sim.py` puis ouvrir `http://localhost:8080` dans Safari.

### PC (Windows / Linux / macOS) — vrai exécutable

```bash
pip install pyinstaller
pyinstaller --onefile modbus_sim.py
# -> dist/modbus_sim(.exe) : double-clic, aucun Python requis
```

> Un vrai APK Android nécessiterait Kivy/Buildozer et la chaîne de compilation
> Android (SDK/NDK) ; la voie Pydroid/Termux ci-dessus donne le même résultat
> sans usine à gaz.

### APK Android (via GitHub Actions)

Le dépôt contient le packaging Android complet :
- `main.py` — application Kivy qui démarre le serveur et ouvre le tableau de bord dans le navigateur du téléphone
- `buildozer.spec` — configuration de compilation (arm64-v8a, Android 7+, permission INTERNET)
- `.github/workflows/build-apk.yml` — build automatique de l'APK sur GitHub Actions

Pour obtenir l'APK : pousser le dépôt sur GitHub (branche `main`), attendre
la fin de l'action (~20-30 min au premier build), puis télécharger l'artefact
`simulateur-modbus-apk` dans l'onglet **Actions**. Installer le fichier
`.apk` sur le téléphone (autoriser « installer des applications inconnues »).
Il s'agit d'un APK **debug** : parfait pour un usage interne, à signer en
release pour une distribution formelle.

## Utilisation en ligne de commande (sans interface)

```python
from proxy_engine import ProxyEngine
from replay_engine import ReplayEngine
from recorder import Recorder

rec = Recorder()
proxy = ProxyEngine(5020, "192.168.1.10", 502, rec)   # capture vers esclave réel
proxy.start()
# ... le maître travaille ...
rec.save("capture.json")

replay = ReplayEngine(5021, Recorder.load("capture.json"), mode="sequence")
replay.start()   # rejoue le scénario sur le port 5021
```
