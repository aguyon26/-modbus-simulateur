# Guide d'utilisation — Simulateur Modbus TCP

Guide pas à pas pour capturer les échanges entre un maître et ses esclaves
Modbus TCP, les visualiser, puis les rejouer.

---

## 1. Installation

### PC (Windows / Linux / macOS)

```bash
# Version simple : Python 3.8+ requis, aucune dépendance
git clone https://github.com/aguyon26/-modbus-simulateur.git
cd -modbus-simulateur
python3 app.py
```

Ou avec l'exécutable mono-fichier (rien à cloner) :

```bash
python3 modbus_sim.py
```

Puis ouvrir **http://localhost:8080** dans un navigateur.

### Vrai exécutable (sans Python installé)

```bash
pip install pyinstaller
pyinstaller --onefile modbus_sim.py
# → dist/modbus_sim(.exe), double-clic
```

### Android

- **Pydroid 3** (le plus simple) : installer depuis le Play Store, ouvrir
  `modbus_sim.py`, appuyer sur ▶, ouvrir `http://localhost:8080` dans Chrome.
- **APK** : télécharger l'artefact `simulateur-modbus-apk` depuis l'onglet
  [Actions](https://github.com/aguyon26/-modbus-simulateur/actions) du dépôt,
  décompresser, installer le `.apk` (autoriser « applications inconnues »).

### Rappel des ports

| Composant | Port par défaut | Rôle |
|---|---|---|
| Tableau de bord web | 8080 | interface visuelle |
| Capture (proxy) | 5020 | le maître s'y connecte |
| Rejeu (esclave) | 5021 | le maître s'y connecte |
| Sniffer | 502 | ports Modbus écoutés (configurable) |

Tous les ports sont configurables dans l'interface.

---

## 2. Premier test en 3 minutes (sans aucun matériel)

L'outil embarque un **esclave virtuel** (4 zones de 1000 mots/bits) :
aucun automate nécessaire pour découvrir l'outil.

1. Lancer l'application → ouvrir `http://localhost:8080`
2. Panneau **Capture (proxy)** : laisser « Esclave amont » vide,
   port `5020` → **Démarrer la capture**
3. Faire dialoguer un maître de test vers `localhost:5020`.
   Sans client Modbus sous la main, ce mini-script suffit :

   ```python
   import socket, struct
   s = socket.create_connection(("localhost", 5020))
   # lecture de 4 mots à partir de l'adresse 100 (FC3, esclave 1)
   s.sendall(struct.pack(">HHHB", 1, 0, 6, 1) + bytes([0x03, 0x00, 0x64, 0x00, 0x04]))
   print(s.recv(256).hex())
   # écriture de la valeur 42 à l'adresse 100 (FC6)
   s.sendall(struct.pack(">HHHB", 2, 0, 6, 1) + bytes([0x06, 0x00, 0x64, 0x00, 0x2A]))
   print(s.recv(256).hex())
   # relecture : le 100 contient maintenant 42
   s.sendall(struct.pack(">HHHB", 3, 0, 6, 1) + bytes([0x03, 0x00, 0x64, 0x00, 0x04]))
   print(s.recv(256).hex())
   ```

4. Les échanges apparaissent en direct dans le tableau : fonction, adresse,
   valeurs, hexadécimal brut (survoler la colonne HEX pour les deux trames).
5. **Arrêter** puis **Enregistrer** → `captures/capture.json`.

---

## 3. Capturer les échanges d'un vrai maître

Trois situations, selon ce que tu peux toucher.

### Cas A — Le maître est un logiciel que tu configures (script, outil de test)

Le plus simple : **le proxy**.

1. Panneau **Capture (proxy)** :
   - *Avec esclaves réels* : renseigner l'IP:port de l'esclave amont
     (ex. `192.168.1.10` / `502`) — le proxy transparence tout en capturant
   - *Sans matériel* : laisser vide (esclave virtuel)
   - Port d'écoute : `5020` → **Démarrer la capture**
2. Pointe le maître vers `IP_DU_PC:5020` au lieu des esclaves
3. Fais travailler le maître : chaque requête/réponse est capturée,
   y compris plusieurs esclaves (Unit ID distincts)
4. **Enregistrer** le scénario en JSON

### Cas B — Le maître est un automate qu'on ne peut pas modifier

Il faut capter le trafic sur le réseau (voir aussi le README, section
« Sniffer réseau passif ») :

- **Switch administrable** : port miroir (SPAN) vers le PC qui exécute
  l'outil, puis panneau **Sniffer réseau** → interface → **Démarrer**
  (lancer l'outil avec `sudo` : la capture brute exige les privilèges root)
- **Switch non administrable** : TAP réseau (ex. ProfiShark) ou petit
  switch administrable intercalé, même manipulation
- **Pas d'accès au réseau** : capturer avec Wireshark/tcpdump sur une
  machine qui voit le trafic (le maître lui-même, un esclave ouvert),
  puis importer le fichier `.pcap` dans le panneau **Sniffer réseau** →
  **Importer** — aucun privilège requis pour l'import

Dans tous les cas : **Enregistrer** sous `captures/sniff.json`.
Chaque transaction est étiquetée avec l'IP du maître et de l'esclave.

### Cas C — Tu n'as aucun accès réseau ni matériel

Utilise l'esclave virtuel (section 2) pour construire un scénario à la main
avec un client Modbus, ou déclare les scénarios directement dans le JSON
(voir format au README).

---

## 4. Rejouer un scénario

Le rejeu transforme le PC (ou le téléphone) en **esclave Modbus** qui
répond exactement comme lors de la capture — utile pour développer ou
tester un maître sans matériel, ou rejouer un incident.

1. Panneau **Rejeu (esclave)** :
   - *Fichier à rejouer* : chemin du JSON
     (vide = dernière capture terminée)
   - **Mode séquentiel** : rejoue les réponses **dans l'ordre exact** de la
     capture. Idéal pour reproduire un scénario complet (cycle de polling,
     séquence d'arrêt d'urgence, incident). Au-delà de la fin du scénario :
     exception 0x02.
   - **Mode correspondance exacte** : répond à toute requête **identique**
     à une requête capturée (même esclave, même fonction, même adresse).
     Idéal pour simuler un esclave en poll permanent.
2. Port d'écoute : `5021` → **Démarrer le rejeu**
3. Pointe le maître vers `IP_DU_PC:5021` — le compteur « réponses servies »
   monte à chaque requête satisfaite
4. Toute requête inconnue reçoit l'exception Modbus **0x02**
   (Illegal Data Address), comme un vrai esclave

Rejeu multi-esclaves : un seul serveur de rejeu répond pour **tous les
esclaves capturés** (appariement par Unit ID).

---

## 5. Lire le tableau des échanges

| Colonne | Contenu |
|---|---|
| `#`, `t (s)` | numéro et instant relatif de la transaction |
| `Esclave` | Unit ID Modbus |
| `Chemin réseau` | `maître:port → esclave:port` (sniffer) ou `proxy → esclave` |
| `Fonction` | nom lisible ; bleu = lecture, violet = écriture, rouge = exception |
| `Adresse`, `Qté` | adresse de départ et quantité demandée |
| `Requête` | valeurs écrites (les lectures affichent `—`) |
| `Réponse` | valeurs lues, ou exception décodée (ex. `Exception 2 — Illegal Data Address`) |
| `HEX` | trames brutes ; survoler pour voir requête et réponse complètes |

L'onglet **Proxy / Réseau** au-dessus du tableau bascule entre les
transactions capturées par le proxy et celles capturées par le sniffer.

---

## 6. Fichiers d'enregistrement

Format JSON lisible :

```json
{
  "meta": {"source": "sniffer", "ports": [502], "created": "..."},
  "transactions": [
    {
      "t": 0.512, "unit": 1,
      "master": "192.168.1.5:44444", "slave": "10.0.0.2:502",
      "request":  {"pdu_hex": "0300640002", "fc": 3, "name": "Read Holding Registers", "address": 100, "quantity": 2},
      "response": {"pdu_hex": "030401f40000", "values": [500, 0]}
    }
  ]
}
```

- `pdu_hex` : contenu Modbus pur (sans en-tête TCP) — rejouable, vérifiable
- `values` : valeurs décodées, prêtes à relire
- Un fichier peut contenir plusieurs esclaves et des milliers de transactions

---

## 7. Ligne de commande (sans interface web)

```python
from proxy_engine import ProxyEngine
from replay_engine import ReplayEngine
from recorder import Recorder

rec = Recorder()
proxy = ProxyEngine(5020, "192.168.1.10", 502, rec)  # maître -> proxy -> esclave
proxy.start()
# ... le maître travaille ...
rec.save("capture.json")

replay = ReplayEngine(5021, Recorder.load("capture.json"), mode="sequence")
replay.start()  # esclave de rejeu sur le port 5021
```

---

## 8. Problèmes fréquents

| Symptôme | Cause / solution |
|---|---|
| « Privilèges root requis » (capture réseau) | Lancer avec `sudo python3 app.py`, ou importer un pcap à la place |
| La capture réseau ne voit que mon propre trafic | Le switch n'envoie pas le trafic des autres ports : il faut un port miroir (SPAN), un TAP, ou capturer sur le maître/esclave lui-même |
| Le maître n'atteint pas le proxy | Vérifier que le port (5020/5021) n'est pas bloqué par un pare-feu ; sur Android, autoriser l'app et vérifier le Wi-Fi |
| Port déjà utilisé | Changer le port dans l'interface (les ports < 1024 exigent root) |
| « Aucun enregistrement chargé » au rejeu | Terminer d'abord une capture (bouton Arrêter) ou saisir un chemin de fichier JSON |
| Le rejeu renvoie tout en exception 0x02 | Le maître interroge des adresses/quantités non capturées : enrichir la capture, ou utiliser le mode séquentiel |
| L'app Android se ferme | Vérifier la version Android (7.0+) et réinstaller l'APK |

---

## 9. Bonnes pratiques

- **Capture courte et ciblée** : un cycle de polling représentatif suffit ;
  évite des heures de capture sur un réseau chargé
- **Capture en production = lecture seule** : le proxy et le sniffer ne
  modifient jamais les trames ; le rejeu, lui, ne doit tourner que sur un
  réseau de test
- **Conserve les fichiers JSON** : ils constituent un référentiel de
  scénarios réutilisables (nominations explicites : `cycle_normal.json`,
  `incident_perte_lien.json`...)
- **Sécurité** : l'outil écoute sur toutes les interfaces réseau de la
  machine ; sur un réseau industriel partagé, préfère un pare-feu local ou
  lance-le sur une machine dédiée
