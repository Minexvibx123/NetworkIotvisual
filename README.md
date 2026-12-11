# Shelly Netzwerk-Scanner

Erfasst Shelly-Geräte **aller Generationen** und – über die FRITZ!Box – weitere
bekannte WLAN-/LAN-Clients im lokalen IPv4-Netzwerk. Das grafische Dashboard
zeigt Geräte, WLAN-Funkdaten und den aggregierten Internet-Traffic.
Auf Wunsch läuft alles dauerhaft als **Live-System**: Shelly-Geräte werden im
gewählten 5–10-Sekunden-Takt erneut geprüft, die FRITZ!Box-Clientliste wird
regelmäßig abgeglichen und das Dashboard automatisch aktualisiert. Der Zustand
wird in einer JSON-Datei gespeichert.

Der Scanner kombiniert mehrere Quellen, damit auch Geräte auftauchen, die auf
einen einfachen Port-80-Scan nicht antworten:

- TCP-Scan auf Port 80
- Shelly-RPC-/HTTP-Endpunkte (Gen1 bis Gen4)
- HTTP-Header-Fingerprint (`Server: ShellyHTTP`) auch bei Auth-Geräten
- Reverse-DNS-Sweep (findet schlafende Geräte über ihren Hostnamen)
- FRITZ!Box-Hostliste über TR-064 (WLAN- und LAN-Geräte)
- FRITZ!Box WLAN-Band, Kanal, Frequenz und Clientdaten, sofern TR-064-Zugriff besteht
- aggregierte WAN-Bytezähler der FRITZ!Box für den Gesamtverkehr
- optional mDNS (`_shelly._tcp.local.`)

![Vorschau](preview.png)

_Demo-Ansicht mit Beispieldaten (`--demo`). Echte Scans zeigen zusätzlich
Hostnamen, Offline-Geräte und die verwendeten Erkennungsquellen._

## Schnellstart

```bash
python3 shelly_scan.py
```

Das Skript erkennt die lokalen Subnetze automatisch, scannt Port 80, wertet
Reverse-DNS und die FRITZ!Box-Hostliste aus und schreibt am Ende die Datei
`shelly_netzwerk.html` in den aktuellen Ordner.

### Mit Browser öffnen

```bash
python3 shelly_scan.py --open
```

### Live-Modus (Dauerbetrieb)

```bash
python3 shelly_scan.py --live --open
```

Startet zusätzlich einen lokalen Webserver. Shelly-Geräte werden standardmäßig
alle **10 Sekunden** geprüft; die FRITZ!Box-Hostliste wird etwa alle 30 Sekunden
aktualisiert. Für 5 Sekunden:

```bash
python3 shelly_scan.py --live --interval 5 --open
```

Alle gefundenen Geräte und ihre Messwerte werden laufend in
`shelly_live_state.json` gespeichert. Mit `Strg+C` wird der Server beendet und
der Zustand sauber gesichert.

### Bestimmtes Subnetz scannen

```bash
python3 shelly_scan.py --subnet 192.168.1.0/24 --open
```

Mehrere Subnetze / VLANs:

```bash
python3 shelly_scan.py \
  --subnet 192.168.1.0/24 \
  --subnet 192.168.10.0/24 \
  --subnet 10.0.0.0/24
```

### Demo ohne Netzwerk-Scan

```bash
python3 shelly_scan.py --demo --open
```

### Gründlicher Scan (langsamer, findet mehr)

```bash
python3 shelly_scan.py --thorough --open
```

### Ohne FRITZ!Box oder ohne Reverse-DNS

```bash
python3 shelly_scan.py --no-fritzbox --open
python3 shelly_scan.py --no-dns --open
```

### FRITZ!Box mit Benutzer/Passwort

```bash
python3 shelly_scan.py --fritz-user meinuser --fritz-password meinpasswort --open
```

## Voraussetzungen

- Python 3.8 oder neuer
- Keine externen Pflicht-Pakete
- Optional für zusätzliche mDNS-Erkennung:

Debian/Ubuntu (empfohlen für das System-Python):

```bash
sudo apt update
sudo apt install python3-zeroconf
```

Alternativ in einer Python-Umgebung mit `pip`:

```bash
python3 -m pip install zeroconf
```

Ohne das Paket funktioniert der Scanner weiterhin; nur die zusätzliche mDNS-
Erkennung (z. B. Shelly-Geräte, die im normalen Scan fehlen) wird übersprungen.

## Optionen

| Option                | Bedeutung                                             |
| --------------------- | ----------------------------------------------------- |
| `--subnet CIDR`       | Zu scannendes Subnetz (mehrfach möglich)              |
| `--timeout SEK`       | HTTP-Timeout pro Gerät (Standard: 1.5)                |
| `--scan-timeout SEK`  | TCP-Timeout beim Host-Scan (Standard: 0.35)           |
| `--workers N`         | Parallele Verbindungen (Standard: 128)                |
| `--output DATEI`      | Pfad für das HTML-Dashboard                           |
| `--json DATEI`        | Zusätzlich Rohdaten als JSON speichern                |
| `--live`              | Live-Modus mit lokalem Dashboard-Server               |
| `--interval SEK`      | Abfrageintervall im Live-Modus (Standard: 10, min. 2) |
| `--port PORT`         | Port des Live-Servers (Standard: 8765)                |
| `--host HOST`         | Bind-Adresse (Standard: 127.0.0.1)                    |
| `--state DATEI`       | Zustandsdatei (Standard: `shelly_live_state.json`)    |
| `--history-size N`    | Verlaufssamples pro Gerät (Standard: 500)             |
| `--no-mdns`           | mDNS-Erkennung deaktivieren                           |
| `--no-dns`            | Reverse-DNS-Sweep deaktivieren                        |
| `--no-fritzbox`       | FRITZ!Box-TR-064-Abfrage deaktivieren                 |
| `--fritz-user NAME`   | Benutzer für FRITZ!Box-TR-064 (optional)              |
| `--fritz-password PW` | Passwort für FRITZ!Box-TR-064 (optional)              |
| `--thorough`          | Langsamer, aber gründlicher Scan                      |
| `--open`              | Dashboard nach dem Scan im Browser öffnen             |
| `--demo`              | Beispieldaten statt Netzwerk-Scan                     |
| `--quiet`             | Weniger Terminal-Ausgaben                             |

## Was das Dashboard zeigt

- **Live-Modus** (`--live`): grüner Statuspunkt im Kopf, automatische
  Aktualisierung im gewählten Intervall und Anzeige „Zuletzt online“ pro Gerät.
  Filter, Suche und Sortierung bleiben beim Aktualisieren erhalten.
- **Gruppierte Netzwerkkarte**: Geräte sind in drei Zonen angeordnet – Shelly,
  WLAN-Clients und LAN/sonstige Geräte. Die FRITZ!Box steht als zentraler
  Knoten darüber; Farben unterscheiden Shelly-Generationen bzw. Verbindungstyp.
  Offline-Geräte erscheinen gestrichelt/gedimmt. Klick auf einen Knoten springt
  zur passenden Gerätekarte.
- **Statistiken**: alle Netzwerkgeräte, online/offline, WLAN-Clients, Shellys und
  die Shelly-Leistung.
- **WLAN-Funk & Traffic**: erkannte Funkzellen mit Band, Kanal und Frequenz;
  im Live-Modus eine Verlaufskurve für den gesamten WAN-Download/-Upload.
- **Netzwerkgerätekarten**: Clients aus der FRITZ!Box-Hostliste mit IP/MAC,
  Verbindungstyp und – sofern verfügbar – WLAN-Band, Kanal, Frequenz, Signal,
  SSID und Linkrate.
- **Dienste finden**: Home Assistant, mögliche MQTT-Broker und mögliche Tuya-
  Geräte werden anhand erkannter HTTP-Fingerprints, offener Standardports und
  Hostnamen markiert. Jeder Treffer zeigt die Erkennungsgrundlage.
- **Shelly-Gerätekarten** mit:
  - Name, Hostname, Modell, Gerätetyp
  - IP-Adresse und MAC
  - Generation (Gen1–Gen4 oder „Gen ?“) und Firmware
  - Online-/Offline-Status und Herkunft (Scan, DNS, FRITZ!Box)
  - Uptime, WLAN-Signalstärke (RSSI)
  - Leistung, Temperatur, Luftfeuchte, Batterie, Anzahl Kanäle
  - Cloud-, MQTT- und Auth-Status
  - **Protokoll-Chips** pro Gerät: grün = unterstützt, gelb = bedingt,
    grau/durchgestrichen = nicht unterstützt, gestrichelt = unbekannt
- **Protokoll-Zusammenfassung**: zeigt, wie viele Geräte MQTT, Zigbee, Matter,
  BLE, CoAP, Modbus und Ethernet unterstützen (inkl. „0“, wenn keine vorhanden)
- **Suche und Filter** nach Status, Generation, Gerätetyp und Protokoll sowie
  Suche über Name, Hostname, Modell und IP
- **Sortierung** nach IP, Name, Generation oder Leistung
- **JSON-Export** direkt aus dem Dashboard
- **Demo-Banner**: macht unmissverständlich klar, wenn Beispieldaten angezeigt
  werden (`--demo`)

## Live-Modus

```bash
python3 shelly_scan.py --live --interval 5 --open
```

Ablauf:

1. Einmalige Discovery wie im statischen Modus (TCP, Reverse-DNS, FRITZ!Box,
   optional mDNS).
2. Shelly-IP-Adressen werden im gewählten Intervall erneut geprüft; die
   FRITZ!Box-Clientliste wird etwa alle 30 Sekunden abgeglichen.
3. Online-/Offline-Status und Shelly-Messwerte werden laufend fortgeschrieben;
   aggregierte WAN-Zähler werden höchstens alle 10 Sekunden aktualisiert.
4. Das Dashboard zeigt Download-/Uploadrate des gesamten Routers sowie WLAN-
   Funkzellen. Der WAN-Zähler ist **nicht pro Gerät**.
5. Das Dashboard holt die Daten über `/api/state` und rendert die Ansicht ohne
   Neuladen neu. Filter, Suche und Sortierung bleiben erhalten.
6. Bei jedem Poll wird der Zustand atomar in `shelly_live_state.json`
   gespeichert.

Der Zustand enthält pro Gerät unter anderem:

- `first_seen` – wann das Gerät erstmals gefunden wurde
- `last_seen` – letzter erfolgreicher Kontakt
- `last_check` – letzte Prüfung (auch bei offline)
- `misses` – aufeinanderfolgende Fehlversuche
- `history` – Verlauf von Online-Status und Messwerten

Mit `--state DATEI` lässt sich eine andere Datei verwenden, mit
`--history-size N` die Zahl der Verlaufssamples pro Gerät begrenzen (Standard:
500). Ein Löschen der Datei setzt die Historie zurück; gespeicherte Geräte
werden beim nächsten Start aber wieder aufgenommen.

**Wichtig:** Shelly-Geräte werden im Live-Modus auf den beim Start gefundenen
IPs geprüft. Neue WLAN-/LAN-Clients können über die regelmäßig aktualisierte
FRITZ!Box-Hostliste automatisch hinzukommen; ohne FRITZ!Box-TR-064 bleiben neue
Clients bis zum nächsten vollständigen Scan unentdeckt.

**Sicherheit:** Der Server bindet standardmäßig nur an `127.0.0.1`. Mit
`--host 0.0.0.0` ist das Dashboard im gesamten LAN erreichbar – **ohne Login**.
Nicht ins Internet weiterleiten. Der konfigurierbare Dashboard-Port ist
`--port` (Standard: 8765); zusätzlich werden Port 80 der Geräte und Port 49000
der FRITZ!Box benötigt.

API-Endpunkte:

- `/api/state` – aktueller Zustand ohne Historie
- `/api/state/full` – aktueller Zustand inklusive Historie
- `/api/export` – JSON-Download des Zustands

## Protokoll-Kompatibilität

Die Anzeige beschreibt die **Fähigkeiten** der Geräte, nicht ob ein Protokoll
gerade aktiviert ist. Die Erkennung basiert auf Generation, Modell und – falls
lesbar – der Shelly-Konfiguration.

| Generation | MQTT | CoAP | BLE  | WebSocket | Matter   | Zigbee   | Ethernet | Modbus   |
| ---------- | ---- | ---- | ---- | --------- | -------- | -------- | -------- | -------- |
| Gen1       | ja¹  | ja   | nein | nein      | nein     | nein     | nein     | nein     |
| Gen2 Plus  | ja   | nein | ja   | ja        | nein     | nein     | nein     | bedingt² |
| Gen2 Pro   | ja   | nein | ja   | ja        | nein     | nein     | ja       | bedingt² |
| Gen3       | ja   | nein | ja   | ja        | bedingt³ | nein     | nein     | bedingt² |
| Gen4       | ja   | nein | ja   | ja        | ja       | bedingt⁴ | bedingt⁵ | bedingt² |

- ¹ Gen1 nutzt das ältere `/shellies/...`-MQTT-Schema ohne TLS. MQTT und Shelly
  Cloud schließen sich bei Gen1 gegenseitig aus.
- ² Modbus TCP (Port 502) nur bei dafür ausgestatteten Modellen, z. B.
  Pro 3EM und EM-Modellen.
- ³ Matter nur bei ausgewählten, CSA-zertifizierten Gen3-Modellen ab Firmware
  1.6; muss manuell aktiviert werden.
- ⁴ Zigbee 3.0 ist bei Gen4 ein **alternatives Firmware-Profil**, nicht
  gleichzeitig mit Matter. Umschalten per 5-fachem Tastendruck oder
  „Alternative Firmware“; im Zigbee-Modus verlässt das Gerät das Wi-Fi-Netz.
- ⁵ Ethernet nur bei Pro-Modellen.

## Funktionsweise

1. **Host-Scan**: TCP-Verbindung auf Port 80 in allen lokalen Subnetzen.
2. **Reverse-DNS-Sweep**: Parallele Auflösung aller IPs. Geräte mit
   Shelly-Hostnamen werden auch dann gefunden, wenn Port 80 geschlossen ist
   (z. B. schlafende Batteriegeräte).
3. **FRITZ!Box TR-064**: Liest die Hostliste der FRITZ!Box (IP, MAC, Hostname,
   Aktiv-Status). Damit werden Geräte ergänzt und offline dargestellt.
4. **Shelly-Prüfung**:
   - Gen2/Gen3/Gen4: `GET /rpc/Shelly.GetDeviceInfo`
   - Gen1: `GET /shelly`
   - Fallback: HTTP-Header `Server: ShellyHTTP` (auch bei Auth-Geräten)
5. **Details**:
   - Gen2+: `Shelly.GetConfig` und `Shelly.GetStatus`
   - Gen1: `/settings` und `/status`
6. **Protokoll-Erkennung**: Aus Generation, Modell, App und gelesener
   Konfiguration wird pro Shelly bestimmt, welche Protokolle unterstützt werden
   (MQTT, Zigbee, Matter, BLE, CoAP, HTTP, WebSocket, Cloud, Ethernet, Modbus).
7. **Diensterkennung**: Für online erreichbare Geräte werden typische Ports für
   Home Assistant, MQTT und Tuya geprüft. HTTP auf Port 8123 wird zusätzlich
   anhand der Root-Seite gefingerprinted. Die Erkennung ist bewusst begrenzt und
   markiert unbestätigte Port-/Namenshinweise als „möglich“.
8. **Optional mDNS**: Suche nach `_shelly._tcp.local.` (falls `zeroconf`
   installiert ist). Das hilft z. B. bei Geräten in anderen Subnetzen.
9. **HTML-Erzeugung**: Alle Daten werden direkt in eine einzelne, offline
   nutzbare HTML-Datei eingebettet. Kein CDN, kein Webserver nötig.
10. **Optionaler Live-Modus**: Ein lokaler HTTP-Server liefert Dashboard und
    Zustand. Ein Hintergrund-Thread prüft Shelly-IP-Adressen im Intervall,
    gleicht die FRITZ!Box-Clientliste regelmäßig ab und speichert die Historie.

## Hinweise und Grenzen

- **Protokolle = Fähigkeiten**: Die Chips zeigen, was ein Gerät prinzipiell
  unterstützt. Ob MQTT, Zigbee oder Matter gerade aktiv ist, steht separat
  (z. B. „MQTT verbunden“) bzw. lässt sich bei Zigbee/Matter nur am Gerät selbst
  zuverlässig prüfen.
- **Live-Modus**: Shelly-Geräte werden im gewählten Intervall abgefragt. Die
  FRITZ!Box-Hostliste wird etwa alle 30 Sekunden ergänzt/abgeglichen; neue WLAN-
  und LAN-Clients können darüber automatisch erscheinen. Ohne TR-064 werden
  neue Clients erst beim nächsten vollständigen Scan gefunden.
- **Diensterkennung**: Prüft nur bekannte, online erreichbare Geräte auf wenige
  typische Ports (Home Assistant 8123, MQTT 1883/8883, Tuya 6668/6669). Das ist
  ein Hinweis, keine vollständige Protokollinventur. Home Assistant gilt nur
  mit HTTP-Fingerprint als bestätigt; ein offener Port allein bleibt „möglich“.
  MQTT-Portfund bedeutet nur möglicher Broker – daraus werden keine verbundenen
  MQTT-Clients abgeleitet. Tuya bleibt ohne gerätespezifische Authentifizierung
  oder Schlüssel ein möglicher Treffer. Es werden keine Anmeldedaten ausprobiert
  und keine MQTT-/Tuya-Befehle gesendet.
- **Zustandsdatei**: `shelly_live_state.json` wächst mit der Historie. Mit
  `--history-size` begrenzen oder die Datei bei Bedarf löschen. Bei
  Batteriegeräten kann der Status im Live-Modus zwischen online und offline
  schwanken, weil sie zwischendurch schlafen.
- **Dashboard-Server**: Standardmäßig nur lokal (`127.0.0.1`). `--host 0.0.0.0`
  macht die Ansicht im LAN ohne Authentifizierung erreichbar.
- **Nur IPv4 und Port 80**: Shelly-Geräte nutzen standardmäßig HTTP auf Port 80.
- **Offline-Geräte**: Geräte, die nur über DNS/FRITZ!Box bekannt sind, werden
  als offline angezeigt. Das ist normal bei schlafenden Batteriegeräten oder
  Geräten, die gerade nicht erreichbar sind.
- **Batteriegeräte** (z. B. H&T, TRV, manche Flood-/BLU-Geräte) schlafen oft und
  antworten nicht immer auf einen Scan. Sie erscheinen dann zumindest offline,
  wenn ihr Hostname „shelly“ enthält oder sie in der FRITZ!Box aktiv sind.
- **Eigene Hostnamen**: Geräte mit komplett eigenem Namen (z. B.
  „Speicher Stufe 1“) werden online trotzdem gefunden, weil alle aktiven
  FRITZ!Box-/DNS-Hosts geprüft werden. Sind sie offline und enthält weder
  Hostname noch Modell „shelly“, lassen sie sich nicht sicher zuordnen.
- **FRITZ!Box / alle Clients**: Die TR-064-Hostliste enthält auch allgemeine
  WLAN-/LAN-Geräte, nicht nur Shellys. Die WLAN-Hostdaten können je nach
  FRITZ!OS/Benutzerrechten fehlen. Für Funkzellen, Band, Kanal und Client-Signal
  kann ein TR-064-Benutzer nötig sein: `--fritz-user NAME --fritz-password PW`.
  Zugangsdaten nicht in öffentlich geteilte Skripte oder Logs schreiben.
- **Traffic pro Gerät**: Die hier verwendeten TR-064-Zähler liefern auf der
  getesteten FRITZ!Box nur kumulierte WAN-Bytes für den ganzen Router. Daraus
  werden im Live-Modus Gesamt-Upload/-Download berechnet; eine Zuordnung zu
  einzelnen Clients ist damit nicht möglich. Die angezeigte WLAN-Linkrate ist
  die Verbindungsgeschwindigkeit, kein gemessener Traffic.
- **FRITZ!Box**: Die Hostliste wird über TR-064 ohne Zugangsdaten gelesen, sofern
  die FRITZ!Box das erlaubt. Mit `--no-fritzbox` lässt sich diese Quelle
  abschalten.
- **VLANs / getrennte Netze**: Einzelne Subnetze mit `--subnet` angeben oder
  mDNS mit Reflector nutzen.
- **Authentifizierung**: Bei aktivierter Geräte-Authentifizierung sind manche
  Statusdaten ggf. nicht lesbar. Das Gerät wird trotzdem über den
  `Server: ShellyHTTP`-Header erkannt.
- **Große Netze**: Subnetze mit mehr als 4096 Adressen werden übersprungen.
  Bitte ein engeres `/24` angeben.
- **Firewall**: Der Rechner muss ausgehende Verbindungen im lokalen Netz auf
  Port 80 und zur FRITZ!Box auf Port 49000 erlauben.
- **Keine Cloud**: Es werden keine Shelly-Cloud-Zugangsdaten benötigt. Alles
  läuft lokal.

## Dateien

| Datei                    | Zweck                                        |
| ------------------------ | -------------------------------------------- |
| `shelly_scan.py`         | Scanner + HTML-Generator                     |
| `shelly_netzwerk.html`   | Ergebnis (wird beim statischen Lauf erzeugt) |
| `shelly_netzwerk.json`   | Optionales JSON (mit `--json`)               |
| `shelly_live_state.json` | Live-Zustand inkl. Historie (mit `--live`)   |
| `preview.png`            | Screenshot der Demo-Ansicht                  |

## Beispielausgabe

```text
IP             Status   Gen  Modell          Name                  Firmware  Leistung
-------------  -------  ---  --------------  --------------------  --------  --------
192.168.1.21   online   2    SNSW-001P16EU   Wohnzimmer Steckdose  1.4.2     12.4 W
192.168.1.22   online   4    S3SW-002P16EU   Rollladen Büro        1.6.0      0.0 W
192.168.1.25   online   4    S3EM-002CXCEU   PV-Zähler             1.6.0    845.2 W
192.168.1.30   offline  1    Shelly H&T      Shelly H&T                       –
192.168.1.31   offline  ?    Shelly          Speicher-Stufe-1                 –
```

Im Dashboard werden zusätzlich Hostname, MAC, Quelle (Scan/DNS/FRITZ!Box),
Online-/Offline-Status sowie Temperatur, Luftfeuchte und Batterie angezeigt.

Viel Spaß beim Aufräumen des heimischen Shelly-Zoos. 🦞
