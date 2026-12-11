#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
shelly_scan.py
==============

Findet Shelly-Geräte im lokalen IPv4-Netzwerk und erzeugt ein
selbstständiges HTML-Dashboard (ohne Internet/CDN) mit allen Infos.

Erkennung:
  * TCP-Scan auf Port 80 der lokalen Subnetze
  * Abfrage von /rpc/Shelly.GetDeviceInfo (Gen2+) und /shelly (Gen1)
  * HTTP-Header-Fingerprint (Server: ShellyHTTP) auch bei Auth-Geräten
  * Reverse-DNS-Sweep: findet auch schlafende Geräte über ihren Hostnamen
  * FritzBox TR-064: liest die Hostliste der FRITZ!Box (optional)
  * optionale mDNS-Erkennung über "_shelly._tcp.local." (Paket zeroconf)

Beispiele:
    python3 shelly_scan.py
    python3 shelly_scan.py --subnet 192.168.1.0/24 --open
    python3 shelly_scan.py --subnet 192.168.1.0/24 --subnet 10.0.0.0/24
    python3 shelly_scan.py --demo --open
    python3 shelly_scan.py --live --interval 5 --open

Benötigt nur die Python-Standardbibliothek.
Optional für mDNS:  pip install zeroconf
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as _dt
import html as _html
import http.server
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional


# ---------------------------------------------------------------------------
# HTTP / Geräte-Erkennung
# ---------------------------------------------------------------------------

def http_request(ip: str, path: str, timeout: float) -> tuple[Optional[int], dict[str, str], str]:
    """GET http://<ip><path>; liefert (status, headers, body) oder (None, {}, "")."""
    url = f"http://{ip}{path}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "shelly-network-scan/1.1",
            "Accept": "application/json, text/plain, */*",
            "Connection": "close",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(256 * 1024).decode("utf-8", "replace")
            return resp.status, {k: v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(16 * 1024).decode("utf-8", "replace")
        except Exception:
            pass
        headers = {k: v for k, v in (exc.headers or {}).items()}
        return exc.code, headers, body
    except Exception:
        return None, {}, ""


def http_get(ip: str, path: str, timeout: float) -> tuple[Optional[int], str]:
    status, _headers, body = http_request(ip, path, timeout)
    return status, body


def fetch_json(ip: str, path: str, timeout: float) -> Optional[dict]:
    status, body = http_get(ip, path, timeout)
    if status == 200 and body:
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass
    return None


SHELLY_HOST_RE = re.compile(r"shelly", re.I)


def _header_value(headers: dict[str, str], name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return ""


def looks_like_shelly(headers: dict[str, str], body: str = "") -> bool:
    """Erkennt Shelly auch dann, wenn die JSON-Endpunkte 401/403 liefern."""
    server = _header_value(headers, "Server")
    if "shelly" in server.lower():
        return True
    return "shelly" in body[:4000].lower()


def _parse_json_body(status: Optional[int], body: str) -> Optional[dict]:
    if status == 200 and body:
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass
    return None


def _clean_hostname(hostname: Optional[str]) -> str:
    if not hostname:
        return ""
    return str(hostname).split(".")[0].strip()


def guess_generation(model: Any = "", app: Any = "", hostname: Any = "", gen: Any = None) -> int:
    """Bestimmt die Generation aus RPC-Feld, Modell, App oder Hostname."""
    try:
        value = int(gen)
        if value in (1, 2, 3, 4):
            return value
    except (TypeError, ValueError):
        pass
    text = f"{model or ''} {app or ''} {hostname or ''}".lower()
    if re.search(r"\bgen\s*4\b|\bs4[a-z]", text):
        return 4
    if re.search(r"\bgen\s*3\b|\bs3[a-z]", text):
        return 3
    if re.search(r"\bgen\s*2\b|\bs2[a-z]|\bplus|\bpro\b|\bsnsw|\bsnpl|\bspsw|\bshellywall", text):
        return 2
    if re.search(
        r"\bshsw|\bshplg|\bshdm|\bshrgbw|\bshht|\bshfw|\bshdw|\bshuni|\bshem|"
        r"\bshbd|\bshblb|\bshsp|\bshsen|\bshelly1|\bshelly2|\bshellyplug|"
        r"\bshellydimmer|\bshellyrgbw|\bshellyht|\bshellyflood|\bshellydw|"
        r"\bshellymotion|\bshellysmoke|\bshellygas|\bshellytrv",
        text,
    ):
        return 1
    return 0


def infer_from_hostname(hostname: Optional[str]) -> dict:
    """Leitet Modell/Generation/Gerätetyp aus einem Shelly-Hostnamen ab."""
    label = _clean_hostname(hostname).lower()
    rules = [
        (r"^shellyplus1pm", "Shelly Plus 1PM", "Plus1PM", 2, "Relais"),
        (r"^shellyplus2pm", "Shelly Plus 2PM", "Plus2PM", 2, "Relais"),
        (r"^shellyplus1", "Shelly Plus 1", "Plus1", 2, "Relais"),
        (r"^shellyplus2", "Shelly Plus 2", "Plus2", 2, "Relais"),
        (r"^shellyplusplug", "Shelly Plus Plug S", "PlusPlugS", 2, "Steckdose"),
        (r"^shellyplusht", "Shelly Plus H&T", "PlusHT", 2, "Sensor"),
        (r"^shellyplussmoke", "Shelly Plus Smoke", "PlusSmoke", 2, "Sensor"),
        (r"^shellyplusi4", "Shelly Plus i4", "PlusI4", 2, "Eingang"),
        (r"^shellyplusdimmer", "Shelly Plus Dimmer", "PlusDimmer", 2, "Dimmer"),
        (r"^shellyplusrgbw", "Shelly Plus RGBW PM", "PlusRGBWPM", 2, "Licht"),
        (r"^shellyplusuni", "Shelly Plus Uni", "PlusUni", 2, "Sensor"),
        (r"^shellyplus", "Shelly Plus", "Plus", 2, "Shelly"),
        (r"^shellypro1pm", "Shelly Pro 1PM", "Pro1PM", 2, "Relais"),
        (r"^shellypro2pm", "Shelly Pro 2PM", "Pro2PM", 2, "Relais"),
        (r"^shellypro4pm", "Shelly Pro 4PM", "Pro4PM", 2, "Relais"),
        (r"^shellypro3em", "Shelly Pro 3EM", "Pro3EM", 2, "Strommessung"),
        (r"^shellypro1", "Shelly Pro 1", "Pro1", 2, "Relais"),
        (r"^shellypro2", "Shelly Pro 2", "Pro2", 2, "Relais"),
        (r"^shellypro3", "Shelly Pro 3", "Pro3", 2, "Relais"),
        (r"^shellypro4", "Shelly Pro 4", "Pro4", 2, "Relais"),
        (r"^shellypro", "Shelly Pro", "Pro", 2, "Shelly"),
        (r"^shellywall", "Shelly Wall Display", "WallDisplay", 2, "Display"),
        (r"^shellytrv", "Shelly TRV", "TRV", 1, "Heizung"),
        (r"^shellyht", "Shelly H&T", "H&T", 1, "Sensor"),
        (r"^shellyflood", "Shelly Flood", "Flood", 1, "Sensor"),
        (r"^shellydw", "Shelly Door/Window", "DoorWindow", 1, "Sensor"),
        (r"^shellymotion", "Shelly Motion", "Motion", 1, "Sensor"),
        (r"^shellysmoke", "Shelly Smoke", "Smoke", 1, "Sensor"),
        (r"^shellygas", "Shelly Gas", "Gas", 1, "Sensor"),
        (r"^shellybutton", "Shelly Button 1", "Button1", 1, "Sensor"),
        (r"^shellyuni", "Shelly Uni", "Uni", 1, "Sensor"),
        (r"^shellyem3|^shelly3em", "Shelly 3EM", "3EM", 1, "Strommessung"),
        (r"^shellyem", "Shelly EM", "EM", 1, "Strommessung"),
        (r"^shellyrgbw2", "Shelly RGBW2", "RGBW2", 1, "Licht"),
        (r"^shellybulb", "Shelly Bulb", "Bulb", 1, "Licht"),
        (r"^shellyduo", "Shelly Duo", "Duo", 1, "Licht"),
        (r"^shellyvintage", "Shelly Vintage", "Vintage", 1, "Licht"),
        (r"^shellydimmer2", "Shelly Dimmer 2", "Dimmer2", 1, "Dimmer"),
        (r"^shellydimmer", "Shelly Dimmer", "Dimmer", 1, "Dimmer"),
        (r"^shelly1pm", "Shelly 1PM", "1PM", 1, "Relais"),
        (r"^shelly1l", "Shelly 1L", "1L", 1, "Relais"),
        (r"^shelly1", "Shelly 1", "1", 1, "Relais"),
        (r"^shelly2\.5|^shelly25", "Shelly 2.5", "2.5", 1, "Rollladen"),
        (r"^shelly2", "Shelly 2", "2", 1, "Rollladen"),
        (r"^shellyplug", "Shelly Plug", "Plug", 1, "Steckdose"),
    ]
    for pattern, model, app, gen, kind in rules:
        if re.search(pattern, label):
            return {
                "name": model,
                "model": model,
                "app": app,
                "gen": gen,
                "kind": kind,
                "inferred": True,
            }
    if label.startswith("shelly"):
        return {
            "name": _clean_hostname(hostname),
            "model": "Shelly",
            "app": "Shelly",
            "gen": guess_generation(hostname=label),
            "kind": "Shelly",
            "inferred": True,
        }
    return {}


def resolve_hostname(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def detect_protocols(
    gen: Any,
    model: Any = "",
    app: Any = "",
    cfg: Optional[dict] = None,
    settings: Optional[dict] = None,
    status: Optional[dict] = None,
    online: bool = True,
    header_only: bool = False,
) -> dict:
    """Ermittelt die unterstützten Protokolle anhand Generation/Modell/Konfiguration.

    Statuswerte: "yes" (unterstützt), "partial" (bedingt/optional),
    "no" (nicht unterstützt), "unknown" (nicht sicher bestimmbar).
    """
    cfg = cfg or {}
    settings = settings or {}
    status = status or {}
    try:
        gen_i = int(gen or 0)
    except (TypeError, ValueError):
        gen_i = 0
    known = gen_i in (1, 2, 3, 4)
    text = f"{model or ''} {app or ''}".lower()

    p: dict[str, str] = {}
    p["wifi"] = "yes" if (known or online) else "unknown"
    p["http"] = "yes" if (known or online) else "unknown"
    p["cloud"] = "yes" if (known or online) else "unknown"

    if known:
        p["mqtt"] = "yes"
    else:
        p["mqtt"] = "unknown"

    if gen_i >= 2:
        p["bluetooth"] = "yes"
        p["websocket"] = "yes"
        p["coap"] = "no"
    elif gen_i == 1:
        p["bluetooth"] = "no"
        p["websocket"] = "no"
        p["coap"] = "yes"
    else:
        p["bluetooth"] = "unknown"
        p["websocket"] = "unknown"
        p["coap"] = "unknown"

    if gen_i == 4:
        p["zigbee"] = "partial"
        p["matter"] = "yes"
    elif gen_i == 3:
        p["zigbee"] = "no"
        p["matter"] = "partial"
    elif gen_i in (1, 2):
        p["zigbee"] = "no"
        p["matter"] = "no"
    else:
        p["zigbee"] = "unknown"
        p["matter"] = "unknown"

    has_eth = bool(cfg.get("eth") or settings.get("eth") or status.get("eth"))
    if has_eth or ("pro" in text and gen_i in (2, 4)):
        p["ethernet"] = "yes"
    elif gen_i in (1, 2, 3, 4):
        p["ethernet"] = "no"
    else:
        p["ethernet"] = "unknown"

    has_modbus = bool(cfg.get("modbus") or settings.get("modbus"))
    if has_modbus or re.search(r"pro.?3em|spem-003|\b3em\b", text):
        p["modbus"] = "yes"
    elif re.search(r"\bem\b|shelly ?em", text) and gen_i in (2, 3, 4):
        p["modbus"] = "partial"
    elif known:
        p["modbus"] = "no"
    else:
        p["modbus"] = "unknown"

    return p


def offline_record(ip: str, hostname: Optional[str], meta: Optional[dict] = None) -> dict:
    """Datensatz für ein Gerät, das nur über DNS/FritzBox bekannt ist."""
    meta = meta or {}
    inferred = infer_from_hostname(hostname)
    host = _clean_hostname(hostname)
    if not hostname and meta.get("hostname"):
        hostname = meta["hostname"]
        host = _clean_hostname(hostname)
    model = inferred.get("model") or meta.get("model") or "Shelly"
    app = inferred.get("app") or model
    gen = inferred.get("gen")
    if gen is None:
        gen = guess_generation(model, app, hostname, meta.get("gen"))
    name = inferred.get("name") or host or model
    return {
        "ip": ip,
        "name": name,
        "model": model,
        "app": app,
        "gen": gen,
        "fw": "",
        "mac": str(meta.get("mac") or "").upper(),
        "id": meta.get("mac") or ip,
        "kind": inferred.get("kind") or "Shelly",
        "auth": False,
        "status_ok": False,
        "online": False,
        "source": "fritzbox" if meta.get("hostname") or meta.get("mac") else "dns",
        "inferred": True,
        "hostname": hostname or "",
        "active": meta.get("active"),
        "uptime": None,
        "uptime_str": "",
        "rssi": None,
        "ssid": None,
        "cloud": None,
        "mqtt": None,
        "temperature": None,
        "humidity": None,
        "battery": None,
        "power": None,
        "channels": None,
        "protocols": detect_protocols(gen, model, app, online=False),
    }


def probe_device(
    ip: str,
    timeout: float,
    hostname: Optional[str] = None,
    host_meta: Optional[dict] = None,
) -> Optional[dict]:
    """Prüft, ob an <ip> ein Shelly antwortet, und baut einen Datensatz."""
    host_meta = host_meta or {}
    if not hostname:
        hostname = host_meta.get("hostname")
    info: Optional[dict] = None
    header_only = False

    # Gen2 / Gen3 / Gen4 -> RPC
    status_rpc, headers_rpc, body_rpc = http_request(ip, "/rpc/Shelly.GetDeviceInfo", timeout)
    rpc = _parse_json_body(status_rpc, body_rpc)
    if isinstance(rpc, dict) and any(k in rpc for k in ("gen", "model", "app", "mac")):
        info = {
            "gen": rpc.get("gen"),
            "id": rpc.get("id"),
            "mac": rpc.get("mac"),
            "model": rpc.get("model"),
            "app": rpc.get("app"),
            "fw": rpc.get("ver") or rpc.get("fw_id"),
            "auth": bool(rpc.get("auth_en")),
            "name": rpc.get("name"),
        }

    # Gen1 -> /shelly (bei Gen2 liefert /shelly oft dieselben Basisdaten)
    if info is None:
        status_legacy, headers_legacy, body_legacy = http_request(ip, "/shelly", timeout)
        legacy = _parse_json_body(status_legacy, body_legacy)
        if isinstance(legacy, dict) and any(k in legacy for k in ("type", "mac")):
            info = {
                "gen": legacy.get("gen", 1),
                "id": legacy.get("mac"),
                "mac": legacy.get("mac"),
                "model": legacy.get("model") or legacy.get("type"),
                "app": legacy.get("app") or legacy.get("type"),
                "fw": legacy.get("ver") or legacy.get("fw"),
                "auth": bool(legacy.get("auth_en") if "auth_en" in legacy else legacy.get("auth")),
                "name": legacy.get("name"),
            }

    # Letzter Fallback: HTTP-Header / Web-UI verrät Shelly (z. B. bei Auth)
    if info is None:
        status_root, headers_root, body_root = http_request(ip, "/", timeout)
        headers = headers_root or headers_rpc or {}
        if looks_like_shelly(headers, body_root):
            header_only = True
            inferred = infer_from_hostname(hostname)
            auth = any(code in (401, 403) for code in (status_root, status_rpc))
            info = {
                "gen": inferred.get("gen", 0),
                "id": host_meta.get("mac") or ip,
                "mac": host_meta.get("mac"),
                "model": inferred.get("model") or "Shelly (unbekannt)",
                "app": inferred.get("app") or "Shelly",
                "fw": "",
                "auth": auth,
                "name": inferred.get("name") or _clean_hostname(hostname) or "Shelly",
            }

    if info is None:
        return None

    gen = guess_generation(info.get("model"), info.get("app"), hostname, info.get("gen"))
    status: Optional[dict] = None
    cfg: Optional[dict] = None
    settings: Optional[dict] = None

    if header_only:
        status = None
    elif gen >= 2:
        cfg = fetch_json(ip, "/rpc/Shelly.GetConfig", timeout)
        if isinstance(cfg, dict):
            dev = ((cfg.get("sys") or {}).get("device") or {})
            if dev.get("name"):
                info["name"] = dev["name"]
            if dev.get("app") and not info.get("app"):
                info["app"] = dev["app"]
        status = fetch_json(ip, "/rpc/Shelly.GetStatus", timeout)
    else:
        settings = fetch_json(ip, "/settings", timeout)
        if isinstance(settings, dict):
            if settings.get("name"):
                info["name"] = settings["name"]
            dev = settings.get("device") or {}
            if dev.get("type") and not info.get("model"):
                info["model"] = dev["type"]
            if settings.get("fw") and not info.get("fw"):
                info["fw"] = settings["fw"]
        status = fetch_json(ip, "/status", timeout)

    runtime = extract_runtime(status, gen)
    inferred = infer_from_hostname(hostname)
    name = (
        info.get("name")
        or inferred.get("name")
        or _clean_hostname(hostname)
        or info.get("app")
        or info.get("model")
        or "Shelly"
    ).strip()
    model = info.get("model") or inferred.get("model") or info.get("app") or ""
    app = info.get("app") or inferred.get("app") or ""
    kind = classify_kind(info)
    if kind == "Shelly" and inferred.get("kind"):
        kind = inferred["kind"]
    protocols = detect_protocols(
        gen,
        model,
        app,
        cfg=cfg,
        settings=settings,
        status=status,
        online=True,
        header_only=header_only,
    )
    record = {
        "ip": ip,
        "name": name,
        "model": model,
        "app": app,
        "gen": gen,
        "fw": info.get("fw") or "",
        "mac": str(info.get("mac") or host_meta.get("mac") or "").upper(),
        "id": info.get("id") or info.get("mac") or host_meta.get("mac") or ip,
        "kind": kind,
        "auth": bool(info.get("auth")),
        "status_ok": status is not None,
        "online": True,
        "source": "header" if header_only else "scan",
        "inferred": bool(header_only or (not info.get("model") and inferred.get("model"))),
        "hostname": hostname or "",
        "active": True,
        "protocols": protocols,
        **runtime,
    }
    record["uptime_str"] = format_uptime(record.get("uptime"))
    return record


def _component_power(val: dict) -> Optional[float]:
    total = val.get("total_act_power")
    if isinstance(total, (int, float)):
        return float(total)
    for key in ("apower", "act_power", "power"):
        v = val.get(key)
        if isinstance(v, (int, float)):
            return float(v)
    phases = [val.get(k) for k in ("a_act_power", "b_act_power", "c_act_power")]
    phases = [float(p) for p in phases if isinstance(p, (int, float))]
    if phases:
        return sum(phases)
    return None


def extract_runtime(status: Optional[dict], gen: int) -> dict:
    """Holt Uptime, WLAN, Leistung, Temperatur, Luftfeuchte und Batterie."""
    out: dict = {
        "uptime": None,
        "rssi": None,
        "ssid": None,
        "cloud": None,
        "mqtt": None,
        "temperature": None,
        "humidity": None,
        "battery": None,
        "power": None,
        "channels": None,
    }
    if not isinstance(status, dict):
        return out

    if gen >= 2:
        sysst = status.get("sys") or {}
        wifi = status.get("wifi") or {}
        out["uptime"] = sysst.get("uptime")
        out["rssi"] = wifi.get("rssi")
        out["ssid"] = wifi.get("ssid")
        out["cloud"] = bool((status.get("cloud") or {}).get("connected"))
        out["mqtt"] = bool((status.get("mqtt") or {}).get("connected"))

        temps: list[float] = []
        humidity: Optional[float] = None
        battery: Optional[float] = None
        power = 0.0
        has_power = False
        channels = 0
        for key, val in status.items():
            if not isinstance(val, dict):
                continue
            base = key.split(":")[0]
            if base in ("switch", "light", "cover"):
                channels += 1
            t = val.get("temperature")
            if isinstance(t, dict) and isinstance(t.get("tC"), (int, float)):
                temps.append(float(t["tC"]))
            elif isinstance(t, (int, float)):
                temps.append(float(t))
            if base == "humidity" and isinstance(val.get("rh"), (int, float)):
                humidity = float(val["rh"]) if humidity is None else max(humidity, float(val["rh"]))
            if base == "devicepower":
                bat = val.get("battery") or {}
                pct = bat.get("percent")
                if isinstance(pct, (int, float)) and battery is None:
                    battery = float(pct)
            p = _component_power(val)
            if p is not None:
                power += p
                has_power = True
        out["temperature"] = max(temps) if temps else None
        out["humidity"] = humidity
        out["battery"] = battery
        out["power"] = power if has_power else None
        out["channels"] = channels or None
    else:
        wifi = status.get("wifi_sta") or {}
        out["uptime"] = status.get("uptime")
        out["rssi"] = wifi.get("rssi")
        out["ssid"] = wifi.get("ssid")
        out["cloud"] = bool((status.get("cloud") or {}).get("connected"))
        out["mqtt"] = bool((status.get("mqtt") or {}).get("connected"))

        temps: list[float] = []
        temp = status.get("temperature")
        if isinstance(temp, (int, float)):
            temps.append(float(temp))
        tmp = status.get("tmp")
        if isinstance(tmp, dict):
            value = tmp.get("tC", tmp.get("value"))
            if isinstance(value, (int, float)):
                temps.append(float(value))
        sensor = status.get("sensor")
        if isinstance(sensor, dict):
            value = sensor.get("temp")
            if isinstance(value, (int, float)):
                temps.append(float(value))
        for thermostat in status.get("thermostats") or []:
            if not isinstance(thermostat, dict):
                continue
            value = thermostat.get("tmp")
            if isinstance(value, dict):
                value = value.get("tC", value.get("value"))
            if isinstance(value, (int, float)):
                temps.append(float(value))
        for key, value in status.items():
            if not str(key).startswith("ext_temperature") or not isinstance(value, dict):
                continue
            t = value.get("tC", value.get("value"))
            if isinstance(t, (int, float)):
                temps.append(float(t))
        out["temperature"] = max(temps) if temps else None

        humidity: Optional[float] = None
        hum = status.get("hum")
        if isinstance(hum, dict) and isinstance(hum.get("value"), (int, float)):
            humidity = float(hum["value"])
        for key, value in status.items():
            if str(key).startswith("ext_humidity") and isinstance(value, dict):
                h = value.get("value")
                if isinstance(h, (int, float)):
                    humidity = float(h) if humidity is None else max(humidity, float(h))
        out["humidity"] = humidity

        battery: Optional[float] = None
        bat = status.get("bat")
        if isinstance(bat, dict) and isinstance(bat.get("value"), (int, float)):
            battery = float(bat["value"])
        out["battery"] = battery

        power = 0.0
        has_power = False
        for key in ("meters", "emeters"):
            for meter in status.get(key) or []:
                if isinstance(meter, dict) and isinstance(meter.get("power"), (int, float)):
                    power += float(meter["power"])
                    has_power = True
        out["power"] = power if has_power else None

        relays = status.get("relays") or []
        lights = status.get("lights") or []
        out["channels"] = (len(relays) or len(lights)) or None
    return out


KIND_RULES = [
    (r"wall.?display|\bdisplay\b", "Display"),
    (r"\btrv\b|thermostat|heiz", "Heizung"),
    (r"flood|motion|door|window|\bht\b|sensor|presence", "Sensor"),
    (r"dimmer", "Dimmer"),
    (r"rgbw|\blight\b|bulb|nolu", "Licht"),
    (r"power.?strip", "Steckdosenleiste"),
    (r"plug", "Steckdose"),
    (r"\b2l\b|cover|shutter|roller", "Rollladen"),
    (r"\bi[34]\b|input", "Eingang"),
    (r"\bem\b|energy", "Strommessung"),
    (r"\bir\b|infrared", "IR"),
    (r"switch|relay|1pm|2pm|plus.?1|plus.?2|shsw", "Relais"),
]


def classify_kind(info: dict) -> str:
    text = " ".join(str(info.get(k) or "") for k in ("app", "model", "type", "name")).lower()
    for pattern, kind in KIND_RULES:
        if re.search(pattern, text):
            return kind
    return "Shelly"


def format_uptime(seconds: Any) -> str:
    try:
        sec = int(seconds)
    except (TypeError, ValueError):
        return "–"
    if sec < 0:
        return "–"
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def ip_key(ip: str) -> tuple:
    try:
        return tuple(int(part) for part in ip.split("."))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)


# ---------------------------------------------------------------------------
# Netzwerk-Erkennung
# ---------------------------------------------------------------------------

def port_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "veth", "br-", "virbr", "tun", "tap", "lxc", "lxd",
    "cni", "flannel", "cali", "zt", "tailscale", "wg", "ham", "bond",
    "dummy", "p2p", "vmnet", "vboxnet",
)


def detect_gateway() -> Optional[str]:
    """Ermittelt das Standard-Gateway (meist die FRITZ!Box)."""
    system = platform.system()
    commands: list[list[str]] = []
    if system == "Linux":
        commands = [["ip", "-4", "route", "show", "default"]]
    elif system == "Darwin":
        commands = [["route", "-n", "get", "default"], ["netstat", "-rn"]]
    for cmd in commands:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            continue
        match = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", out)
        if not match and cmd[0] == "route":
            match = re.search(r"gateway:\s+(\d+\.\d+\.\d+\.\d+)", out)
        if not match and cmd[0] == "netstat":
            for line in out.splitlines():
                if line.split() and line.split()[0] in ("default", "0.0.0.0"):
                    match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if match:
                        break
        if match:
            return match.group(1)
    return None


def detect_subnets() -> list[ipaddress.IPv4Network]:
    """Ermittelt lokale IPv4-Subnetze (Linux/macOS; Windows via Fallback)."""
    nets: list[ipaddress.IPv4Network] = []
    system = platform.system()

    if system == "Linux":
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show"],
                text=True, stderr=subprocess.DEVNULL, timeout=5,
            )
            for line in out.splitlines():
                match = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                if not match:
                    continue
                iface, ip, prefix = match.group(1), match.group(2), int(match.group(3))
                if iface == "lo" or iface.startswith(VIRTUAL_IFACE_PREFIXES):
                    continue
                nets.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        except Exception:
            pass
    elif system == "Darwin":
        try:
            out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            for match in re.finditer(
                r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)", out
            ):
                ip, mask = match.group(1), int(match.group(2), 16)
                prefix = bin(mask).count("1")
                nets.append(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        except Exception:
            pass

    if not nets:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            sock.close()
            nets.append(ipaddress.ip_network(f"{ip}/24", strict=False))
        except Exception:
            pass

    gateway = detect_gateway()
    if gateway:
        gw_net = ipaddress.ip_network(f"{gateway}/24", strict=False)
        if not any(gw_net.subnet_of(net) or net.subnet_of(gw_net) for net in nets):
            nets.append(gw_net)

    result: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()
    for net in nets:
        if net.version != 4 or net.is_loopback or net.is_link_local or net.is_multicast:
            continue
        key = str(net)
        if key not in seen:
            seen.add(key)
            result.append(net)
    return result


def collect_targets(networks: list[ipaddress.IPv4Network], log) -> list[str]:
    """Baut die Liste aller zu prüfenden IPv4-Adressen."""
    targets: list[str] = []
    for net in networks:
        if net.num_addresses > 4096:
            log(f"  ⚠ {net} hat {net.num_addresses} Adressen – übersprungen. Bitte engeres Subnetz angeben.")
            continue
        targets.extend(str(host) for host in net.hosts())
    return sorted(set(targets), key=ip_key)


def scan_hosts(
    targets: list[str],
    scan_timeout: float,
    workers: int,
    log,
) -> list[str]:
    """Prüft TCP/80 parallel und liefert Hosts mit offenem Port."""
    if not targets:
        return []
    log(f"  Scanne {len(targets)} Host(s) auf TCP/80 ...")
    open_hosts: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(port_open, ip, 80, scan_timeout): ip for ip in targets}
        for future in concurrent.futures.as_completed(futures):
            if future.result():
                open_hosts.append(futures[future])
    open_hosts.sort(key=ip_key)
    log(f"  {len(open_hosts)} Host(s) mit offenem Port 80 gefunden.")
    return open_hosts


def reverse_dns_sweep(hosts: list[str], workers: int, log) -> dict[str, str]:
    """Löst alle IPs parallel per Reverse-DNS auf (findet auch schlafende Geräte)."""
    if not hosts:
        return {}
    log(f"  Reverse-DNS für {len(hosts)} Host(s) ...")
    found: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max(1, workers), 64)) as pool:
        futures = {pool.submit(resolve_hostname, ip): ip for ip in hosts}
        for future in concurrent.futures.as_completed(futures):
            name = future.result()
            if name:
                found[futures[future]] = name
    log(f"  {len(found)} Hostname(n) aufgelöst.")
    return found


def discover_hosts(
    networks: list[ipaddress.IPv4Network],
    scan_timeout: float,
    workers: int,
    log,
) -> list[str]:
    return scan_hosts(collect_targets(networks, log), scan_timeout, workers, log)


def mdns_discover(timeout: float, log) -> dict[str, dict]:
    """Optionale mDNS-Erkennung über _shelly._tcp.local. (Paket zeroconf)."""
    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
    except Exception:
        log("  mDNS: Paket 'zeroconf' nicht installiert – wird übersprungen.")
        return {}

    class Listener(ServiceListener):
        def __init__(self) -> None:
            self.found: dict[str, dict] = {}

        def _handle(self, zc: Zeroconf, service_type: str, name: str) -> None:
            try:
                info = zc.get_service_info(service_type, name, timeout=2000)
            except Exception:
                return
            if not info:
                return
            props: dict[str, str] = {}
            for key, value in (info.properties or {}).items():
                try:
                    k = key.decode() if isinstance(key, bytes) else str(key)
                    v = value.decode() if isinstance(value, bytes) else str(value)
                    props[k] = v
                except Exception:
                    pass
            for addr in info.addresses or []:
                if len(addr) == 4:
                    self.found[socket.inet_ntoa(addr)] = props

        def add_service(self, zc, service_type, name):
            self._handle(zc, service_type, name)

        def update_service(self, zc, service_type, name):
            self._handle(zc, service_type, name)

        def remove_service(self, zc, service_type, name):
            pass

    zc = Zeroconf()
    listener = Listener()
    try:
        ServiceBrowser(zc, "_shelly._tcp.local.", listener)
        time.sleep(max(0.5, timeout))
    finally:
        zc.close()
    log(f"  mDNS: {len(listener.found)} Adresse(n) gefunden.")
    return listener.found


FRITZ_HOSTS_URL = "http://{gateway}:49000/upnp/control/hosts"
FRITZ_HOSTS_SERVICE = "urn:dslforum-org:service:Hosts:1"
FRITZ_WLAN_SERVICE = "urn:dslforum-org:service:WLANConfiguration:{index}"
FRITZ_WAN_SERVICE = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
FRITZ_WAN_CONTROL = "/igdupnp/control/WANCommonIFC1"


def _soap_call(
    gateway: str,
    action: str,
    inner_xml: str,
    timeout: float,
    user: str = "",
    password: str = "",
    control_path: str = "/upnp/control/hosts",
    service: str = FRITZ_HOSTS_SERVICE,
) -> str:
    url = f"http://{gateway}:49000{control_path}"
    envelope = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{service}">{inner_xml}</u:{action}>'
        "</s:Body></s:Envelope>"
    )
    req = urllib.request.Request(
        url,
        data=envelope.encode("utf-8"),
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{service}#{action}"',
            "User-Agent": "shelly-network-scan/1.1",
            "Connection": "close",
        },
        method="POST",
    )
    try:
        if user or password:
            manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            manager.add_password(None, url, user, password)
            opener = urllib.request.build_opener(
                urllib.request.HTTPBasicAuthHandler(manager),
                urllib.request.HTTPDigestAuthHandler(manager),
            )
            with opener.open(req, timeout=timeout) as resp:
                return resp.read(512 * 1024).decode("utf-8", "replace")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(512 * 1024).decode("utf-8", "replace")
    except Exception:
        return ""


def _find_text(xml_text: str, name: str) -> str:
    if not xml_text:
        return ""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ""
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == name:
            return (element.text or "").strip()
    return ""


def fritzbox_hosts(
    gateway: str,
    timeout: float,
    user: str,
    password: str,
    log,
) -> list[dict]:
    """Liest die komplette Hostliste der FRITZ!Box über TR-064."""
    text = _soap_call(gateway, "GetHostNumberOfEntries", "", timeout, user, password)
    raw_count = _find_text(text, "NewHostNumberOfEntries")
    try:
        count = int(raw_count)
    except (TypeError, ValueError):
        log("  FRITZ!Box: Hostliste nicht lesbar (TR-064 evtl. deaktiviert).")
        return []
    if count <= 0:
        return []
    log(f"  FRITZ!Box: {count} Host(s) in der Hostliste, lese Details ...")

    def fetch(index: int) -> dict:
        entry = _soap_call(
            gateway,
            "GetGenericHostEntry",
            f"<NewIndex>{index}</NewIndex>",
            timeout,
            user,
            password,
        )
        ip = _find_text(entry, "NewIPAddress")
        if not ip:
            return {}
        active_text = _find_text(entry, "NewActive").lower()
        return {
            "ip": ip,
            "mac": _find_text(entry, "NewMACAddress").upper(),
            "hostname": _find_text(entry, "NewHostName") or _find_text(entry, "NewX_AVM-DE_FriendlyName"),
            "model": _find_text(entry, "NewX_AVM-DE_Model"),
            "active": active_text in ("1", "true", "yes"),
            "interface": _find_text(entry, "NewInterfaceType"),
        }

    entries: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for entry in pool.map(fetch, range(1, count + 1)):
            if entry:
                entries.append(entry)
    log(f"  FRITZ!Box: {len(entries)} Host(s) mit IP gelesen.")
    return entries


def _normalize_band(value: str) -> str:
    text = (value or "").lower().replace(",", ".")
    if "2.4" in text or "2400" in text:
        return "2.4 GHz"
    if "5" in text or "5000" in text:
        return "5 GHz"
    if "6" in text or "6000" in text:
        return "6 GHz"
    return value.strip() or ""


def _channel_frequency(band: str, channel: Any) -> Optional[int]:
    try:
        ch = int(channel)
    except (TypeError, ValueError):
        return None
    if band == "2.4 GHz" and 1 <= ch <= 13:
        return 2407 + ch * 5
    if band == "2.4 GHz" and ch == 14:
        return 2484
    if band == "5 GHz" and 1 <= ch <= 196:
        return 5000 + ch * 5
    if band == "6 GHz" and 1 <= ch <= 233:
        return 5950 + ch * 5
    return None


def fritzbox_wlan(
    gateway: str,
    timeout: float,
    user: str,
    password: str,
    log,
    max_radios: int = 4,
) -> tuple[list[dict], dict[str, dict]]:
    """Liest WLAN-Funkzellen und zugeordnete Clients, sofern TR-064 sie liefert."""
    radios: list[dict] = []
    clients: dict[str, dict] = {}
    for index in range(1, max_radios + 1):
        service = FRITZ_WLAN_SERVICE.format(index=index)
        control = f"/upnp/control/wlanconfig{index}"
        info = _soap_call(gateway, "GetInfo", "", timeout, user, password, control, service)
        channel_info = _soap_call(gateway, "GetChannelInfo", "", timeout, user, password, control, service)
        if not info and not channel_info:
            continue
        channel = _find_text(channel_info, "NewChannel") or _find_text(info, "NewChannel")
        band_raw = (
            _find_text(channel_info, "NewX_AVM-DE_FrequencyBand")
            or _find_text(info, "NewX_AVM-DE_FrequencyBand")
            or _find_text(info, "NewFrequencyBand")
        )
        band = _normalize_band(band_raw)
        ssid = _find_text(info, "NewSSID")
        radio = {
            "index": index,
            "ssid": ssid,
            "band": band,
            "band_raw": band_raw,
            "channel": channel,
            "frequency_mhz": _channel_frequency(band, channel),
            "standard": _find_text(info, "NewStandard"),
            "enabled": _find_text(info, "NewEnable").lower() in ("1", "true", "yes"),
            "clients": 0,
        }
        associations = _soap_call(
            gateway, "GetTotalAssociations", "", timeout, user, password, control, service
        )
        count_text = (
            _find_text(associations, "NewTotalAssociations")
            or _find_text(info, "NewTotalAssociations")
        )
        try:
            count = min(max(0, int(count_text)), 256)
        except (TypeError, ValueError):
            count = 0
        radio["clients"] = count
        if ssid or channel or band_raw:
            radios.append(radio)

        for assoc_index in range(count):
            args = f"<NewAssociatedDeviceIndex>{assoc_index}</NewAssociatedDeviceIndex>"
            entry = _soap_call(
                gateway,
                "GetGenericAssociatedDeviceInfo",
                args,
                timeout,
                user,
                password,
                control,
                service,
            )
            mac = _find_text(entry, "NewAssociatedDeviceMACAddress").upper()
            if not mac:
                continue
            speed_text = _find_text(entry, "NewX_AVM-DE_Speed")
            signal_text = _find_text(entry, "NewX_AVM-DE_SignalStrength")
            try:
                speed = float(speed_text)
            except (TypeError, ValueError):
                speed = None
            try:
                signal = int(signal_text)
            except (TypeError, ValueError):
                signal = None
            clients[mac] = {
                "wifi_band": band,
                "wifi_channel": channel,
                "wifi_frequency_mhz": radio["frequency_mhz"],
                "wifi_ssid": ssid,
                "wifi_standard": radio["standard"],
                "wifi_signal": signal,
                "wifi_link_mbps": speed,
                "wifi_channel_width": _find_text(entry, "NewX_AVM-DE_ChannelWidth"),
                "interface": "802.11",
            }
    if radios:
        log(f"  FRITZ!Box-WLAN: {len(radios)} Funkzelle(n), {len(clients)} verbundene WLAN-Clients.")
    else:
        log("  FRITZ!Box-WLAN: Funkdaten über TR-064 nicht verfügbar.")
    return radios, clients


def fritzbox_wan_stats(gateway: str, timeout: float, user: str, password: str) -> dict:
    """Liest kumulierte WAN-Bytes der FRITZ!Box; keine Aufteilung pro Gerät."""
    result = {}
    for action, key, tag in (
        ("GetTotalBytesReceived", "received_bytes", "NewTotalBytesReceived"),
        ("GetTotalBytesSent", "sent_bytes", "NewTotalBytesSent"),
    ):
        text = _soap_call(
            gateway, action, "", timeout, user, password,
            FRITZ_WAN_CONTROL, FRITZ_WAN_SERVICE,
        )
        raw = _find_text(text, tag)
        try:
            result[key] = int(raw)
        except (TypeError, ValueError):
            pass
    return result


def network_client_record(host: dict, wifi: Optional[dict] = None) -> dict:
    """Erzeugt einen generischen Clientdatensatz aus der FRITZ!Box-Hostliste."""
    wifi = wifi or {}
    interface = str(wifi.get("interface") or host.get("interface") or "")
    is_wifi = bool(wifi) or any(word in interface.lower() for word in ("wlan", "wifi", "802.11", "wireless"))
    mac = str(host.get("mac") or "").upper()
    name = str(host.get("hostname") or host.get("model") or mac or host.get("ip") or "Netzwerkgerät")
    return {
        "ip": host.get("ip", ""),
        "name": name,
        "model": host.get("model") or ("WLAN-Client" if is_wifi else "Netzwerkgerät"),
        "app": "",
        "gen": 0,
        "fw": "",
        "mac": mac,
        "id": mac.replace(":", "").lower(),
        "kind": "WLAN-Client" if is_wifi else "LAN-Gerät",
        "device_type": "network",
        "auth": False,
        "status_ok": bool(host.get("active")),
        "online": bool(host.get("active")),
        "source": "FRITZ!Box TR-064",
        "inferred": False,
        "hostname": host.get("hostname") or "",
        "active": bool(host.get("active")),
        "interface": interface,
        "rssi": wifi.get("wifi_signal"),
        "wifi_band": wifi.get("wifi_band", ""),
        "wifi_channel": wifi.get("wifi_channel", ""),
        "wifi_frequency_mhz": wifi.get("wifi_frequency_mhz"),
        "wifi_ssid": wifi.get("wifi_ssid", ""),
        "wifi_standard": wifi.get("wifi_standard", ""),
        "wifi_link_mbps": wifi.get("wifi_link_mbps"),
        "wifi_channel_width": wifi.get("wifi_channel_width", ""),
        "protocols": {},
        "power": None,
        "temperature": None,
        "humidity": None,
        "battery": None,
        "channels": None,
        "services": [],
    }


SERVICE_PORTS = {
    8123: "home_assistant",
    1883: "mqtt",
    8883: "mqtt_tls",
    6668: "tuya",
    6669: "tuya",
}


def _http_service_root(ip: str, port: int, timeout: float) -> tuple[int, dict[str, str], str]:
    url = f"http://{ip}:{port}/"
    req = urllib.request.Request(url, headers={"User-Agent": "ShellyNetworkScanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
            return int(response.status), headers, response.read(64 * 1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        headers = {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        try:
            body = exc.read(16 * 1024).decode("utf-8", "replace")
        except Exception:
            body = ""
        return int(exc.code), headers, body
    except Exception:
        return 0, {}, ""


def detect_local_services(records: list[dict], timeout: float = 0.18, workers: int = 64) -> dict[str, list[dict]]:
    """Prüft bekannte lokale Clients auf wenige typische Dienst-Ports; kein Login/Handshake."""
    active = {
        str(rec.get("ip")): rec
        for rec in records
        if rec.get("ip") and rec.get("online")
    }
    if not active:
        return {}

    open_ports: dict[str, set[int]] = {ip: set() for ip in active}
    jobs = [(ip, port) for ip in active for port in SERVICE_PORTS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max(1, workers), 64)) as pool:
        futures = {pool.submit(port_open, ip, port, max(0.05, timeout)): (ip, port) for ip, port in jobs}
        for future in concurrent.futures.as_completed(futures):
            ip, port = futures[future]
            try:
                if future.result():
                    open_ports[ip].add(port)
            except Exception:
                pass

    found: dict[str, list[dict]] = {}
    for ip, ports in open_ports.items():
        rec = active[ip]
        entries: list[dict] = []
        if 8123 in ports:
            status, headers, body = _http_service_root(ip, 8123, max(0.1, timeout))
            fingerprint = " ".join((headers.get("server", ""), headers.get("content-type", ""), body[:12000])).lower()
            confirmed = any(token in fingerprint for token in (
                "home assistant", "home-assistant", "frontend_latest", "hassio"
            ))
            entries.append({
                "key": "home_assistant",
                "label": "Home Assistant" if confirmed else "Home Assistant?",
                "confidence": "high" if confirmed else "possible",
                "evidence": "HTTP-Fingerprint auf Port 8123" if confirmed else "Port 8123 offen; Dienst nicht eindeutig bestätigt",
            })
        mqtt_ports = sorted(ports.intersection({1883, 8883}))
        if mqtt_ports:
            entries.append({
                "key": "mqtt_broker",
                "label": "MQTT-Broker?",
                "confidence": "possible",
                "evidence": "TCP-Port(e) offen: " + ", ".join(str(p) for p in mqtt_ports) + "; kein MQTT-Login/Handshake durchgeführt",
            })
        tuya_ports = sorted(ports.intersection({6668, 6669}))
        host_text = " ".join(str(rec.get(k) or "") for k in ("name", "hostname", "model")).lower()
        tuya_name = bool(re.search(r"tuya|smart[ -]?life", host_text))
        if tuya_ports or tuya_name:
            evidence = []
            if tuya_ports:
                evidence.append("typischer lokaler Port: " + ", ".join(str(p) for p in tuya_ports))
            if tuya_name:
                evidence.append("Hostname/Modell enthält Tuya/Smart Life")
            entries.append({
                "key": "tuya",
                "label": "Tuya möglich",
                "confidence": "possible",
                "evidence": "; ".join(evidence) + "; ohne Geräte-Schlüssel keine sichere Protokollbestätigung",
            })
        if entries:
            found[ip] = entries
    return found


def probe_all(
    hosts: list[str],
    timeout: float,
    workers: int,
    log,
    mdns_props: Optional[dict] = None,
    hostnames: Optional[dict[str, str]] = None,
    host_meta: Optional[dict[str, dict]] = None,
    offline: Optional[dict[str, str]] = None,
) -> list[dict]:
    """Prüft Hosts und ergänzt nicht erreichbare Geräte als Offline-Einträge."""
    hostnames = hostnames or {}
    host_meta = host_meta or {}
    offline = offline or {}
    records: list[dict] = []
    targets = sorted(set(hosts) | set(offline), key=ip_key)
    if not targets:
        return records
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max(1, workers), 64)) as pool:
        futures = {
            pool.submit(
                probe_device,
                ip,
                timeout,
                hostnames.get(ip),
                host_meta.get(ip),
            ): ip
            for ip in targets
        }
        for future in concurrent.futures.as_completed(futures):
            ip = futures[future]
            rec = future.result()
            if not rec and ip in offline:
                rec = offline_record(ip, offline[ip], host_meta.get(ip))
            if not rec:
                continue
            props = (mdns_props or {}).get(rec["ip"], {})
            if props:
                if not rec.get("mac") and props.get("mac"):
                    rec["mac"] = str(props["mac"]).upper()
                if not rec.get("model") and props.get("model"):
                    rec["model"] = props["model"]
                if not rec.get("fw") and props.get("fw"):
                    rec["fw"] = props["fw"]
                try:
                    if props.get("gen"):
                        rec["gen"] = int(props["gen"])
                except (TypeError, ValueError):
                    pass
            records.append(rec)
    return records


def dedupe(records: list[dict]) -> list[dict]:
    """Entfernt Duplikate: erst pro IP, dann pro MAC/ID; Online-Daten gewinnen."""
    by_ip: dict[str, dict] = {}
    for rec in records:
        ip = rec.get("ip")
        if not ip:
            continue
        if ip not in by_ip:
            by_ip[ip] = rec
            continue
        current = by_ip[ip]
        if rec.get("online") and not current.get("online"):
            current, rec = rec, current
            by_ip[ip] = current
        for field, value in rec.items():
            if value not in (None, "", False) and current.get(field) in (None, "", False):
                current[field] = value

    ordered = sorted(by_ip.values(), key=lambda r: 0 if r.get("online") else 1)
    merged: list[dict] = []
    by_key: dict[str, dict] = {}
    for rec in ordered:
        key = str(rec.get("mac") or rec.get("id") or "").lower()
        if key and key in by_key:
            current = by_key[key]
            for field, value in rec.items():
                if value not in (None, "", False) and current.get(field) in (None, "", False):
                    current[field] = value
        else:
            if key:
                by_key[key] = rec
            merged.append(rec)
    return sorted(merged, key=lambda r: ip_key(r.get("ip", "")))


# ---------------------------------------------------------------------------
# Live-Modus: wiederholte Abfrage + persistenter Zustand
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return _dt.datetime.now().isoformat(timespec="seconds")


def _live_sample(record: dict) -> dict:
    return {
        "t": _now_iso(),
        "online": bool(record.get("online")),
        "power": record.get("power"),
        "temperature": record.get("temperature"),
        "humidity": record.get("humidity"),
        "battery": record.get("battery"),
        "rssi": record.get("rssi"),
    }


def load_state(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("devices"), list):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return {}


def save_state_atomic(path: str, payload: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, target)


class LiveMonitor:
    """Fragt bekannte IPs zyklisch ab und schreibt den Zustand auf Platte."""

    def __init__(
        self,
        records: list[dict],
        interval: float,
        timeout: float,
        workers: int,
        state_path: str,
        history_size: int,
        sources: Optional[list[str]] = None,
        gateway: str = "",
        subnets: Optional[list[str]] = None,
        wifi_networks: Optional[list[dict]] = None,
        wan_traffic: Optional[dict] = None,
        fritz_user: str = "",
        fritz_password: str = "",
        fritz_enabled: bool = True,
        log=print,
    ) -> None:
        self.interval = max(2.0, float(interval))
        self.timeout = max(0.3, float(timeout))
        self.workers = max(1, int(workers))
        self.state_path = state_path
        self.history_size = max(10, int(history_size))
        self.sources = list(sources or [])
        self.gateway = gateway or ""
        self.subnets = list(subnets or [])
        self.wifi_networks = list(wifi_networks or [])
        self.fritz_user = fritz_user
        self.fritz_password = fritz_password
        self.fritz_enabled = bool(fritz_enabled and gateway)
        self._last_fritz_refresh = 0.0
        self._fritz_refresh_interval = 30.0
        self._last_service_scan = 0.0
        self._service_scan_interval = 60.0
        self._last_wan_poll = 0.0
        self._last_wan_totals = dict(wan_traffic or {})
        self.wan_traffic = {
            **(wan_traffic or {}),
            "download_mbps": None,
            "upload_mbps": None,
            "scope": "router-wide",
        }
        self.traffic_history: list[dict] = []
        self.log = log
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self._last_online: Optional[int] = None
        self.records: dict[str, dict] = {}

        now = _now_iso()
        saved = load_state(state_path) if state_path else {}
        if not self.wifi_networks:
            self.wifi_networks = list(saved.get("wifi_networks") or [])
        if not self._last_wan_totals:
            self._last_wan_totals = dict(saved.get("wan_traffic") or {})
        self.traffic_history = list(saved.get("traffic_history") or [])[-self.history_size:]
        saved_by_ip = {
            str(item.get("ip")): item
            for item in (saved.get("devices") or [])
            if isinstance(item, dict) and item.get("ip")
        }
        for rec in records:
            ip = str(rec.get("ip") or "")
            if not ip:
                continue
            old = saved_by_ip.get(ip) or {}
            item = dict(rec)
            item["first_seen"] = old.get("first_seen") or now
            item["last_seen"] = (
                old.get("last_seen") if old.get("last_seen") else (now if item.get("online") else None)
            )
            item["last_check"] = old.get("last_check") or now
            item["misses"] = int(old.get("misses") or 0)
            item["history"] = list(old.get("history") or [])[-self.history_size:]
            self.records[ip] = item

        # Bereits gespeicherte Geräte bleiben erhalten, auch wenn der Startscan
        # sie gerade nicht gesehen hat (z. B. Batteriegerät im Schlaf).
        for ip, old in saved_by_ip.items():
            if ip in self.records:
                continue
            item = dict(old)
            item["online"] = False
            item.setdefault("source", "state")
            item.setdefault("inferred", True)
            item["first_seen"] = old.get("first_seen") or now
            item["last_check"] = old.get("last_check") or now
            item["history"] = list(old.get("history") or [])[-self.history_size:]
            self.records[ip] = item

    def snapshot(self, include_history: bool = False) -> dict:
        with self.lock:
            devices: list[dict] = []
            for rec in sorted(self.records.values(), key=lambda r: ip_key(str(r.get("ip") or ""))):
                item = dict(rec)
                if not include_history:
                    item.pop("history", None)
                devices.append(item)
        return {
            "generated": _dt.datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
            "subnets": list(self.subnets),
            "devices": devices,
            "demo": False,
            "sources": list(self.sources),
            "gateway": self.gateway,
            "interval": self.interval,
            "live": True,
            "wifi_networks": list(self.wifi_networks),
            "wan_traffic": dict(self.wan_traffic),
            "traffic_history": list(self.traffic_history),
        }

    def _save_locked(self) -> None:
        if not self.state_path:
            return
        try:
            save_state_atomic(self.state_path, self.snapshot(include_history=True))
        except OSError as exc:
            self.log(f"  Warnung: Zustand konnte nicht gespeichert werden: {exc}")

    def _refresh_router(self, now_mono: float) -> None:
        if not self.fritz_enabled:
            return
        if now_mono - self._last_fritz_refresh >= self._fritz_refresh_interval:
            hosts = fritzbox_hosts(
                self.gateway, self.timeout, self.fritz_user, self.fritz_password,
                lambda *_a, **_k: None,
            )
            if hosts:
                _radios, wifi_clients = fritzbox_wlan(
                    self.gateway, self.timeout, self.fritz_user, self.fritz_password,
                    lambda *_a, **_k: None,
                )
                self.wifi_networks = _radios or self.wifi_networks
                now = _now_iso()
                host_ips = set()
                with self.lock:
                    for host in hosts:
                        ip = str(host.get("ip") or "")
                        if not ip:
                            continue
                        host_ips.add(ip)
                        mac = str(host.get("mac") or "").upper()
                        wifi = wifi_clients.get(mac, {})
                        current = self.records.get(ip)
                        if current and current.get("device_type") != "network":
                            current.update(wifi)
                            if wifi:
                                current["interface"] = "802.11"
                            continue
                        item = network_client_record(host, wifi)
                        old = current or {}
                        item["first_seen"] = old.get("first_seen") or now
                        item["last_seen"] = now if host.get("active") else old.get("last_seen")
                        item["last_check"] = now
                        item["misses"] = 0 if host.get("active") else int(old.get("misses") or 0) + 1
                        item["history"] = list(old.get("history") or [])
                        item["services"] = list(old.get("services") or [])
                        self.records[ip] = item
                    for ip, current in self.records.items():
                        if current.get("device_type") == "network" and ip not in host_ips:
                            current["online"] = False
                            current["active"] = False
                            current["last_check"] = now
                            current["misses"] = int(current.get("misses") or 0) + 1
                self._last_fritz_refresh = now_mono

        if now_mono - self._last_wan_poll >= min(self.interval, 10.0):
            totals = fritzbox_wan_stats(
                self.gateway, self.timeout, self.fritz_user, self.fritz_password
            )
            now = _now_iso()
            elapsed = max(0.1, now_mono - self._last_wan_poll) if self._last_wan_poll else 0
            old = self._last_wan_totals
            down = up = None
            if elapsed and "received_bytes" in totals and "received_bytes" in old:
                delta = totals["received_bytes"] - old["received_bytes"]
                if delta >= 0:
                    down = delta * 8 / elapsed / 1_000_000
            if elapsed and "sent_bytes" in totals and "sent_bytes" in old:
                delta = totals["sent_bytes"] - old["sent_bytes"]
                if delta >= 0:
                    up = delta * 8 / elapsed / 1_000_000
            if totals:
                self._last_wan_totals = totals
                self.wan_traffic = {
                    **totals,
                    "download_mbps": down,
                    "upload_mbps": up,
                    "scope": "router-wide",
                    "updated": now,
                    "available": True,
                }
                if down is not None or up is not None:
                    self.traffic_history.append({"t": now, "download_mbps": down or 0, "upload_mbps": up or 0})
                    self.traffic_history = self.traffic_history[-self.history_size:]
            else:
                self.wan_traffic = {**self.wan_traffic, "available": False}
            self._last_wan_poll = now_mono

    def poll_once(self) -> None:
        now_mono = time.monotonic()
        self._refresh_router(now_mono)
        with self.lock:
            ips = [
                ip for ip, rec in self.records.items()
                if ip and rec.get("device_type") != "network"
            ]
        results: dict[str, Optional[dict]] = {}
        if ips:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(self.workers, max(1, len(ips)))
            ) as pool:
                futures = {}
                for ip in ips:
                    meta = self.records.get(ip) or {}
                    futures[pool.submit(self._probe_one, ip, meta)] = ip
                for future in concurrent.futures.as_completed(futures):
                    ip = futures[future]
                    try:
                        results[ip] = future.result()
                    except Exception:
                        results[ip] = None

        now = _now_iso()
        with self.lock:
            for ip, fresh in results.items():
                old = self.records.get(ip) or {}
                if isinstance(fresh, dict):
                    fresh["device_type"] = "shelly"
                    fresh.update({key: old[key] for key in (
                        "wifi_band", "wifi_channel", "wifi_frequency_mhz", "wifi_ssid",
                        "wifi_standard", "wifi_link_mbps", "wifi_channel_width", "services",
                    ) if old.get(key) not in (None, "")})
                    fresh["first_seen"] = old.get("first_seen") or now
                    fresh["last_seen"] = now
                    fresh["last_check"] = now
                    fresh["misses"] = 0
                    history = list(old.get("history") or [])
                    fresh["history"] = history
                    self.records[ip] = fresh
                else:
                    old["online"] = False
                    old["status_ok"] = False
                    old["last_check"] = now
                    old["misses"] = int(old.get("misses") or 0) + 1
                    self.records[ip] = old
            if now_mono - self._last_service_scan >= self._service_scan_interval:
                service_map = detect_local_services(
                    list(self.records.values()),
                    timeout=min(0.35, max(0.1, self.timeout)),
                    workers=self.workers,
                )
                for ip, rec in self.records.items():
                    rec["services"] = service_map.get(ip, [])
                self._last_service_scan = now_mono
            for rec in self.records.values():
                history = list(rec.get("history") or [])
                history.append(_live_sample(rec))
                rec["history"] = history[-self.history_size:]
            online = sum(1 for rec in self.records.values() if rec.get("online"))
            if online != self._last_online:
                self.log(f"  Live: {online}/{len(self.records)} Gerät(e) online")
                self._last_online = online
            self._save_locked()

    def _probe_one(self, ip: str, meta: dict) -> Optional[dict]:
        return probe_device(ip, self.timeout, meta.get("hostname"), meta)

    def _run(self) -> None:
        while not self.stop_event.wait(self.interval):
            try:
                self.poll_once()
            except Exception as exc:
                self.log(f"  Live-Fehler: {exc}")

    def start(self) -> None:
        self.poll_once()
        self.thread = threading.Thread(target=self._run, name="shelly-live", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=max(5.0, self.interval + self.timeout * 2))
        with self.lock:
            self._save_locked()


class LiveRequestHandler(http.server.BaseHTTPRequestHandler):
    server_version = "ShellyLive/1.0"
    monitor: LiveMonitor
    quiet = False

    def _send(
        self,
        code: int,
        body: str,
        content_type: str = "application/json; charset=utf-8",
        extra: Optional[dict[str, str]] = None,
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Access-Control-Allow-Origin", "*")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                self._send(
                    200,
                    getattr(self.server, "html_doc", ""),
                    "text/html; charset=utf-8",
                )
            elif path == "/api/state":
                self._send(
                    200,
                    json.dumps(self.monitor.snapshot(include_history=False), ensure_ascii=False),
                )
            elif path == "/api/state/full":
                self._send(
                    200,
                    json.dumps(self.monitor.snapshot(include_history=True), ensure_ascii=False),
                )
            elif path == "/api/export":
                self._send(
                    200,
                    json.dumps(
                        self.monitor.snapshot(include_history=True),
                        ensure_ascii=False,
                        indent=2,
                    ),
                    "application/json; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="shelly_live_state.json"'},
                )
            else:
                self._send(404, json.dumps({"error": "not found"}, ensure_ascii=False))
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.quiet:
            super().log_message(fmt, *args)


class LiveServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# Demo-Daten (zum Testen der Grafik ohne Netzwerk)
# ---------------------------------------------------------------------------

def demo_records() -> list[dict]:
    def rec(ip, name, model, app, gen, kind, fw, mac, uptime, rssi, temp, power, channels,
            cloud=True, mqtt=False, auth=False):
        return {
            "ip": ip,
            "name": name,
            "model": model,
            "app": app,
            "gen": gen,
            "fw": fw,
            "mac": mac,
            "id": mac.replace(":", "").lower(),
            "kind": kind,
            "auth": auth,
            "status_ok": True,
            "online": True,
            "source": "demo",
            "inferred": False,
            "hostname": "",
            "active": True,
            "uptime": uptime,
            "uptime_str": format_uptime(uptime),
            "rssi": rssi,
            "ssid": "Zuhause",
            "cloud": cloud,
            "mqtt": mqtt,
            "temperature": temp,
            "humidity": None,
            "battery": None,
            "power": power,
            "channels": channels,
            "protocols": detect_protocols(gen, model, app, online=True),
        }

    return [
        rec("192.168.1.21", "Wohnzimmer Steckdose", "SNSW-001P16EU", "Plus1PM", 2, "Relais",
            "1.4.2", "A4:CF:12:9A:1B:01", 289200, -54, 41.2, 12.4, 1, mqtt=True),
        rec("192.168.1.22", "Rollladen Büro", "S3SW-002P16EU", "2PM Gen4", 4, "Rollladen",
            "1.6.0", "A4:CF:12:9A:1B:02", 96200, -61, 38.5, 0.0, 2),
        rec("192.168.1.23", "Flurlicht", "S3DM-0A1WW", "Dimmer Gen4", 4, "Dimmer",
            "1.6.0", "A4:CF:12:9A:1B:03", 184500, -58, 44.0, 8.7, 1),
        rec("192.168.1.24", "Garagentor", "S3SW-001X16EU", "1 Gen4", 4, "Relais",
            "1.6.0", "A4:CF:12:9A:1B:04", 521000, -67, 35.1, 0.0, 1),
        rec("192.168.1.25", "PV-Zähler", "S3EM-002CXCEU", "EM Gen4", 4, "Strommessung",
            "1.6.0", "A4:CF:12:9A:1B:05", 733400, -62, 39.8, 845.2, None),
        rec("192.168.1.26", "Wasseralarm", "S3FL-001X16EU", "Flood Gen4", 4, "Sensor",
            "1.6.0", "A4:CF:12:9A:1B:06", 120400, -72, 22.4, 0.0, None),
        rec("192.168.1.27", "Garten Temperatur", "SNSN-0024X", "PlusHT", 2, "Sensor",
            "1.4.2", "A4:CF:12:9A:1B:07", 680300, -80, 18.6, 0.0, None, cloud=False),
        rec("192.168.1.28", "Kellerlicht", "S3SW-0A1X16EU", "1L Gen4", 4, "Relais",
            "1.6.0", "A4:CF:12:9A:1B:08", 150200, -69, 33.7, 4.2, 1),
        rec("192.168.1.29", "Werkstatt", "SPSW-004PE16EU", "Pro4PM", 2, "Relais",
            "1.4.2", "A4:CF:12:9A:1B:09", 1100000, -59, 46.3, 45.0, 4, mqtt=True, auth=True),
    ]


# ---------------------------------------------------------------------------
# Ausgabe
# ---------------------------------------------------------------------------

def print_table(records: list[dict]) -> None:
    if not records:
        print("\nKeine Shelly-Geräte gefunden.")
        return
    headers = ["IP", "Status", "Gen", "Modell", "Name", "Firmware", "Leistung"]
    rows: list[list[str]] = []
    for rec in records:
        power = f'{rec["power"]:.1f} W' if isinstance(rec.get("power"), (int, float)) else "–"
        gen = rec.get("gen")
        rows.append([
            str(rec.get("ip", "")),
            "online" if rec.get("online") else "offline",
            str(gen) if gen else "?",
            (rec.get("model") or rec.get("app") or "")[:24],
            (rec.get("name") or rec.get("hostname") or "")[:26],
            (rec.get("fw") or "")[:18],
            power,
        ])
    widths = [max([len(header)] + [len(row[i]) for row in rows]) for i, header in enumerate(headers)]
    print()
    print("  ".join(header.ljust(widths[i]) for i, header in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))))


PROTOCOL_LABELS = {
    "wifi": "Wi-Fi",
    "bluetooth": "BLE",
    "mqtt": "MQTT",
    "zigbee": "Zigbee",
    "matter": "Matter",
    "coap": "CoAP",
    "http": "HTTP",
    "websocket": "WebSocket",
    "cloud": "Cloud",
    "ethernet": "Ethernet",
    "modbus": "Modbus",
}


def print_protocol_summary(records: list[dict]) -> None:
    """Kurze Protokoll-Zusammenfassung für die Terminalausgabe."""
    if not records:
        return
    order = ["mqtt", "zigbee", "matter", "bluetooth", "coap", "modbus", "ethernet"]
    parts = []
    for key in order:
        count = sum(
            1
            for rec in records
            if (rec.get("protocols") or {}).get(key) in ("yes", "partial")
        )
        if count:
            parts.append(f"{PROTOCOL_LABELS[key]} {count}")
    if parts:
        print("\n  Protokolle (unterstützt/bedingt): " + " · ".join(parts))


def print_service_summary(records: list[dict]) -> None:
    """Gibt erkannte Dienste und ausdrücklich unsichere Kandidaten aus."""
    labels = {
        "home_assistant": "Home Assistant",
        "mqtt_broker": "MQTT-Broker-Kandidat",
        "tuya": "Tuya-Kandidat",
    }
    counts = {key: {"confirmed": 0, "possible": 0} for key in labels}
    for rec in records:
        for item in rec.get("services") or []:
            key = item.get("key")
            if key not in counts:
                continue
            confidence = "confirmed" if item.get("confidence") == "high" else "possible"
            counts[key][confidence] += 1
    parts = []
    for key, label in labels.items():
        confirmed = counts[key]["confirmed"]
        possible = counts[key]["possible"]
        if confirmed or possible:
            value = str(confirmed) if confirmed else "0 bestätigt"
            if possible:
                value += f" + {possible} möglich"
            parts.append(f"{label}: {value}")
    if parts:
        print("\n  Lokale Dienste: " + " · ".join(parts))
    else:
        print("\n  Lokale Dienste: keine passenden Ports/Fingerprints erkannt")


def build_payload(
    records: list[dict],
    subnets: list[str],
    demo: bool = False,
    sources: Optional[list[str]] = None,
    gateway: Optional[str] = None,
    wifi_networks: Optional[list[dict]] = None,
    wan_traffic: Optional[dict] = None,
    traffic_history: Optional[list[dict]] = None,
) -> dict:
    return {
        "generated": _dt.datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        "subnets": subnets,
        "devices": records,
        "demo": bool(demo),
        "sources": sources or [],
        "gateway": gateway or "",
        "wifi_networks": wifi_networks or [],
        "wan_traffic": wan_traffic or {},
        "traffic_history": traffic_history or [],
    }


def render_html(payload: dict, live: Optional[dict] = None) -> str:
    """Erzeugt das Dashboard-HTML; live steuert die optionale Live-Aktualisierung."""
    data = json.dumps(payload, ensure_ascii=False, indent=2).replace("<", "\\u003c")
    doc = HTML_TEMPLATE
    doc = doc.replace("__GENERATED__", _html.escape(payload["generated"]))
    doc = doc.replace("__SUBNETS__", _html.escape(", ".join(payload["subnets"]) or "automatisch"))
    doc = doc.replace("__SOURCES__", _html.escape(", ".join(payload.get("sources") or []) or "TCP/80"))
    gateway = payload.get("gateway") or ""
    doc = doc.replace(
        "__GATEWAY_LINE__",
        f'<span>Gateway: <strong>{_html.escape(gateway)}</strong></span>' if gateway else "",
    )
    doc = doc.replace(
        "__DEMO_BANNER__",
        '<div class="demo-banner">DEMO-DATEN – keine echten Geräte im Netzwerk</div>'
        if payload.get("demo") else "",
    )
    doc = doc.replace("__LIVE__", json.dumps(live, ensure_ascii=False) if live else "null")
    doc = doc.replace("__DATA__", data)
    return doc


def write_html(path: str, payload: dict) -> Path:
    doc = render_html(payload)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, encoding="utf-8")
    return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_discovery(args, log) -> tuple[list[dict], list[str], list[str], str, list[dict], dict]:
    """Führt den vollständigen Startscan aus und liefert Geräte + Metadaten."""
    if args.subnet:
        try:
            networks = [ipaddress.ip_network(item, strict=False) for item in args.subnet]
        except ValueError as exc:
            print(f"Ungültiges Subnetz: {exc}", file=sys.stderr)
            raise SystemExit(2)
        networks = [net for net in networks if net.version == 4]
    else:
        networks = detect_subnets()

    if not networks:
        print("Keine lokalen IPv4-Subnetze gefunden. Bitte --subnet angeben.", file=sys.stderr)
        raise SystemExit(2)

    if args.thorough:
        args.scan_timeout = max(args.scan_timeout, 1.0)
        args.timeout = max(args.timeout, 2.5)
        args.workers = max(args.workers, 256)

    gateway = detect_gateway()
    log("Shelly-Scan")
    log("  Subnetze: " + ", ".join(str(net) for net in networks))
    targets = collect_targets(networks, log)
    open_hosts = scan_hosts(targets, args.scan_timeout, args.workers, log)

    hostnames: dict[str, str] = {}
    if not args.no_dns:
        hostnames = reverse_dns_sweep(targets, args.workers, log)

    fritz_hosts: list[dict] = []
    if not args.no_fritzbox:
        if gateway:
            fritz_hosts = fritzbox_hosts(
                gateway, args.timeout, args.fritz_user, args.fritz_password, log
            )
        else:
            log("  FRITZ!Box: kein Gateway gefunden – übersprungen.")
    host_meta = {entry["ip"]: entry for entry in fritz_hosts}
    wifi_networks: list[dict] = []
    wifi_clients: dict[str, dict] = {}
    wan_traffic: dict = {}
    if gateway and not args.no_fritzbox:
        wifi_networks, wifi_clients = fritzbox_wlan(
            gateway, args.timeout, args.fritz_user, args.fritz_password, log
        )
        wan_traffic = fritzbox_wan_stats(gateway, args.timeout, args.fritz_user, args.fritz_password)
        if wan_traffic:
            log("  FRITZ!Box-WAN: Gesamtzähler gelesen; Live-Raten ab nächster Messung.")

    mdns_props = {} if args.no_mdns else mdns_discover(3.0, log)

    candidates: set[str] = set(open_hosts)
    candidates.update(mdns_props)
    # Alle per DNS/FRITZ!Box bekannten Hosts prüfen: Shelly-Geräte können
    # frei vergebene Namen wie "Speicher-Stufe-1" tragen.
    candidates.update(hostnames)
    for ip, meta in host_meta.items():
        if meta.get("active"):
            candidates.add(ip)

    offline: dict[str, str] = {}
    for ip in sorted(candidates, key=ip_key):
        if ip in open_hosts:
            continue
        name = hostnames.get(ip) or (host_meta.get(ip) or {}).get("hostname") or ""
        if SHELLY_HOST_RE.search(name or ""):
            offline[ip] = name
    for ip, meta in host_meta.items():
        name = meta.get("hostname") or ""
        text = f"{name} {meta.get('model') or ''}".lower()
        if "shelly" in text and ip not in open_hosts and ip not in offline:
            offline[ip] = name

    hosts = sorted(candidates, key=ip_key)
    if hosts:
        log(f"  Prüfe {len(hosts)} Kandidat(en) auf Shelly-Endpunkte ...")
    records = probe_all(
        hosts, args.timeout, args.workers, log, mdns_props, hostnames, host_meta, offline
    )
    records = dedupe(records)
    by_ip = {rec.get("ip"): rec for rec in records}
    for host in fritz_hosts:
        mac = str(host.get("mac") or "").upper()
        wifi = wifi_clients.get(mac, {})
        if host.get("ip") in by_ip:
            rec = by_ip[host["ip"]]
            rec.setdefault("device_type", "shelly")
            for key, value in wifi.items():
                rec[key] = value
            if wifi:
                rec["interface"] = "802.11"
            continue
        client = network_client_record(host, wifi)
        records.append(client)
        by_ip[client["ip"]] = client
    records = sorted(records, key=lambda r: ip_key(r.get("ip", "")))
    service_map = detect_local_services(
        records,
        timeout=min(0.35, max(0.1, args.scan_timeout)),
        workers=args.workers,
    )
    for rec in records:
        rec["services"] = service_map.get(str(rec.get("ip") or ""), [])
    service_counts = {
        key: sum(1 for entries in service_map.values() if any(item.get("key") == key for item in entries))
        for key in ("home_assistant", "mqtt_broker", "tuya")
    }
    if any(service_counts.values()):
        log(
            "  Dienste (Kandidaten): "
            + " · ".join(f"{label} {count}" for label, count in (
                ("Home Assistant", service_counts["home_assistant"]),
                ("MQTT-Broker", service_counts["mqtt_broker"]),
                ("Tuya möglich", service_counts["tuya"]),
            ) if count)
        )
    subnets = [str(net) for net in networks]
    sources = ["TCP/80"]
    if hostnames:
        sources.append("Reverse-DNS")
    if fritz_hosts:
        sources.append("FRITZ!Box TR-064")
    if wifi_networks:
        sources.append("FRITZ!Box WLAN")
    if mdns_props:
        sources.append("mDNS")
    online_count = sum(1 for rec in records if rec.get("online"))
    offline_count = len(records) - online_count
    log(f"  Ergebnis: {len(records)} Gerät(e), {online_count} online, {offline_count} offline.")
    return records, subnets, sources, gateway, wifi_networks, wan_traffic


def run_live(args, records, subnets, sources, gateway, wifi_networks, wan_traffic, log) -> int:
    """Startet die dauerhafte Überwachung und den lokalen Live-Server."""
    interval = max(2.0, float(args.interval))
    monitor = LiveMonitor(
        records,
        interval=interval,
        timeout=args.timeout,
        workers=args.workers,
        state_path=args.state,
        history_size=args.history_size,
        sources=sources,
        gateway=gateway,
        subnets=subnets,
        wifi_networks=wifi_networks,
        wan_traffic=wan_traffic,
        fritz_user=args.fritz_user,
        fritz_password=args.fritz_password,
        fritz_enabled=not args.no_fritzbox,
        log=log,
    )
    monitor.start()

    payload = monitor.snapshot(include_history=False)
    doc = render_html(
        payload,
        live={"enabled": True, "interval": interval, "stateUrl": "/api/state"},
    )

    handler = type("ShellyLiveHandler", (LiveRequestHandler,), {})
    handler.monitor = monitor
    handler.quiet = bool(args.quiet)

    try:
        server = LiveServer((args.host, args.port), handler)
    except OSError as exc:
        monitor.stop()
        print(f"Live-Server konnte nicht starten: {exc}", file=sys.stderr)
        return 2
    server.html_doc = doc

    url_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{url_host}:{args.port}/"
    print(f"\n  Live-Dashboard: {url}")
    print(f"  Zustand wird gespeichert in: {Path(args.state).resolve()}")
    print(f"  Abfrageintervall: {interval:g} s")
    print("  Beenden mit Strg+C")
    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n  Live-Modus beendet.")
    finally:
        server.server_close()
        monitor.stop()
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Findet Shelly-Geräte im lokalen Netzwerk und erzeugt ein grafisches HTML-Dashboard.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--subnet", action="append", default=[], metavar="CIDR",
                        help="Zu scannendes Subnetz, z. B. 192.168.1.0/24 (mehrfach möglich)")
    parser.add_argument("--timeout", type=float, default=1.5,
                        help="HTTP-Timeout in Sekunden")
    parser.add_argument("--scan-timeout", type=float, default=0.35,
                        help="TCP-Timeout beim Host-Scan in Sekunden")
    parser.add_argument("--workers", type=int, default=128,
                        help="Parallele Verbindungen")
    parser.add_argument("--output", default="shelly_netzwerk.html",
                        help="Pfad für das HTML-Dashboard")
    parser.add_argument("--json", dest="json_path", metavar="DATEI", default=None,
                        help="Optional: zusätzlich JSON-Daten speichern")
    parser.add_argument("--no-mdns", action="store_true",
                        help="mDNS-Erkennung deaktivieren")
    parser.add_argument("--no-dns", action="store_true",
                        help="Reverse-DNS-Sweep deaktivieren")
    parser.add_argument("--no-fritzbox", action="store_true",
                        help="FRITZ!Box-Hostliste (TR-064) nicht abfragen")
    parser.add_argument("--fritz-user", default="", metavar="USER",
                        help="Benutzer für FRITZ!Box TR-064 (optional)")
    parser.add_argument("--fritz-password", default="", metavar="PASSWORT",
                        help="Passwort für FRITZ!Box TR-064 (optional)")
    parser.add_argument("--thorough", action="store_true",
                        help="Gründlicher Scan (höhere Timeouts, mehr Threads)")
    parser.add_argument("--open", action="store_true",
                        help="Dashboard nach dem Scan im Browser öffnen")
    parser.add_argument("--demo", action="store_true",
                        help="Beispieldaten statt Netzwerk-Scan verwenden")
    parser.add_argument("--live", action="store_true",
                        help="Live-Modus: Geräte dauerhaft abfragen und Dashboard automatisch aktualisieren")
    parser.add_argument("--interval", type=float, default=10.0, metavar="SEK",
                        help="Abfrageintervall im Live-Modus in Sekunden (min. 2)")
    parser.add_argument("--port", type=int, default=8765,
                        help="Port für das Live-Dashboard")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind-Adresse des Live-Servers (0.0.0.0 für Netzwerkzugriff)")
    parser.add_argument("--state", default="shelly_live_state.json", metavar="DATEI",
                        help="Datei für den gespeicherten Live-Zustand")
    parser.add_argument("--history-size", type=int, default=500, metavar="N",
                        help="Anzahl gespeicherter Messpunkte pro Gerät")
    parser.add_argument("--quiet", action="store_true",
                        help="Weniger Ausgaben")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    log = (lambda *a, **k: None) if args.quiet else print

    if args.demo:
        if args.live:
            print("--live ist mit --demo nicht kombinierbar.", file=sys.stderr)
            return 2
        records = demo_records()
        subnets = ["192.168.1.0/24 (Demo)"]
        sources = ["Demo-Daten"]
        gateway = ""
        wifi_networks = []
        wan_traffic = {}
        log("  Demo-Modus: erzeuge Beispieldaten.")
    else:
        records, subnets, sources, gateway, wifi_networks, wan_traffic = run_discovery(args, log)

    if args.live:
        return run_live(args, records, subnets, sources, gateway, wifi_networks, wan_traffic, log)

    payload = build_payload(
        records, subnets, demo=args.demo, sources=sources, gateway=gateway,
        wifi_networks=wifi_networks, wan_traffic=wan_traffic,
    )
    out = write_html(args.output, payload)

    if args.json_path:
        json_out = Path(args.json_path)
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        log(f"  JSON gespeichert: {json_out.resolve()}")

    print_table(records)
    print_protocol_summary(records)
    print_service_summary(records)
    log(f"\n  HTML-Dashboard: {out.resolve()}")

    if args.open:
        webbrowser.open(out.resolve().as_uri())
    return 0


# ---------------------------------------------------------------------------
# HTML-Template
# ---------------------------------------------------------------------------

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shelly Netzwerk · __GENERATED__</title>
<style>
:root{
  color-scheme: dark;
  --bg:#060a12;
  --text:#e7eefb;
  --muted:#8ea3bf;
  --line:rgba(148,163,184,.16);
  --accent:#34d399;
  --shadow:0 24px 60px rgba(0,0,0,.38);
  --radius:18px;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{
  font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  background:
    radial-gradient(1100px 600px at 12% -10%, rgba(56,189,248,.10), transparent 60%),
    radial-gradient(900px 500px at 90% 0%, rgba(52,211,153,.10), transparent 55%),
    radial-gradient(700px 500px at 50% 110%, rgba(167,139,250,.08), transparent 60%),
    var(--bg);
  color:var(--text);
  min-height:100vh;
  overflow-x:hidden;
}
body::before{
  content:""; position:fixed; inset:0; pointer-events:none; opacity:.35;
  background-image:linear-gradient(rgba(148,163,184,.045) 1px, transparent 1px),
                   linear-gradient(90deg, rgba(148,163,184,.045) 1px, transparent 1px);
  background-size:48px 48px;
  -webkit-mask-image:radial-gradient(ellipse at center, black 30%, transparent 75%);
  mask-image:radial-gradient(ellipse at center, black 30%, transparent 75%);
}
header{display:flex;justify-content:space-between;gap:24px;align-items:flex-start;flex-wrap:wrap;padding:34px clamp(18px,4vw,56px) 10px;position:relative;z-index:1}
.brand{display:flex;gap:16px;align-items:center}
.logo{width:52px;height:52px;border-radius:16px;display:grid;place-items:center;font-weight:800;font-size:24px;color:#04110c;background:linear-gradient(135deg,#6ee7b7,#34d399 55%,#0ea5e9);box-shadow:0 0 0 1px rgba(255,255,255,.15) inset,0 14px 34px rgba(52,211,153,.22)}
h1{font-size:clamp(24px,3vw,34px);margin:0;letter-spacing:-.03em}
.sub{margin:4px 0 0;color:var(--muted);font-size:14px}
.meta{display:flex;flex-direction:column;gap:6px;align-items:flex-end;color:var(--muted);font-size:12.5px;text-align:right}
.meta strong{color:#cbd5e1;font-weight:600}
main{padding:22px clamp(18px,4vw,56px) 60px;position:relative;z-index:1;display:flex;flex-direction:column;gap:22px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:linear-gradient(160deg,rgba(30,41,59,.75),rgba(15,23,42,.78));border:1px solid var(--line);border-radius:14px;padding:14px 16px;position:relative;overflow:hidden}
.stat::before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:var(--accent)}
.stat span{display:block;color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.08em}
.stat strong{display:block;font-size:24px;margin-top:6px;letter-spacing:-.02em}
.panel{background:linear-gradient(180deg,rgba(17,24,39,.66),rgba(10,15,26,.72));border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden}
.panel-head{display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap;padding:20px 22px 14px}
.panel-head h2{font-size:16px;margin:0;letter-spacing:.01em}
.count{color:var(--muted);font-weight:500;font-size:12.5px;margin-left:8px}
.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:9px;height:9px;border-radius:50%;display:inline-block;box-shadow:0 0 10px currentColor}
.map-wrap{padding:0 12px 14px}
#map{display:block;width:100%;height:auto;min-height:320px;max-height:640px}
.toolbar{display:flex;gap:10px;flex-wrap:wrap}
input[type=search],select,button{font:inherit;color:var(--text);background:rgba(2,6,23,.6);border:1px solid var(--line);border-radius:10px;padding:9px 12px;outline:none}
input[type=search]{min-width:230px}
input[type=search]:focus,select:focus{border-color:rgba(52,211,153,.55);box-shadow:0 0 0 3px rgba(52,211,153,.12)}
button{cursor:pointer;transition:.18s}
button:hover{border-color:rgba(148,163,184,.4);background:rgba(30,41,59,.7)}
.filters{display:flex;flex-direction:column;gap:10px;padding:0 22px 16px}
.filter-group{display:flex;gap:8px;flex-wrap:wrap}
.filter{padding:6px 11px;font-size:12px;border-radius:999px;color:var(--muted)}
.filter.active{color:#04110c;background:linear-gradient(135deg,#6ee7b7,#34d399);border-color:transparent;font-weight:700}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;padding:0 22px 24px}
.card{position:relative;background:linear-gradient(160deg,rgba(30,41,59,.82),rgba(12,18,32,.9));border:1px solid var(--line);border-radius:16px;padding:18px;overflow:hidden;transition:transform .18s,border-color .18s,box-shadow .18s}
.card::before{content:"";position:absolute;inset:0 0 auto;height:3px;background:var(--gen-color);opacity:.95}
.card:hover{transform:translateY(-3px);border-color:rgba(148,163,184,.32);box-shadow:0 18px 38px rgba(0,0,0,.32)}
.card.flash{animation:flash 1.5s ease}
@keyframes flash{0%,100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}25%{box-shadow:0 0 0 4px rgba(52,211,153,.35)}}
.card-top{display:flex;gap:12px;align-items:flex-start}
.dev-icon{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;background:color-mix(in srgb, var(--gen-color) 16%, transparent);border:1px solid color-mix(in srgb, var(--gen-color) 30%, transparent);font-size:19px;flex:0 0 auto}
.dev-title{min-width:0;flex:1}
.dev-title h3{margin:0;font-size:15.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dev-title p{margin:3px 0 0;color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dot-sep{margin:0 4px;opacity:.6}
.badge{flex:0 0 auto;font-size:10.5px;font-weight:700;letter-spacing:.04em;padding:5px 8px;border-radius:999px;color:var(--badge);background:color-mix(in srgb, var(--badge) 14%, transparent);border:1px solid color-mix(in srgb, var(--badge) 34%, transparent)}
.ip-row{display:flex;align-items:center;gap:8px;margin:14px 0 12px;font-size:12.5px;color:#cbd5e1;min-width:0}
.online-dot{width:7px;height:7px;border-radius:50%;background:#34d399;box-shadow:0 0 0 4px rgba(52,211,153,.12);flex:0 0 auto}
.mac{margin-left:auto;color:#64748b;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:46%}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:9px 14px;border-top:1px solid var(--line);padding-top:12px}
.grid div{display:flex;flex-direction:column;gap:2px;min-width:0}
.grid span{color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em}
.grid strong{font-size:12.5px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px}
.chip{font-size:10.5px;padding:4px 8px;border-radius:999px;color:var(--muted);border:1px solid var(--line);background:rgba(2,6,23,.35)}
.chip.ok{color:#6ee7b7;border-color:rgba(52,211,153,.28);background:rgba(52,211,153,.08)}
.chip.warn{color:#fbbf24;border-color:rgba(251,191,36,.3);background:rgba(251,191,36,.08)}
.protocols{display:flex;gap:5px;flex-wrap:wrap;margin-top:10px;padding-top:10px;border-top:1px solid var(--line)}
.proto{font-size:10px;line-height:1.4;padding:3px 7px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:rgba(2,6,23,.35);letter-spacing:.02em}
.proto.ok{color:#6ee7b7;border-color:rgba(52,211,153,.3);background:rgba(52,211,153,.09)}
.proto.warn{color:#fbbf24;border-color:rgba(251,191,36,.3);background:rgba(251,191,36,.08)}
.proto.off{color:#64748b;border-color:rgba(100,116,139,.2);background:rgba(15,23,42,.35);text-decoration:line-through;opacity:.75}
.proto.unknown{color:#94a3b8;border-style:dashed;border-color:rgba(148,163,184,.3)}
.proto-summary{display:flex;gap:10px;flex-wrap:wrap;padding:0 22px 14px}
.proto-summary-item{display:flex;align-items:baseline;gap:7px;padding:8px 12px;border:1px solid var(--line);border-radius:10px;background:rgba(2,6,23,.35)}
.proto-summary-item strong{font-size:13px;color:#cbd5e1}
.proto-summary-item b{font-size:18px;color:#6ee7b7}
.proto-summary-item.zero b{color:var(--muted)}
.proto-summary-item span{font-size:11px;color:var(--muted)}
.proto-summary-note{color:var(--muted);font-size:11.5px;padding:0 22px 18px}
.network-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;padding:0 22px 14px}
.metric-tile{padding:13px 15px;border:1px solid var(--line);border-radius:12px;background:rgba(2,6,23,.4)}
.metric-tile span{display:block;color:var(--muted);font-size:11px}
.metric-tile strong{display:block;margin-top:5px;font-size:20px;color:#e2e8f0}
.metric-tile small{display:block;margin-top:4px;color:#94a3b8;font-size:10.5px}
.wifi-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;padding:0 22px 14px}
.wifi-radio{border:1px solid var(--line);border-radius:10px;background:rgba(2,6,23,.3);padding:10px 12px}
.wifi-radio strong{font-size:12px;color:#e2e8f0}
.wifi-radio span{display:block;margin-top:4px;color:var(--muted);font-size:11px}
.traffic-chart{width:calc(100% - 44px);height:105px;margin:0 22px 18px;display:block}
.traffic-note{color:var(--muted);font-size:11px;padding:0 22px 14px}
.empty{padding:38px;text-align:center;color:var(--muted);font-size:14px}
.empty strong{display:block;color:#cbd5e1;margin-bottom:6px;font-size:15px}
.demo-banner{position:sticky;top:0;z-index:100;background:linear-gradient(90deg,#f59e0b,#ef4444);color:#1a1205;font-weight:800;text-align:center;padding:9px 14px;letter-spacing:.04em;font-size:12.5px}
.hostname{margin:-6px 0 10px;color:#94a3b8;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.card.offline{opacity:.82}
.card.offline::before{opacity:.45}
.online-dot.offline{background:#94a3b8;box-shadow:0 0 0 4px rgba(148,163,184,.12)}
.badge.unknown{color:#cbd5e1;background:rgba(148,163,184,.12);border-color:rgba(148,163,184,.28)}
.legend .offline-mark{background:#94a3b8;box-shadow:none}
.live-status{display:inline-flex;align-items:center;gap:7px;color:#86efac;font-weight:700}
.live-status .live-dot{width:8px;height:8px;border-radius:50%;background:#34d399;box-shadow:0 0 0 4px rgba(52,211,153,.16);animation:pulse 1.6s infinite}
.live-status.err{color:#fca5a5}
.live-status.err .live-dot{background:#ef4444;box-shadow:0 0 0 4px rgba(239,68,68,.16)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
footer{padding:0 clamp(18px,4vw,56px) 40px;color:#64748b;font-size:11.5px;position:relative;z-index:1}
@media(max-width:640px){.meta{align-items:flex-start;text-align:left}.mac{display:none}header{padding-top:24px}}
</style>
</head>
<body>
__DEMO_BANNER__
<header>
  <div class="brand">
    <div class="logo">S</div>
    <div>
      <h1>Shelly Netzwerk</h1>
      <p class="sub">Alle Geräte im Heimnetz · WLAN, Shelly und Live-Traffic</p>
    </div>
  </div>
  <div class="meta">
    <span id="liveStatus" class="live-status" style="display:none"></span>
    <span>Erzeugt: <strong id="generatedAt">__GENERATED__</strong></span>
    <span>Subnetze: <strong>__SUBNETS__</strong></span>
    __GATEWAY_LINE__
    <span>Quellen: <strong>__SOURCES__</strong></span>
  </div>
</header>
<main>
  <section class="stats" id="stats"></section>
  <section class="panel">
    <div class="panel-head">
      <h2>WLAN-Funk &amp; Internet-Traffic</h2>
      <span class="count">FRITZ!Box TR-064</span>
    </div>
    <div class="network-metrics" id="networkMetrics"></div>
    <div class="wifi-list" id="wifiNetworks"></div>
    <svg class="traffic-chart" id="trafficChart" viewBox="0 0 900 110" role="img" aria-label="WAN-Datenrate im Zeitverlauf"></svg>
    <div class="traffic-note" id="trafficNote"></div>
  </section>
  <section class="panel">
    <div class="panel-head">
      <h2>Protokoll-Kompatibilität (Shelly)</h2>
      <span class="count">unterstützt / bedingt</span>
    </div>
    <div class="proto-summary" id="protocolSummary"></div>
    <div class="proto-summary-note">Die Anzeige beschreibt die Fähigkeiten der Geräte, nicht ob ein Protokoll aktuell aktiviert ist.</div>
  </section>
  <section class="panel">
    <div class="panel-head">
      <h2>Netzwerkübersicht</h2>
      <div class="legend" id="legend"></div>
    </div>
    <div class="map-wrap"><svg id="map" viewBox="0 0 1000 620" role="img" aria-label="Netzwerkdiagramm"></svg></div>
  </section>
  <section class="panel">
    <div class="panel-head">
      <h2>Geräte <span class="count" id="count"></span></h2>
      <div class="toolbar">
        <input id="search" type="search" placeholder="Suchen (Name, IP, Modell …)" autocomplete="off">
        <select id="sort" aria-label="Sortierung">
          <option value="ip">Sortierung: IP</option>
          <option value="name">Sortierung: Name</option>
          <option value="gen">Sortierung: Generation</option>
          <option value="power">Sortierung: Leistung</option>
        </select>
        <select id="protocolFilter" aria-label="Protokollfilter">
          <option value="all">Protokoll: alle</option>
          <option value="mqtt">MQTT</option>
          <option value="zigbee">Zigbee</option>
          <option value="matter">Matter</option>
          <option value="bluetooth">Bluetooth</option>
          <option value="coap">CoAP</option>
          <option value="modbus">Modbus</option>
          <option value="ethernet">Ethernet</option>
        </select>
        <button id="export" type="button">JSON exportieren</button>
      </div>
    </div>
    <div class="filters" id="filters"></div>
    <div class="cards" id="cards"></div>
  </section>
</main>
<footer>Automatisch erzeugt von shelly_scan.py · Alle Angaben ohne Gewähr · __GENERATED__</footer>
<script>
const DATA = __DATA__;
const LIVE = __LIVE__;

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const GEN_COLORS = { "1": "#fbbf24", "2": "#38bdf8", "3": "#a78bfa", "4": "#34d399", "0": "#94a3b8" };
const ICONS = {
  Relais: "⚡", Dimmer: "☀", Licht: "💡", Steckdose: "🔌", Steckdosenleiste: "🧩",
  Rollladen: "🪟", Sensor: "📡", Eingang: "🎛", Strommessung: "📊", Heizung: "🌡",
  IR: "🎮", Display: "🖥", Shelly: "◈"
};
const PROTOCOLS = [
  { key: "wifi", label: "Wi-Fi", note: "Gerät wurde über das lokale Netzwerk gefunden." },
  { key: "bluetooth", label: "BLE", note: "Bluetooth Low Energy: ab Gen2 (Plus/Pro/Gen3/Gen4); Gen1 ohne BLE." },
  { key: "mqtt", label: "MQTT", note: "Alle Generationen: Gen1 mit /shellies-Schema (kein TLS), Gen2+ mit MQTT(S) und RPC." },
  { key: "zigbee", label: "Zigbee", note: "Nur Gen4: alternatives Firmware-Profil. Matter und Zigbee nicht gleichzeitig; im Zigbee-Modus kein Wi-Fi." },
  { key: "matter", label: "Matter", note: "Gen4 nativ; Gen3 nur ausgewählte Modelle ab Firmware 1.6; Gen1/Gen2 ohne Matter." },
  { key: "coap", label: "CoAP", note: "Gen1 nutzt CoAP/CoIoT; Gen2+ nutzt stattdessen RPC über HTTP/WebSocket/MQTT." },
  { key: "http", label: "HTTP", note: "Alle Generationen: Gen1 HTTP-API, Gen2+ REST/RPC." },
  { key: "websocket", label: "WebSocket", note: "Ab Gen2: RPC über ws://<ip>/rpc." },
  { key: "cloud", label: "Cloud", note: "Shelly Cloud wird von allen Wi-Fi-Generationen unterstützt; bei Gen1 deaktiviert MQTT die Cloud." },
  { key: "ethernet", label: "Ethernet", note: "Gen2 Pro und Pro 3EM; Plus/Mini in der Regel nur Wi-Fi." },
  { key: "modbus", label: "Modbus", note: "Modbus TCP (Port 502) bei Pro 3EM und entsprechend ausgestatteten EM-Modellen." },
];
const PROTOCOL_NAMES = Object.fromEntries(PROTOCOLS.map(p => [p.key, p.label]));
const state = { gen: "all", status: "all", kind: "all", protocol: "all", q: "", sort: "ip" };

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]
  ));
}
function genColor(gen) { return GEN_COLORS[String(gen ?? 0)] || GEN_COLORS["0"]; }
function genLabel(gen) { return String(gen ?? 0) === "0" ? "?" : String(gen ?? 0); }
function fmtPower(w) { return typeof w === "number" ? w.toFixed(1) + " W" : "–"; }
function fmtTemp(c) { return typeof c === "number" ? c.toFixed(1) + " °C" : "–"; }
function fmtHum(v) { return typeof v === "number" ? v.toFixed(1) + " %" : "–"; }
function fmtPct(v) { return typeof v === "number" ? v.toFixed(0) + " %" : "–"; }
function fmtRssi(r) { return typeof r === "number" ? r + " dBm" : "–"; }
function fmtTime(value) {
  if (!value) return "–";
  const date = new Date(value);
  return isNaN(date.getTime()) ? String(value) : date.toLocaleString("de-DE");
}
function updateLiveStatus(ok, updated) {
  const el = $("#liveStatus");
  if (!el) return;
  if (!LIVE || !LIVE.enabled) { el.style.display = "none"; return; }
  el.style.display = "";
  el.classList.toggle("err", !ok);
  el.innerHTML = ok
    ? `<span class="live-dot"></span>Live · alle ${esc(LIVE.interval)} s · ${esc(updated || "")}`
    : `<span class="live-dot"></span>Verbindung verloren – neuer Versuch …`;
}
async function refreshLive() {
  if (!LIVE || !LIVE.enabled) return;
  try {
    const res = await fetch(`${LIVE.stateUrl}?t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) throw new Error(String(res.status));
    const next = await res.json();
    DATA.devices = Array.isArray(next.devices) ? next.devices : [];
    DATA.generated = next.generated || DATA.generated;
    DATA.sources = next.sources || DATA.sources;
    DATA.gateway = next.gateway || DATA.gateway;
    DATA.subnets = next.subnets || DATA.subnets;
    DATA.wifi_networks = next.wifi_networks || [];
    DATA.wan_traffic = next.wan_traffic || {};
    DATA.traffic_history = next.traffic_history || [];
    const generated = $("#generatedAt");
    if (generated) generated.textContent = DATA.generated;
    document.title = `Shelly Netzwerk · ${DATA.generated}`;
    renderStats();
    renderNetworkMetrics();
    renderTraffic();
    renderProtocolSummary();
    renderLegend();
    renderFilters();
    renderMap(DATA.devices);
    applyFilters();
    updateLiveStatus(true, DATA.generated);
  } catch (err) {
    updateLiveStatus(false);
  }
}
function ipValue(ip) {
  return String(ip || "").split(".").reduce((acc, part) => acc * 256 + (parseInt(part, 10) || 0), 0);
}
function protoClass(value) {
  return value === "yes" ? "ok" : value === "partial" ? "warn" : value === "no" ? "off" : "unknown";
}
function protoText(value) {
  return value === "yes" ? "unterstützt" : value === "partial" ? "bedingt unterstützt" : value === "no" ? "nicht unterstützt" : "unbekannt";
}
function protocolChips(d) {
  const p = d.protocols || {};
  return PROTOCOLS.map(meta => {
    const value = p[meta.key] || "unknown";
    let title = `${meta.label}: ${protoText(value)}. ${meta.note}`;
    if (meta.key === "mqtt" && d.mqtt) title += " Aktuell mit einem Broker verbunden.";
    return `<span class="proto ${protoClass(value)}" title="${esc(title)}">${esc(meta.label)}</span>`;
  }).join("");
}
function serviceChips(d) {
  return (d.services || []).map(service => {
    const confidence = service.confidence === "high" ? "ok" : "warn";
    const details = Array.isArray(service.evidence)
      ? service.evidence
      : [service.evidence].filter(Boolean);
    const evidence = [service.label, service.confidence === "high" ? "bestätigt" : "möglicher Treffer", ...details].join(" · ");
    return `<span class="chip ${confidence}" title="${esc(evidence)}">${esc(service.label)}</span>`;
  }).join("");
}
function renderProtocolSummary() {
  const keys = ["mqtt", "zigbee", "matter", "bluetooth", "coap", "modbus", "ethernet"];
  const items = keys.map(key => {
    const devices = DATA.devices.filter(d => {
      const value = (d.protocols || {})[key];
      return value === "yes" || value === "partial";
    });
    const partial = devices.filter(d => (d.protocols || {})[key] === "partial").length;
    const label = PROTOCOL_NAMES[key] || key;
    return `<div class="proto-summary-item ${devices.length ? "" : "zero"}" title="${esc(label)}: ${devices.length} Gerät(e), davon ${partial} bedingt">
      <strong>${esc(label)}</strong><b>${devices.length}</b><span>${devices.length ? (partial ? `${partial} bedingt` : "unterstützt") : "keine"}</span>
    </div>`;
  });
  $("#protocolSummary").innerHTML = items.join("") || `<div class="proto-summary-note">Keine Protokolldaten verfügbar.</div>`;
}

function fmtMbps(value) {
  return typeof value === "number" ? `${value.toFixed(value >= 10 ? 1 : 2)} Mbps` : "–";
}
function fmtBytes(value) {
  if (typeof value !== "number") return "–";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let n = value, i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function renderNetworkMetrics() {
  const devices = DATA.devices || [];
  const wifi = devices.filter(d => d.device_type === "network" && d.kind === "WLAN-Client").length;
  const wired = devices.filter(d => d.device_type === "network" && d.kind === "LAN-Gerät").length;
  const activeRadios = (DATA.wifi_networks || []).filter(r => r.enabled !== false).length;
  const wan = DATA.wan_traffic || {};
  const serviceDevices = key => devices.filter(d => (d.services || []).some(s => s.key === key));
  const ha = serviceDevices("home_assistant");
  const haConfirmed = ha.filter(d => (d.services || []).some(s => s.key === "home_assistant" && s.confidence === "high")).length;
  const mqtt = serviceDevices("mqtt_broker");
  const tuya = serviceDevices("tuya");
  const tiles = [
    { label: "WLAN-Clients", value: wifi, sub: `${activeRadios} Funkzelle(n) erkannt` },
    { label: "LAN-Clients", value: wired, sub: "laut FRITZ!Box-Hostliste" },
    { label: "Home Assistant", value: ha.length, sub: `${haConfirmed} HTTP-Kennung · ${ha.length - haConfirmed} nur Port-Kandidat` },
    { label: "MQTT-Broker", value: mqtt.length, sub: "Port offen; Broker-Clients nicht zugeordnet" },
    { label: "Tuya-Kandidaten", value: tuya.length, sub: "mögliche Treffer, nicht verifiziert" },
    { label: "WAN Download", value: fmtMbps(wan.download_mbps), sub: "Gesamtverkehr des Routers" },
    { label: "WAN Upload", value: fmtMbps(wan.upload_mbps), sub: "Gesamtverkehr des Routers" },
  ];
  $("#networkMetrics").innerHTML = tiles.map(t => `<div class="metric-tile"><span>${esc(t.label)}</span><strong>${esc(t.value)}</strong><small>${esc(t.sub)}</small></div>`).join("");
  const radios = DATA.wifi_networks || [];
  $("#wifiNetworks").innerHTML = radios.length ? radios.map(r => {
    const freq = r.frequency_mhz ? `${r.frequency_mhz} MHz` : "Frequenz unbekannt";
    const band = r.band || "Band unbekannt";
    const channel = r.channel ? `Kanal ${r.channel}` : "Kanal unbekannt";
    const ssid = r.ssid || `WLAN Funkzelle ${r.index}`;
    return `<div class="wifi-radio"><strong>${esc(ssid)}</strong><span>${esc(band)} · ${esc(channel)} · ${esc(freq)}</span><span>${esc(r.standard || "Standard unbekannt")} · ${esc(r.clients ?? 0)} Client(s)</span></div>`;
  }).join("") : `<div class="traffic-note">WLAN-Frequenz/Kanal über TR-064 nicht verfügbar. Bei FRITZ!Boxen kann dafür ein TR-064-Benutzer nötig sein (Optionen <code>--fritz-user</code> und <code>--fritz-password</code>). Die Geräte werden weiterhin über die Hostliste angezeigt.</div>`;
}
function renderTraffic() {
  const svg = $("#trafficChart");
  const history = (DATA.traffic_history || []).slice(-60);
  svg.innerHTML = "";
  if (history.length > 1) {
    const max = Math.max(0.1, ...history.flatMap(p => [p.download_mbps || 0, p.upload_mbps || 0]));
    const lineFor = (key, color) => {
      const points = history.map((p, i) => {
        const x = 10 + i * (880 / (history.length - 1));
        const y = 100 - ((p[key] || 0) / max) * 88;
        return `${x},${y}`;
      }).join(" ");
      const line = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      line.setAttribute("points", points); line.setAttribute("fill", "none");
      line.setAttribute("stroke", color); line.setAttribute("stroke-width", "2.5");
      svg.appendChild(line);
    };
    lineFor("download_mbps", "#38bdf8");
    lineFor("upload_mbps", "#34d399");
  }
  const wan = DATA.wan_traffic || {};
  const note = $("#trafficNote");
  if (note) {
    const totals = (wan.received_bytes != null || wan.sent_bytes != null)
      ? `Kumuliert seit Router-/Verbindungsstart: ↓ ${fmtBytes(wan.received_bytes)} · ↑ ${fmtBytes(wan.sent_bytes)}.`
      : "WAN-Bytezähler werden von der FRITZ!Box nicht bereitgestellt.";
    note.textContent = `${totals} Pro Gerät liefert TR-064 hier keine Byte-Zähler; die Kurve zeigt nur den gesamten Internetverkehr des Routers. Blau = Download, grün = Upload.`;
  }
}

function renderStats() {
  const devices = DATA.devices;
  const shellys = devices.filter(d => d.device_type !== "network");
  const network = devices.filter(d => d.device_type === "network");
  const gens = {};
  shellys.forEach(d => { const g = String(d.gen ?? 0); gens[g] = (gens[g] || 0) + 1; });
  const online = devices.filter(d => d.online).length;
  const offline = devices.length - online;
  const totalPower = shellys.reduce((sum, d) => sum + (typeof d.power === "number" ? d.power : 0), 0);
  const items = [
    { label: "Netzwerkgeräte", value: devices.length, accent: "var(--accent)" },
    { label: "Online", value: online, accent: "#34d399" },
    { label: "Offline / schlafend", value: offline, accent: "#94a3b8" },
    { label: "WLAN-Clients", value: network.filter(d => d.kind === "WLAN-Client").length, accent: "#38bdf8" },
    { label: "Shelly-Geräte", value: shellys.length, accent: "#a78bfa" },
  ];
  ["4", "3", "2", "1"].forEach(g => {
    if (gens[g]) items.push({ label: "Gen " + g, value: gens[g], accent: GEN_COLORS[g] });
  });
  items.push({ label: "Shelly-Leistung", value: totalPower.toFixed(1) + " W", accent: "#fbbf24" });
  $("#stats").innerHTML = items.map(item => `
    <div class="stat" style="--accent:${item.accent}">
      <span>${esc(item.label)}</span>
      <strong>${esc(item.value)}</strong>
    </div>`).join("");
}

function renderLegend() {
  const shellys = DATA.devices.filter(d => d.device_type !== "network");
  const present = ["4", "3", "2", "1"].filter(g => shellys.some(d => String(d.gen ?? 0) === g));
  let html = present
    .map(g => `<span><i style="background:${GEN_COLORS[g]};color:${GEN_COLORS[g]}"></i>Gen ${g}</span>`)
    .join("");
  if (DATA.devices.some(d => d.device_type === "network" && d.kind === "WLAN-Client")) html += `<span><i style="background:#38bdf8;color:#38bdf8"></i>WLAN</span>`;
  if (DATA.devices.some(d => d.device_type === "network" && d.kind === "LAN-Gerät")) html += `<span><i style="background:#64748b;color:#64748b"></i>LAN</span>`;
  if (DATA.devices.some(d => !d.online)) {
    html += `<span><i class="offline-mark"></i>Offline</span>`;
  }
  $("#legend").innerHTML = html;
}

function renderFilters() {
  const gens = [...new Set(DATA.devices.filter(d => d.device_type !== "network").map(d => String(d.gen ?? 0)))].sort((a, b) => b.localeCompare(a));
  const kinds = [...new Set(DATA.devices.map(d => d.kind || "Shelly"))].sort((a, b) => a.localeCompare(b, "de"));
  const statusButtons = ["all", "online", "offline"].map(s => {
    const label = s === "all" ? "Alle" : s === "online" ? "Online" : "Offline";
    return `<button class="filter ${state.status === s ? "active" : ""}" data-type="status" data-value="${s}">${label}</button>`;
  });
  const genButtons = [`<button class="filter ${state.gen === "all" ? "active" : ""}" data-type="gen" data-value="all">Alle</button>`]
    .concat(gens.map(g => `<button class="filter ${state.gen === g ? "active" : ""}" data-type="gen" data-value="${g}">Gen ${g === "0" ? "?" : g}</button>`));
  const kindButtons = [`<button class="filter ${state.kind === "all" ? "active" : ""}" data-type="kind" data-value="all">Alle</button>`]
    .concat(kinds.map(k => `<button class="filter ${state.kind === k ? "active" : ""}" data-type="kind" data-value="${esc(k)}">${esc(k)}</button>`));
  $("#filters").innerHTML = `<div class="filter-group">${statusButtons.join("")}</div><div class="filter-group">${genButtons.join("")}</div><div class="filter-group">${kindButtons.join("")}</div>`;
  $$("#filters .filter").forEach(btn => btn.addEventListener("click", () => {
    if (btn.dataset.type === "status") state.status = btn.dataset.value;
    else if (btn.dataset.type === "gen") state.gen = btn.dataset.value;
    else state.kind = btn.dataset.value;
    renderFilters();
    applyFilters();
  }));
}

function renderCards(list) {
  const wrap = $("#cards");
  if (!list.length) {
    if (!DATA.devices.length) {
      wrap.innerHTML = `<div class="empty"><strong>Keine Netzwerkgeräte gefunden.</strong>Prüfe das Subnetz und die FRITZ!Box-TR-064-Verbindung.</div>`;
    } else {
      wrap.innerHTML = `<div class="empty">Keine Geräte für diesen Filter gefunden.</div>`;
    }
    return;
  }
  wrap.innerHTML = list.map(d => {
    const isNetwork = d.device_type === "network";
    const gen = d.gen ?? 0;
    const offline = !d.online;
    const color = isNetwork ? (d.kind === "WLAN-Client" ? "#38bdf8" : "#64748b") : genColor(gen);
    const chips = [
      offline ? `<span class="chip warn">Offline / schlafend</span>` : "",
      d.inferred ? `<span class="chip">geschätzt</span>` : "",
      d.auth ? `<span class="chip warn">Auth</span>` : "",
      d.mqtt ? `<span class="chip ok">MQTT verbunden</span>` : "",
      d.channels ? `<span class="chip">${esc(d.channels)} Kanäle</span>` : "",
    ].filter(Boolean).join("");
    const detectedServices = serviceChips(d);
    const title = isNetwork ? (d.kind || "Netzwerkgerät") : `Shelly Gen ${genLabel(gen)}`;
    const details = isNetwork ? `
      <div><span>Verbindung</span><strong>${esc(d.kind || "Netzwerkgerät")}</strong></div>
      <div><span>WLAN-Band</span><strong>${esc(d.wifi_band || "–")}</strong></div>
      <div><span>Kanal / Frequenz</span><strong>${esc(d.wifi_channel ? `Kanal ${d.wifi_channel}${d.wifi_frequency_mhz ? ` · ${d.wifi_frequency_mhz} MHz` : ""}` : "–")}</strong></div>
      <div><span>Signal</span><strong>${esc(fmtRssi(d.wifi_signal ?? d.rssi))}</strong></div>
      <div><span>Linkrate</span><strong>${esc(typeof d.wifi_link_mbps === "number" ? `${d.wifi_link_mbps} Mbps` : "–")}</strong></div>
      <div><span>SSID</span><strong>${esc(d.wifi_ssid || "–")}</strong></div>` : `
      <div><span>Firmware</span><strong>${esc(d.fw || "–")}</strong></div>
      <div><span>Uptime</span><strong>${esc(d.uptime_str || "–")}</strong></div>
      <div><span>WLAN</span><strong>${esc(fmtRssi(d.rssi))}</strong></div>
      <div><span>Leistung</span><strong>${esc(fmtPower(d.power))}</strong></div>
      <div><span>Temperatur</span><strong>${esc(fmtTemp(d.temperature))}</strong></div>
      <div><span>Luftfeuchte</span><strong>${esc(fmtHum(d.humidity))}</strong></div>
      <div><span>Batterie</span><strong>${esc(fmtPct(d.battery))}</strong></div>
      <div><span>Kanäle</span><strong>${esc(d.channels ?? "–")}</strong></div>`;
    return `<article class="card${offline ? " offline" : ""}" data-ip="${esc(d.ip)}" data-gen="${esc(gen)}" data-kind="${esc(d.kind)}" style="--gen-color:${color}">
      <div class="card-top">
        <div class="dev-icon">${isNetwork ? (d.kind === "WLAN-Client" ? "📶" : "🔗") : (ICONS[d.kind] || ICONS.Shelly)}</div>
        <div class="dev-title">
          <h3>${esc(d.name || d.app || d.model || "Netzwerkgerät")}</h3>
          <p>${esc(d.model || d.app || "")}<span class="dot-sep">·</span>${esc(title)}</p>
        </div>
        <span class="badge${isNetwork ? " unknown" : ""}" style="--badge:${color}">${esc(isNetwork ? title : `Gen ${genLabel(gen)}`)}</span>
      </div>
      <div class="ip-row"><span class="online-dot${offline ? " offline" : ""}"></span><span class="ip">${esc(d.ip)}</span><span class="mac">${esc(d.mac || "")}</span></div>
      ${d.hostname && d.hostname !== d.name ? `<div class="hostname">${esc(d.hostname)}</div>` : ""}
      <div class="grid">${details}
        <div><span>Zuletzt online</span><strong>${esc(fmtTime(d.last_seen))}</strong></div>
      </div>
      ${!isNetwork ? `<div class="protocols">${protocolChips(d)}</div>` : ""}
      ${detectedServices ? `<div class="chips service-chips">${detectedServices}</div>` : ""}
      ${chips ? `<div class="chips">${chips}</div>` : ""}
    </article>`;
  }).join("");
}

function applyFilters() {
  const q = state.q.trim().toLowerCase();
  let list = DATA.devices.filter(d => {
    if (state.gen !== "all" && String(d.gen ?? 0) !== state.gen) return false;
    if (state.status === "online" && !d.online) return false;
    if (state.status === "offline" && d.online) return false;
    if (state.kind !== "all" && (d.kind || "Shelly") !== state.kind) return false;
    if (state.protocol !== "all") {
      const value = (d.protocols || {})[state.protocol];
      if (value !== "yes" && value !== "partial") return false;
    }
    if (q) {
      const serviceText = (d.services || []).flatMap(s => [s.label, ...(s.evidence || [])]).join(" ");
      const haystack = [d.name, d.hostname, d.model, d.app, d.ip, d.mac, d.kind, d.fw, serviceText].join(" ").toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
  const sorters = {
    ip: (a, b) => ipValue(a.ip) - ipValue(b.ip),
    name: (a, b) => String(a.name || "").localeCompare(String(b.name || ""), "de"),
    gen: (a, b) => (b.gen ?? 0) - (a.gen ?? 0) || String(a.name || "").localeCompare(String(b.name || ""), "de"),
    power: (a, b) => (b.power ?? -1) - (a.power ?? -1),
  };
  list.sort(sorters[state.sort] || sorters.ip);
  renderCards(list);
  $("#count").textContent = `${list.length} von ${DATA.devices.length}`;
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  return el;
}

function renderMap(devices) {
  const svg = $("#map");
  svg.innerHTML = "";
  if (!devices.length) {
    const text = svgEl("text", { x: 500, y: 300, "text-anchor": "middle", fill: "#8ea3bf", "font-size": "15" });
    text.textContent = "Keine Netzwerkgeräte gefunden";
    svg.appendChild(text);
    const hint = svgEl("text", { x: 500, y: 326, "text-anchor": "middle", fill: "#64748b", "font-size": "11.5" });
    hint.textContent = "Subnetz, WLAN und TCP/80 prüfen – Batteriegeräte ggf. aufwecken";
    svg.appendChild(hint);
    return;
  }

  const defs = svgEl("defs");
  const gradient = svgEl("radialGradient", { id: "centerGlow" });
  gradient.appendChild(svgEl("stop", { offset: "0%", "stop-color": "#34d399", "stop-opacity": ".5" }));
  gradient.appendChild(svgEl("stop", { offset: "100%", "stop-color": "#34d399", "stop-opacity": "0" }));
  defs.appendChild(gradient);
  svg.appendChild(defs);

  const hubX = 500, hubY = 62;
  const isGateway = d => Boolean(DATA.gateway && d.ip === DATA.gateway);
  const groups = [
    { key: "shelly", label: "SHELLY", color: "#34d399", items: devices.filter(d => d.device_type !== "network") },
    { key: "wifi", label: "WLAN-GERÄTE", color: "#38bdf8", items: devices.filter(d => d.device_type === "network" && d.kind === "WLAN-Client") },
    { key: "lan", label: "LAN / SONSTIGE", color: "#94a3b8", items: devices.filter(d => d.device_type === "network" && d.kind !== "WLAN-Client" && !isGateway(d)) },
  ];
  const gatewayRecord = devices.find(isGateway);
  const panelXs = [18, 346, 674];
  const panelW = 308;
  const panelY = 145;
  const panelH = 458;
  const centers = panelXs.map(x => x + panelW / 2);

  groups.forEach((group, index) => {
    const x = panelXs[index];
    const cx = centers[index];
    const panel = svgEl("rect", {
      x, y: panelY, width: panelW, height: panelH, rx: 17,
      fill: group.color, "fill-opacity": ".045",
      stroke: group.color, "stroke-opacity": ".28", "stroke-width": "1",
    });
    svg.appendChild(panel);
    const heading = svgEl("text", {
      x: cx, y: 173, "text-anchor": "middle", fill: group.color,
      "font-size": "12", "font-weight": "800", "letter-spacing": "1.1",
    });
    heading.textContent = `${group.label} · ${group.items.length}`;
    svg.appendChild(heading);
    svg.appendChild(svgEl("line", {
      x1: x + 17, y1: 188, x2: x + panelW - 17, y2: 188,
      stroke: group.color, "stroke-opacity": ".2", "stroke-width": "1",
    }));
    svg.appendChild(svgEl("line", {
      x1: hubX, y1: hubY + 31, x2: cx, y2: panelY,
      stroke: group.color, "stroke-opacity": ".34", "stroke-width": "1.4",
    }));

    const items = group.items;
    const cols = items.length > 48 ? 7 : items.length > 30 ? 6 : items.length > 16 ? 4 : items.length > 8 ? 3 : Math.max(1, items.length);
    const rows = Math.max(1, Math.ceil(items.length / cols));
    const dx = cols === 1 ? 0 : Math.min(86, 270 / Math.max(1, cols - 1));
    const dy = Math.min(48, 365 / Math.max(1, rows - 1));
    const gridWidth = (Math.min(cols, Math.max(items.length, 1)) - 1) * dx;
    const startX = cx - gridWidth / 2;
    const startY = 218 + Math.max(0, (365 - (rows - 1) * dy) / 2);

    items.forEach((d, i) => {
      const col = i % cols;
      const row = Math.floor(i / cols);
      const xNode = startX + col * dx;
      const yNode = startY + row * dy;
      const offline = !d.online;
      const gen = d.gen ?? 0;
      const nodeColor = offline ? "#94a3b8" : (d.device_type === "network"
        ? (d.kind === "WLAN-Client" ? "#38bdf8" : "#94a3b8")
        : genColor(gen));
      const node = svgEl("g", { class: "map-node", "data-ip": d.ip, opacity: offline ? ".68" : "1" });
      node.style.cursor = "pointer";
      node.appendChild(svgEl("circle", { cx: xNode, cy: yNode, r: 12, fill: nodeColor, opacity: offline ? ".08" : ".14" }));
      node.appendChild(svgEl("circle", {
        cx: xNode, cy: yNode, r: 6.5, fill: nodeColor, stroke: "#0b1120", "stroke-width": "1.5",
        "stroke-dasharray": offline ? "2 2" : "",
      }));
      const label = svgEl("text", {
        x: xNode, y: yNode + 16, "text-anchor": "middle", fill: "#cbd5e1",
        "font-size": cols >= 6 ? "7" : items.length > 24 ? "7.5" : "8.5",
      });
      const labelLimit = cols >= 6 ? 8 : cols >= 4 ? 10 : 14;
      label.textContent = (d.name || d.ip).slice(0, labelLimit);
      node.appendChild(label);
      const title = svgEl("title");
      const nodeKind = d.device_type === "network" ? (d.kind || "Netzwerkgerät") : `Shelly Gen ${genLabel(gen)}`;
      title.textContent = `${d.name || nodeKind}\n${d.model || d.app || ""}\n${d.ip}\n${nodeKind}${offline ? "\nStatus: offline / schlafend" : ""}`;
      node.appendChild(title);
      node.addEventListener("click", () => focusDevice(d.ip));
      svg.appendChild(node);
    });
    if (!items.length) {
      const empty = svgEl("text", { x: cx, y: 345, "text-anchor": "middle", fill: "#64748b", "font-size": "11" });
      empty.textContent = "Keine Geräte in dieser Gruppe";
      svg.appendChild(empty);
    }
  });

  svg.appendChild(svgEl("circle", { cx: hubX, cy: hubY, r: 42, fill: "url(#centerGlow)" }));
  const hub = svgEl("g", { class: "router-hub" });
  hub.appendChild(svgEl("circle", { cx: hubX, cy: hubY, r: 27, fill: "#0b1322", stroke: "#34d399", "stroke-width": "2" }));
  const hubLabel = svgEl("text", { x: hubX, y: hubY + 4, "text-anchor": "middle", fill: "#d1fae5", "font-size": "10", "font-weight": "800", "letter-spacing": ".6" });
  hubLabel.textContent = "FRITZ!BOX";
  hub.appendChild(hubLabel);
  const hubTitle = svgEl("title");
  hubTitle.textContent = `Router / Gateway${DATA.gateway ? `\n${DATA.gateway}` : ""}${gatewayRecord ? `\n${gatewayRecord.name || ""}` : ""}`;
  hub.appendChild(hubTitle);
  svg.appendChild(hub);
}

function focusDevice(ip) {
  state.gen = "all";
  state.status = "all";
  state.kind = "all";
  state.protocol = "all";
  state.q = "";
  const search = $("#search");
  if (search) search.value = "";
  const protocolSelect = $("#protocolFilter");
  if (protocolSelect) protocolSelect.value = "all";
  renderFilters();
  applyFilters();
  requestAnimationFrame(() => {
    const card = document.querySelector(`.card[data-ip="${ip}"]`);
    if (!card) return;
    card.scrollIntoView({ behavior: "smooth", block: "center" });
    card.classList.add("flash");
    setTimeout(() => card.classList.remove("flash"), 1600);
  });
}

$("#search").addEventListener("input", event => {
  state.q = event.target.value;
  applyFilters();
});
$("#sort").addEventListener("change", event => {
  state.sort = event.target.value;
  applyFilters();
});
$("#protocolFilter").addEventListener("change", event => {
  state.protocol = event.target.value;
  applyFilters();
});
$("#export").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(DATA, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "shelly_netzwerk.json";
  link.click();
  URL.revokeObjectURL(link.href);
});

renderStats();
renderNetworkMetrics();
renderTraffic();
renderProtocolSummary();
renderLegend();
renderFilters();
renderMap(DATA.devices);
applyFilters();
updateLiveStatus(true, DATA.generated);
if (LIVE && LIVE.enabled) {
  setInterval(refreshLive, Math.max(2, Number(LIVE.interval) || 10) * 1000);
}
</script>
</body>
</html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
