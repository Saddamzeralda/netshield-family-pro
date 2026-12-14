"""
Router & Parental Control Guard - Local Network Diagnostics Server.

A zero-dependency Python 3.12 HTTP server providing real-time local network
diagnostics, router reachability probing, DNS family-safety verification,
and connected device discovery for parental control setup.
"""

from __future__ import annotations

import base64
import http.cookiejar
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = BASE_DIR / "data"
LABELS_FILE = DATA_DIR / "device_labels.json"
ADGUARD_FILE = DATA_DIR / "adguard_config.json"
LICENSE_FILE = DATA_DIR / "license.json"
ROUTER_CONFIG_FILE = DATA_DIR / "router_config.json"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = int(os.environ.get("RPG_PORT", "5055"))

# Known DNS providers mapped to (name, category, is_family_safe)
KNOWN_DNS: dict[str, tuple[str, str, bool]] = {
    "1.1.1.3": ("Cloudflare for Families (Malware + Adult)", "family", True),
    "1.0.0.3": ("Cloudflare for Families (Malware + Adult)", "family", True),
    "1.1.1.2": ("Cloudflare Security (Malware Only)", "security", False),
    "1.0.0.2": ("Cloudflare Security (Malware Only)", "security", False),
    "208.67.222.123": ("OpenDNS FamilyShield", "family", True),
    "208.67.220.123": ("OpenDNS FamilyShield", "family", True),
    "94.140.14.15": ("AdGuard DNS Family Protection", "family", True),
    "94.140.15.16": ("AdGuard DNS Family Protection", "family", True),
    "185.228.168.168": ("CleanBrowsing Family Filter", "family", True),
    "185.228.169.168": ("CleanBrowsing Family Filter", "family", True),
    "76.76.2.4": ("Control D Family", "family", True),
    "8.8.8.8": ("Google Public DNS (بدون حجب)", "unfiltered", False),
    "8.8.4.4": ("Google Public DNS (بدون حجب)", "unfiltered", False),
    "1.1.1.1": ("Cloudflare Public DNS (بدون حجب)", "unfiltered", False),
    "1.0.0.1": ("Cloudflare Public DNS (بدون حجب)", "unfiltered", False),
    "9.9.9.9": ("Quad9 Security (بدون حجب إباحي)", "security", False),
}

# Common OUI MAC prefixes for friendly vendor identification
COMMON_OUIS: dict[str, str] = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "D8:BB:C1": "Micro-Star (MSI)",
    "18:31:BF": "ASUSTek (Asus)",
    "04:92:26": "ASUSTek (Asus)",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "E8:DE:27": "TP-Link",
    "98:DA:C4": "TP-Link",
    "B0:BE:76": "TP-Link",
    "00:1E:10": "Huawei",
    "48:46:FB": "Huawei",
    "70:8C:B6": "Huawei",
    "DC:D2:FC": "Huawei",
    "F4:55:9C": "Huawei",
    "D4:6E:0E": "TP-Link",
    "34:97:F6": "ASUSTek (Asus)",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "A4:77:33": "Google",
    "00:1A:11": "Google",
    "28:6A:BA": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "DC:A9:04": "Apple",
    "BC:92:6B": "Apple",
    "00:16:32": "Samsung",
    "34:23:BA": "Samsung",
    "5C:0A:5B": "Samsung",
    "94:35:0A": "Samsung",
    "CC:07:AB": "Samsung",
    "64:B4:73": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "28:E3:1F": "Xiaomi",
    "00:1B:63": "Apple",
    "8C:85:90": "Apple",
    "24:5E:BE": "QNAP / Network",
    "00:E0:4C": "Realtek",
    "54:04:A6": "ASUSTek",
    "80:86:F2": "Intel",
    "A4:34:D9": "Intel",
    "3C:A9:F4": "Intel",
    "48:E2:44": "Hon Hai / Foxconn",
    "7C:2A:31": "Intel",
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$")


def _run_powershell(script: str, timeout: int = 8) -> str:
    """Execute a short read-only PowerShell command and return stdout."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=creation_flags,
    )
    return result.stdout.strip()


def _load_labels() -> dict[str, str]:
    """Load saved custom device labels keyed by normalized uppercase MAC."""
    if not LABELS_FILE.exists():
        return {}
    try:
        data = json.loads(LABELS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k).upper(): str(v) for k, v in data.items()}
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_label(mac: str, label: str) -> dict[str, str]:
    """Persist a custom device label for a MAC address."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    labels = _load_labels()
    norm_mac = mac.replace("-", ":").upper()
    cleaned = label.strip()[:60]
    if cleaned:
        labels[norm_mac] = cleaned
    else:
        labels.pop(norm_mac, None)
    LABELS_FILE.write_text(
        json.dumps(labels, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return labels


def _classify_dns(ip: str, gateway_ip: str | None) -> dict[str, Any]:
    """Classify a DNS server IP into human-readable safety metadata."""
    if ip in KNOWN_DNS:
        name, category, is_safe = KNOWN_DNS[ip]
        return {
            "ip": ip,
            "name": name,
            "category": category,
            "is_family_safe": is_safe,
        }
    if gateway_ip and ip == gateway_ip:
        return {
            "ip": ip,
            "name": "الراوتر المحلي (يعتمد على إعدادات الراوتر أو مزود الخدمة)",
            "category": "router",
            "is_family_safe": None,
        }
    if ip.startswith("45.90."):
        return {
            "ip": ip,
            "name": "NextDNS",
            "category": "custom_filter",
            "is_family_safe": True,
        }
    if ":" in ip:
        return {
            "ip": ip,
            "name": "IPv6 DNS",
            "category": "ipv6",
            "is_family_safe": None,
        }
    return {
        "ip": ip,
        "name": "DNS مزود الخدمة أو مخصص (غير معروف)",
        "category": "isp_or_custom",
        "is_family_safe": None,
    }


def _probe_router(gateway_ip: str | None) -> dict[str, Any]:
    """Check if the router web interface is reachable and inspect title/server."""
    if not gateway_ip:
        return {
            "reachable": False,
            "url": None,
            "http_status": None,
            "server": None,
            "title": None,
            "detected_brand": None,
        }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    for scheme in ("http", "https"):
        url = f"{scheme}://{gateway_ip}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "RouterParentalGuard/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=1.2, context=ctx) as resp:
                body = resp.read(16384).decode("utf-8", errors="replace")
                server = resp.headers.get("Server")
                title_match = re.search(
                    r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL
                )
                title = (
                    re.sub(r"\s+", " ", title_match.group(1)).strip()[:80]
                    if title_match
                    else None
                )
                brand = _detect_router_brand(title, server, body)
                return {
                    "reachable": True,
                    "url": url,
                    "http_status": resp.status,
                    "server": server,
                    "title": title,
                    "detected_brand": brand,
                }
        except urllib.error.HTTPError as err:
            # 401/403 still means the router admin interface is alive!
            server = err.headers.get("Server") if err.headers else None
            brand = _detect_router_brand(None, server, "")
            return {
                "reachable": True,
                "url": url,
                "http_status": err.code,
                "server": server,
                "title": "يتطلب تسجيل الدخول (صفحة الراوتر محمية)",
                "detected_brand": brand,
            }
        except Exception:
            continue

    return {
        "reachable": False,
        "url": f"http://{gateway_ip}",
        "http_status": None,
        "server": None,
        "title": None,
        "detected_brand": None,
    }


def _detect_router_brand(
    title: str | None, server: str | None, body: str
) -> str | None:
    """Heuristically identify router brand from HTTP banner/title."""
    combined = f"{title or ''} {server or ''} {body[:2000]}".lower()
    brands = [
        ("tp-link", "TP-Link"),
        ("tplink", "TP-Link"),
        ("asus", "ASUS"),
        ("huawei", "Huawei"),
        ("zte", "ZTE"),
        ("d-link", "D-Link"),
        ("dlink", "D-Link"),
        ("netgear", "NETGEAR"),
        ("tenda", "Tenda"),
        ("mikrotik", "MikroTik"),
        ("mercusys", "Mercusys"),
        ("xiaomi", "Xiaomi"),
        ("linksys", "Linksys"),
    ]
    for needle, label in brands:
        if needle in combined:
            return label
    return None


def _parse_ipconfig_all() -> dict[str, Any]:
    """Fast native network inspection via `ipconfig /all` (< 100ms)."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        ["ipconfig", "/all"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
        creationflags=creation_flags,
    )
    adapters: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_dns = False

    for raw_line in proc.stdout.splitlines():
        line = raw_line.rstrip()
        if not line:
            in_dns = False
            continue
        if not line.startswith(" ") and line.endswith(":"):
            if current:
                adapters.append(current)
            name = line[:-1].strip()
            for prefix in ("Wireless LAN adapter ", "Ethernet adapter "):
                if name.startswith(prefix):
                    name = name[len(prefix) :]
            current = {
                "InterfaceAlias": name,
                "InterfaceDescription": "",
                "IPv4Address": None,
                "Gateway": None,
                "DnsServers": [],
            }
            in_dns = False
            continue

        if current is None:
            continue

        if in_dns and ":" not in line:
            ip_match = re.search(r"([0-9a-fA-F:.]+)", line)
            if ip_match:
                current["DnsServers"].append(ip_match.group(1))
            continue
        in_dns = False

        if "Description" in line and ":" in line:
            current["InterfaceDescription"] = line.split(":", 1)[1].strip()
        elif "IPv4 Address" in line and ":" in line:
            ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if ip_match:
                current["IPv4Address"] = ip_match.group(1)
        elif "Default Gateway" in line and ":" in line:
            gw_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            if gw_match:
                current["Gateway"] = gw_match.group(1)
        elif "DNS Servers" in line and ":" in line:
            in_dns = True
            val = line.split(":", 1)[1].strip()
            if val:
                ip_match = re.search(r"([0-9a-fA-F:.]+)", val)
                if ip_match:
                    current["DnsServers"].append(ip_match.group(1))

    if current:
        adapters.append(current)

    for ad in adapters:
        if ad.get("Gateway") and ad.get("IPv4Address"):
            return ad
    for ad in adapters:
        if ad.get("IPv4Address"):
            return ad
    return {}


def get_network_overview() -> dict[str, Any]:
    """Gather real local network interface, gateway, DNS, and router status."""
    info = _parse_ipconfig_all()

    gateway_ip = info.get("Gateway")
    local_ip = info.get("IPv4Address")
    interface_name = info.get("InterfaceAlias") or "غير محدد"
    interface_desc = info.get("InterfaceDescription") or ""
    raw_dns = info.get("DnsServers") or []
    if isinstance(raw_dns, str):
        raw_dns = [raw_dns]

    # Deduplicate DNS servers while preserving order
    seen_dns: list[str] = []
    for d in raw_dns:
        if d and d not in seen_dns:
            seen_dns.append(d)

    dns_details = [_classify_dns(ip, gateway_ip) for ip in seen_dns]
    has_family_dns = any(d["is_family_safe"] is True for d in dns_details)
    has_unfiltered = any(d["is_family_safe"] is False for d in dns_details)
    uses_router_dns = any(d["category"] == "router" for d in dns_details)

    if has_family_dns and not has_unfiltered:
        protection_level = "protected"
        protection_summary = "الشبكة تستخدم DNS عائلي لحجب المحتوى الإباحي."
    elif has_family_dns and has_unfiltered:
        protection_level = "partial"
        protection_summary = (
            "يوجد DNS عائلي لكن هناك خادم DNS آخر غير مفلتر قد يسمح بتجاوز الحجب."
        )
    elif uses_router_dns:
        protection_level = "unknown"
        protection_summary = (
            "الجهاز يعتمد على DNS الراوتر؛ يلزم فحص إعدادات الراوتر أو اختبار نطاق."
        )
    else:
        protection_level = "unprotected"
        protection_summary = (
            "لم يتم اكتشاف DNS عائلي. يُنصح بتفعيل AdGuard Home المحلي أو Cloudflare Family."
        )

    router_probe = _probe_router(gateway_ip)

    # Compute overall Network Safety Score (0-100) and actionable recommendations
    score = 20  # Base score for active local diagnostics
    recommendations: list[str] = []
    if protection_level == "protected":
        score += 50
    elif protection_level == "partial":
        score += 25
        recommendations.append("أزل خادم DNS غير المفلتر لضمان عدم تجاوز الحجب.")
    elif protection_level == "unknown":
        score += 15
        recommendations.append("فعّل DNS عائلي (مثل AdGuard Home أو 1.1.1.3) بدلاً من DNS الراوتر الافتراضي.")
    else:
        recommendations.append("شبكتك لا تستخدم فلترة عائلية؛ فعّل AdGuard Home المحلي أو 1.1.1.3.")

    adguard_cfg = _load_adguard_config()
    if adguard_cfg.get("url"):
        score += 20
    else:
        recommendations.append("اربط AdGuard Home المحلي في تبويب 'سجل النطاقات المباشر' لمتابعة كل الأجهزة.")

    if router_probe.get("reachable"):
        score += 10
    else:
        recommendations.append("إذا كنت على نقطة اتصال الهاتف، اربط راوتر المنزل لاحقاً لضبط الرقابة الأبوية.")

    score = min(100, score)

    return {
        "timestamp": int(time.time()),
        "interface_name": interface_name,
        "interface_description": interface_desc,
        "local_ip": local_ip,
        "gateway_ip": gateway_ip,
        "dns_servers": dns_details,
        "protection_level": protection_level,
        "protection_summary": protection_summary,
        "safety_score": score,
        "recommendations": recommendations,
        "router": router_probe,
    }


def _lookup_vendor(mac: str) -> str:
    """Look up device vendor from OUI MAC prefix."""
    prefix = mac.replace("-", ":").upper()[:8]
    return COMMON_OUIS.get(prefix, "جهاز شبكة")


def get_connected_devices(gateway_ip: str | None, local_ip: str | None) -> dict[str, Any]:
    """Read local ARP table to list active devices on the same LAN."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=6,
        creationflags=creation_flags,
    )
    labels = _load_labels()
    devices: list[dict[str, Any]] = []
    seen_ips: set[str] = set()

    for line in proc.stdout.splitlines():
        match = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\w+)",
            line,
        )
        if not match:
            continue
        ip_str, mac_raw, arp_type = match.groups()
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        # Skip multicast / broadcast addresses
        if ip_obj.is_multicast or ip_str.endswith(".255") or ip_str == "255.255.255.255":
            continue
        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)

        mac_norm = mac_raw.replace("-", ":").upper()
        if mac_norm == "FF:FF:FF:FF:FF:FF":
            continue

        is_gw = bool(gateway_ip and ip_str == gateway_ip)
        is_self = bool(local_ip and ip_str == local_ip)
        vendor = _lookup_vendor(mac_norm)
        default_label = "الراوتر الرئيسي" if is_gw else ("هذا الجهاز" if is_self else "")

        devices.append(
            {
                "ip": ip_str,
                "mac": mac_norm,
                "type": arp_type,
                "vendor": vendor,
                "is_gateway": is_gw,
                "is_self": is_self,
                "label": labels.get(mac_norm, default_label),
            }
        )

    devices.sort(key=lambda d: (not d["is_gateway"], not d["is_self"], ipaddress.IPv4Address(d["ip"])))
    return {"devices": devices, "count": len(devices)}


def _query_dns_udp(domain: str, dns_server: str, timeout: float = 2.5) -> dict[str, Any]:
    """Perform a minimal UDP A-record DNS query to a specific DNS server."""
    tx_id = 0x1A2B
    header = struct.pack(">HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")
    ) + b"\x00"
    question = qname + struct.pack(">HH", 1, 1)  # Type A, Class IN
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        data, _ = sock.recvfrom(512)
        if len(data) < 12:
            return {"status": "error", "ips": [], "blocked": False}
        _, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
        rcode = flags & 0x000F
        if rcode == 3:  # NXDOMAIN
            return {"status": "nxdomain", "ips": [], "blocked": True}
        if rcode != 0:
            return {"status": f"rcode_{rcode}", "ips": [], "blocked": False}

        # Skip question section
        offset = 12
        for _ in range(qdcount):
            while offset < len(data):
                length = data[offset]
                offset += 1
                if length == 0:
                    break
                if length >= 192:
                    offset += 1
                    break
                offset += length
            offset += 4

        ips: list[str] = []
        for _ in range(ancount):
            if offset + 12 > len(data):
                break
            if data[offset] >= 192:
                offset += 2
            else:
                while offset < len(data) and data[offset] != 0:
                    offset += 1 + data[offset]
                offset += 1
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
            offset += 10
            if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):
                ips.append(socket.inet_ntoa(data[offset : offset + 4]))
            offset += rdlength

        blocked = any(ip in ("0.0.0.0", "127.0.0.1") for ip in ips) or len(ips) == 0
        return {"status": "ok", "ips": ips, "blocked": blocked}
    except TimeoutError:
        return {"status": "timeout", "ips": [], "blocked": False}
    except OSError as exc:
        return {"status": f"error:{exc}", "ips": [], "blocked": False}
    finally:
        sock.close()


def test_domain_filtering(domain: str) -> dict[str, Any]:
    """Compare how the current system DNS vs Cloudflare Family resolves a domain."""
    clean = domain.strip().lower().removeprefix("http://").removeprefix("https://")
    clean = clean.split("/")[0].split(":")[0]
    if not DOMAIN_RE.match(clean):
        raise ValueError("صيغة اسم النطاق غير صالحة. مثال: example.com")

    # 1. System / current network DNS
    system_ips: list[str] = []
    system_blocked = False
    system_status = "ok"
    try:
        infos = socket.getaddrinfo(clean, None, family=socket.AF_INET)
        system_ips = sorted({item[4][0] for item in infos})
        if any(ip in ("0.0.0.0", "127.0.0.1") for ip in system_ips):
            system_blocked = True
    except socket.gaierror:
        system_status = "blocked_or_unresolved"
        system_blocked = True

    # 2. Cloudflare Family DNS (1.1.1.3) reference check
    family_check = _query_dns_udp(clean, "1.1.1.3")

    return {
        "domain": clean,
        "system_dns": {
            "status": system_status,
            "ips": system_ips,
            "blocked": system_blocked,
        },
        "cloudflare_family": family_check,
    }


def get_local_dns_cache(limit: int = 80) -> list[dict[str, Any]]:
    """Read Windows local DNS resolver cache via `ipconfig /displaydns`."""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        ["ipconfig", "/displaydns"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
        creationflags=creation_flags,
    )
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    current_name: str | None = None
    current_ttl: str = ""

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "Record Name" in line and ":" in line:
            current_name = line.split(":", 1)[1].strip().lower()
        elif "Time To Live" in line and ":" in line:
            current_ttl = line.split(":", 1)[1].strip()
        elif "A (Host) Record" in line or "AAAA Record" in line:
            if current_name and current_name not in seen and "." in current_name:
                if not current_name.endswith((".local", ".arpa", ".lan")):
                    seen.add(current_name)
                    entries.append(
                        {
                            "domain": current_name,
                            "source": "جهاز الكمبيوتر المحلي",
                            "status": "resolved",
                            "ttl": current_ttl,
                            "timestamp": int(time.time()),
                        }
                    )
                    if len(entries) >= limit:
                        break
    return entries


def _load_adguard_config() -> dict[str, str]:
    """Load saved local AdGuard Home connection settings."""
    if not ADGUARD_FILE.exists():
        return {"url": "", "username": "", "password": ""}
    try:
        data = json.loads(ADGUARD_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "url": str(data.get("url", "")).strip(),
                "username": str(data.get("username", "")).strip(),
                "password": str(data.get("password", "")).strip(),
            }
    except (OSError, json.JSONDecodeError):
        pass
    return {"url": "", "username": "", "password": ""}


def _save_adguard_config(url: str, username: str, password: str) -> dict[str, str]:
    """Persist local AdGuard Home connection settings."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    clean_url = url.strip().rstrip("/")
    if clean_url and not re.match(r"^https?://[a-zA-Z0-9.\-:]+$", clean_url):
        raise ValueError("رابط AdGuard Home غير صالح. مثال: http://127.0.0.1:3000")
    cfg = {
        "url": clean_url[:200],
        "username": username.strip()[:64],
        "password": password.strip()[:128],
    }
    ADGUARD_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg


def _find_adguard_exe() -> Path | None:
    """Locate AdGuardHome.exe across standard local installation paths."""
    candidates = [
        BASE_DIR / "AdGuardHome" / "AdGuardHome.exe",
        Path(r"D:\AdGuardHome\AdGuardHome\AdGuardHome.exe"),
        Path(r"C:\Program Files\AdGuardHome\AdGuardHome\AdGuardHome.exe"),
    ]
    for path in candidates:
        try:
            if path.exists() and path.is_file():
                return path
        except OSError:
            continue
    return None


def _probe_adguard_url(url: str) -> bool:
    """Return True if AdGuard Home HTTP UI/API is responding at `url`."""
    try:
        req = urllib.request.Request(
            f"{url.rstrip('/')}/",
            headers={"User-Agent": "RouterParentalGuard/1.0"},
        )
        with urllib.request.urlopen(req, timeout=1.0) as resp:
            return resp.status in (200, 401, 403)
    except urllib.error.HTTPError as exc:
        return exc.code in (401, 403)
    except Exception:
        return False


def ensure_adguard_running(local_ip: str | None = None) -> dict[str, Any]:
    """Auto-start AdGuard Home (if installed) and auto-detect its active URL."""
    cfg = _load_adguard_config()
    candidates: list[str] = []
    if cfg["url"]:
        candidates.append(cfg["url"])
    for base in ("http://127.0.0.1", "http://127.0.0.1:3000", "http://127.0.0.1:8080"):
        if base not in candidates:
            candidates.append(base)
    if local_ip:
        for base in (f"http://{local_ip}", f"http://{local_ip}:3000"):
            if base not in candidates:
                candidates.append(base)

    for url in candidates:
        if _probe_adguard_url(url):
            if url != cfg["url"]:
                _save_adguard_config(url, cfg["username"], cfg["password"])
            return {"running": True, "url": url, "auto_started": False}

    # Not responding yet: try starting Windows service or AdGuardHome.exe silently
    exe = _find_adguard_exe()
    started = False
    try:
        _run_powershell("Start-Service -Name 'AdGuardHome' -ErrorAction SilentlyContinue", timeout=4)
    except Exception:
        pass

    for url in candidates[:3]:
        if _probe_adguard_url(url):
            if url != cfg["url"]:
                _save_adguard_config(url, cfg["username"], cfg["password"])
            return {"running": True, "url": url, "auto_started": True}

    if exe is not None:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
            subprocess, "DETACHED_PROCESS", 0
        )
        try:
            subprocess.Popen(
                [str(exe), "-w", str(exe.parent)],
                cwd=str(exe.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags,
                close_fds=True,
            )
            started = True
            for _ in range(10):
                time.sleep(0.25)
                for url in candidates[:3]:
                    if _probe_adguard_url(url):
                        if url != cfg["url"]:
                            _save_adguard_config(url, cfg["username"], cfg["password"])
                        return {"running": True, "url": url, "auto_started": True}
        except Exception:
            pass

    return {
        "running": False,
        "url": cfg["url"] or "http://127.0.0.1",
        "auto_started": started,
        "installed": exe is not None,
    }


def fetch_adguard_logs(limit: int = 50) -> dict[str, Any]:
    """Fetch real-time query logs from a local AdGuard Home instance."""
    cfg = _load_adguard_config()
    base_url = cfg["url"]
    if not base_url:
        return {"configured": False, "logs": [], "error": None}

    api_url = f"{base_url}/control/querylog?limit={limit}"
    headers = {"User-Agent": "RouterParentalGuard/1.0"}
    if cfg["username"] or cfg["password"]:
        token = base64.b64encode(
            f"{cfg['username']}:{cfg['password']}".encode("utf-8")
        ).decode("ascii")
        headers["Authorization"] = f"Basic {token}"

    req = urllib.request.Request(api_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            rows = payload.get("data", [])
            logs = []
            for r in rows:
                q = r.get("question") or {}
                c_info = r.get("client_info") or {}
                reason = str(r.get("reason", ""))
                is_blocked = reason.startswith("Filtered")
                logs.append(
                    {
                        "domain": q.get("name", ""),
                        "status": "blocked" if is_blocked else "allowed",
                        "reason": reason,
                        "device": c_info.get("name") or r.get("client") or "جهاز محلي",
                        "timestamp": r.get("time", ""),
                    }
                )
            return {"configured": True, "logs": logs, "error": None}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {
                "configured": True,
                "logs": [],
                "error": "بيانات الدخول لـ AdGuard Home غير صحيحة (401/403).",
            }
        return {
            "configured": True,
            "logs": [],
            "error": f"خطأ من AdGuard Home ({exc.code}).",
        }
    except Exception:
        return {
            "configured": True,
            "logs": [],
            "error": "تعذر الاتصال بـ AdGuard Home المحلي — تأكد من أنه يعمل على نفس الرابط.",
        }


def _load_router_config() -> dict[str, Any]:
    """Load saved local router login credentials (never exposed in full)."""
    if not ROUTER_CONFIG_FILE.exists():
        return {
            "router_ip": "",
            "username": "",
            "password": "",
            "auto_connect": True,
        }
    try:
        data = json.loads(ROUTER_CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                "router_ip": str(data.get("router_ip", "")).strip(),
                "username": str(data.get("username", "")).strip(),
                "password": str(data.get("password", "")),
                "auto_connect": bool(data.get("auto_connect", True)),
            }
    except (OSError, json.JSONDecodeError):
        pass
    return {"router_ip": "", "username": "", "password": "", "auto_connect": True}


def _save_router_config(
    router_ip: str, username: str, password: str, auto_connect: bool
) -> dict[str, Any]:
    """Persist router login credentials locally in data/router_config.json."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ip_clean = router_ip.strip()
    if ip_clean:
        ipaddress.IPv4Address(ip_clean)
    cfg = {
        "router_ip": ip_clean,
        "username": username.strip()[:64],
        "password": password[:128],
        "auto_connect": bool(auto_connect),
    }
    ROUTER_CONFIG_FILE.write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return cfg


def connect_and_inspect_router(gateway_ip: str | None = None) -> dict[str, Any]:
    """Authenticate to the local router using saved credentials (Huawei ONT / Basic)."""
    cfg = _load_router_config()
    target_ip = cfg["router_ip"] or gateway_ip
    username = cfg["username"]
    password = cfg["password"]

    if not target_ip:
        return {"connected": False, "message": "لم يتم تحديد عنوان الراوتر."}
    if not username or not password:
        return {
            "connected": False,
            "message": "أدخل اسم المستخدم وكلمة المرور للراوتر لتفعيل الاتصال التلقائي.",
        }

    base_url = f"http://{target_ip}"
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    # 1. Try Huawei ONT login flow (POST /asp/GetRandCount.asp -> POST /login.cgi)
    try:
        rand_req = urllib.request.Request(
            f"{base_url}/asp/GetRandCount.asp",
            data=b"",
            method="POST",
            headers={"User-Agent": "RouterParentalGuard/1.0"},
        )
        with opener.open(rand_req, timeout=3) as r:
            rand_text = r.read(512).decode("utf-8-sig", errors="replace").strip()
        if rand_text and "<html" not in rand_text.lower() and len(rand_text) <= 64:
            pw_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")
            form_data = urllib.parse.urlencode(
                {
                    "UserName": username,
                    "PassWord": pw_b64,
                    "Language": "english",
                    "x.X_HW_Token": rand_text,
                }
            ).encode("utf-8")
            login_req = urllib.request.Request(
                f"{base_url}/login.cgi",
                data=form_data,
                method="POST",
                headers={
                    "User-Agent": "RouterParentalGuard/1.0",
                    "Referer": f"{base_url}/",
                    "Cookie": f"Cookie=body:Language:english:id=-1",
                },
            )
            with opener.open(login_req, timeout=4) as lresp:
                lbody = lresp.read(4096).decode("utf-8", errors="replace")
            has_session = any("Cookie" in c.name or "Session" in c.name for c in cj)
            if has_session or "index.asp" in lbody or "menu.asp" in lbody:
                return {
                    "connected": True,
                    "router_type": "Huawei ONT",
                    "target_ip": target_ip,
                    "message": f"تم تسجيل الدخول التلقائي بنجاح إلى راوتر Huawei ({target_ip}).",
                }
            return {
                "connected": False,
                "router_type": "Huawei ONT",
                "target_ip": target_ip,
                "message": "تم الوصول لراوتر Huawei لكن لم يُقبل اسم المستخدم أو كلمة المرور.",
            }
    except Exception:
        pass

    # 2. Fallback: HTTP Basic Auth
    try:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            base_url,
            headers={
                "Authorization": f"Basic {token}",
                "User-Agent": "RouterParentalGuard/1.0",
            },
        )
        with opener.open(req, timeout=3) as resp:
            if resp.status == 200:
                return {
                    "connected": True,
                    "router_type": "Standard Router",
                    "target_ip": target_ip,
                    "message": f"تم الاتصال بنجاح بالراوتر ({target_ip}).",
                }
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {
                "connected": False,
                "target_ip": target_ip,
                "message": "بيانات الدخول غير صحيحة (401/403).",
            }
    except Exception:
        pass

    return {
        "connected": False,
        "target_ip": target_ip,
        "message": "تعذر تسجيل الدخول التلقائي؛ استخدم زر 'فتح صفحة الراوتر الآن' للدخول يدوياً.",
    }


def _load_license() -> dict[str, Any]:
    """Load saved commercial license state (defaults to Trial/Starter)."""
    if LICENSE_FILE.exists():
        try:
            data = json.loads(LICENSE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("activated"):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {"activated": False, "plan": "النسخة القياسية (جاهزة للترقية)", "key_masked": ""}


def _validate_and_save_license(raw_key: str) -> dict[str, Any]:
    """Validate NSFP-XXXX-XXXX-XXXX license key format and persist activation."""
    key = raw_key.strip().upper()
    if not re.match(r"^NSFP-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$", key):
        raise ValueError("صيغة مفتاح التفعيل غير صحيحة. الصيغة المطلوبة: NSFP-XXXX-XXXX-XXXX")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    masked = f"NSFP-****-****-{key[-4:]}"
    payload = {
        "activated": True,
        "plan": "NetShield Family Pro (مفعّل)",
        "key_masked": masked,
        "activated_at": int(time.time()),
    }
    LICENSE_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def get_live_domains_snapshot() -> dict[str, Any]:
    """Combine local AdGuard Home logs and local PC DNS cache."""
    adguard = fetch_adguard_logs(limit=50)
    local_cache = get_local_dns_cache(limit=60)
    return {
        "timestamp": int(time.time()),
        "adguard": adguard,
        "local_cache": local_cache,
    }


class GuardRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI assets and diagnostics APIs."""

    server_version = "RouterParentalGuard/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean and readable
        pass

    def _send_json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, content_type: str) -> None:
        if not path.exists() or not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 16384:
            raise ValueError("حجم الطلب غير صالح.")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("صيغة JSON غير صالحة.")
        return data

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send_file(STATIC_DIR / "index.html", "text/html; charset=utf-8")
        elif path == "/styles.css":
            self._send_file(STATIC_DIR / "styles.css", "text/css; charset=utf-8")
        elif path == "/app.js":
            self._send_file(
                STATIC_DIR / "app.js", "application/javascript; charset=utf-8"
            )
        elif path == "/favicon.svg":
            self._send_file(STATIC_DIR / "favicon.svg", "image/svg+xml")
        elif path == "/favicon.ico":
            self._send_file(STATIC_DIR / "favicon.ico", "image/x-icon")
        elif path == "/logo.png":
            self._send_file(STATIC_DIR / "logo.png", "image/png")
        elif path == "/api/license":
            self._send_json(_load_license())
        elif path == "/api/router/config":
            cfg = _load_router_config()
            self._send_json(
                {
                    "router_ip": cfg["router_ip"],
                    "username": cfg["username"],
                    "has_password": bool(cfg["password"]),
                    "auto_connect": cfg["auto_connect"],
                }
            )
        elif path == "/api/health":
            self._send_json({"status": "ok", "version": "1.0.0"})
        elif path == "/api/network/overview":
            try:
                self._send_json(get_network_overview())
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر فحص الشبكة: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/network/devices":
            try:
                overview = get_network_overview()
                result = get_connected_devices(
                    overview.get("gateway_ip"), overview.get("local_ip")
                )
                self._send_json(result)
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر فحص الأجهزة المتصلة: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/live/domains":
            try:
                self._send_json(get_live_domains_snapshot())
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر جلب النطاقات المباشرة: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/adguard/config":
            info = _parse_ipconfig_all()
            local_ip = info.get("IPv4Address")
            ag_state = ensure_adguard_running(local_ip)
            cfg = _load_adguard_config()
            self._send_json(
                {
                    "url": cfg["url"] or ag_state.get("url", "http://127.0.0.1"),
                    "username": cfg["username"],
                    "has_password": bool(cfg["password"]),
                    "running": ag_state.get("running", False),
                    "local_ip": local_ip,
                }
            )
        elif path == "/api/stream":
            self._handle_sse_stream()
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")

    def _send_sse(self, event: str, data: Any) -> bool:
        """Write one SSE event frame; return False if client disconnected."""
        try:
            payload = json.dumps(data, ensure_ascii=False)
            msg = f"event: {event}\ndata: {payload}\n\n".encode("utf-8")
            self.wfile.write(msg)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return False

    def _handle_sse_stream(self) -> None:
        """Stream live network changes and domain updates over SSE."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

        last_sig: tuple[Any, ...] | None = None
        tick = 0
        while True:
            try:
                cfg = _parse_ipconfig_all()
                sig = (
                    cfg.get("InterfaceAlias"),
                    cfg.get("IPv4Address"),
                    cfg.get("Gateway"),
                    tuple(cfg.get("DnsServers") or []),
                )
                if sig != last_sig:
                    last_sig = sig
                    try:
                        overview = get_network_overview()
                        devices = get_connected_devices(
                            overview.get("gateway_ip"), overview.get("local_ip")
                        )
                        if not self._send_sse(
                            "network_changed",
                            {"overview": overview, "devices": devices},
                        ):
                            break
                    except Exception:
                        pass

                if tick % 2 == 0:
                    try:
                        snapshot = get_live_domains_snapshot()
                        if not self._send_sse("domains_update", snapshot):
                            break
                    except Exception:
                        pass
                else:
                    if not self._send_sse("heartbeat", {"ts": int(time.time())}):
                        break

                tick += 1
                time.sleep(3)
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            except Exception:
                time.sleep(3)

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/dns/test":
            try:
                body = self._read_json_body()
                domain = str(body.get("domain", ""))
                self._send_json(test_domain_filtering(domain))
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_json(
                    {"error": f"فشل اختبار النطاق: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/network/devices/label":
            try:
                body = self._read_json_body()
                mac = str(body.get("mac", "")).strip()
                label = str(body.get("label", ""))
                if not MAC_RE.match(mac):
                    raise ValueError("عنوان MAC غير صالح.")
                labels = _save_label(mac, label)
                self._send_json({"ok": True, "labels": labels})
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر حفظ التسمية: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/adguard/config":
            try:
                body = self._read_json_body()
                url = str(body.get("url", ""))
                user = str(body.get("username", ""))
                pw = str(body.get("password", ""))
                existing = _load_adguard_config()
                if not pw and url and existing["password"]:
                    pw = existing["password"]
                saved = _save_adguard_config(url, user, pw)
                self._send_json(
                    {
                        "ok": True,
                        "url": saved["url"],
                        "username": saved["username"],
                        "has_password": bool(saved["password"]),
                    }
                )
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر حفظ إعدادات AdGuard Home: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/router/config":
            try:
                body = self._read_json_body()
                rip = str(body.get("router_ip", ""))
                user = str(body.get("username", ""))
                pw = str(body.get("password", ""))
                auto = bool(body.get("auto_connect", True))
                existing = _load_router_config()
                if not pw and existing["password"]:
                    pw = existing["password"]
                saved = _save_router_config(rip, user, pw, auto)
                self._send_json(
                    {
                        "ok": True,
                        "router_ip": saved["router_ip"],
                        "username": saved["username"],
                        "has_password": bool(saved["password"]),
                        "auto_connect": saved["auto_connect"],
                    }
                )
            except ValueError as exc:
                self._send_json(
                    {"error": f"عنوان IP غير صالح: {exc}"}, HTTPStatus.BAD_REQUEST
                )
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر حفظ بيانات الراوتر: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/router/connect":
            try:
                overview = get_network_overview()
                result = connect_and_inspect_router(overview.get("gateway_ip"))
                self._send_json(result)
            except Exception as exc:
                self._send_json(
                    {"connected": False, "message": f"خطأ أثناء الاتصال: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/license":
            try:
                body = self._read_json_body()
                result = _validate_and_save_license(str(body.get("key", "")))
                self._send_json(result)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر تفعيل الترخيص: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/shutdown":
            self._send_json({"ok": True, "message": "جاري إغلاق البرنامج..."})
            server_ref = self.server
            threading.Thread(
                target=lambda: (time.sleep(0.2), server_ref.shutdown()),
                daemon=True,
            ).start()
        elif path == "/api/live/domains":
            try:
                self._send_json(get_live_domains_snapshot())
            except Exception as exc:
                self._send_json(
                    {"error": f"تعذر جلب النطاقات المباشرة: {exc}"},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
        elif path == "/api/adguard/config":
            info = _parse_ipconfig_all()
            local_ip = info.get("IPv4Address")
            ag_state = ensure_adguard_running(local_ip)
            cfg = _load_adguard_config()
            self._send_json(
                {
                    "url": cfg["url"] or ag_state.get("url", "http://127.0.0.1"),
                    "username": cfg["username"],
                    "has_password": bool(cfg["password"]),
                    "running": ag_state.get("running", False),
                    "local_ip": local_ip,
                }
            )
        elif path == "/api/stream":
            self._handle_sse_stream()
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Endpoint not found")

    def _send_sse(self, event: str, data: Any) -> bool:
        """Write one SSE event frame; return False if client disconnected."""
        try:
            payload = json.dumps(data, ensure_ascii=False)
            msg = f"event: {event}\ndata: {payload}\n\n".encode("utf-8")
            self.wfile.write(msg)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return False

    def _handle_sse_stream(self) -> None:
        """Stream live network changes and domain updates over SSE."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

        last_sig: tuple[Any, ...] | None = None
        tick = 0
        while True:
            try:
                cfg = _parse_ipconfig_all()
                sig = (
                    cfg.get("InterfaceAlias"),
                    cfg.get("IPv4Address"),
                    cfg.get("Gateway"),
                    tuple(cfg.get("DnsServers") or []),
                )
                if sig != last_sig:
                    last_sig = sig
                    try:
                        overview = get_network_overview()
                        devices = get_connected_devices(
                            overview.get("gateway_ip"), overview.get("local_ip")
                        )
                        if not self._send_sse(
                            "network_changed",
                            {"overview": overview, "devices": devices},
                        ):
                            break
                    except Exception:
                        pass

                if tick % 2 == 0:
                    try:
                        snapshot = get_live_domains_snapshot()
                        if not self._send_sse("domains_update", snapshot):
                            break
                    except Exception:
                        pass
                else:
                    if not self._send_sse("heartbeat", {"ts": int(time.time())}):
                        break

                tick += 1
                time.sleep(3)
            except (BrokenPipeError, ConnectionResetError, OSError):
                break
            except Exception:
                time.sleep(3)


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    """Start the multi-threaded HTTP server."""
    if sys.stdout is None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        log_file = open(DATA_DIR / "server.log", "a", encoding="utf-8")
        sys.stdout = log_file
        sys.stderr = log_file

    server = ThreadingHTTPServer((host, port), GuardRequestHandler)
    print(f"Router Parental Guard running at http://{host}:{port}", flush=True)
    # Auto-start and auto-detect AdGuard Home on program launch
    threading.Thread(
        target=lambda: ensure_adguard_running(_parse_ipconfig_all().get("IPv4Address")),
        daemon=True,
    ).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
