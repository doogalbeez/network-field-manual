#!/usr/bin/env python3
"""HomeCheck: find common gotchas on a home network.

Read-only. It changes no settings, tries no passwords and only scans private addresses.
Linux or Windows, Python 3.9 or newer, nothing to install.

  python3 homecheck.py                   normal run, about a minute
  sudo python3 homecheck.py              adds the second-DHCP-server and duplicate-address checks (Linux)
  python3 homecheck.py --list            show every check
  python3 homecheck.py --only dns,upnp   run just these
  python3 homecheck.py --guest           run while joined to guest or IoT Wi-Fi: can it reach your main network?
  python3 homecheck.py --bufferbloat     lag while the line is busy (uses up to 130 MB)

Results print here and save to reports/ next to this file. Open the saved file in the
manual's Home tab. It lists your devices and public address, so keep it private.
"""
from __future__ import annotations

import argparse
import concurrent.futures as futures
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import secrets
import select
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

# ---------- Settings ----------
VERSION = "1.0.0"
LINUX = platform.system() == "Linux"
WINDOWS = platform.system() == "Windows"
ROOT = LINUX and os.geteuid() == 0
REPORTS = Path(__file__).resolve().parent / "reports"

# Outside addresses used by the internet checks
PING_TARGET = "1.1.1.1"
ONLINE_TESTS = [("example.com", 443), ("1.1.1.1", 443), ("9.9.9.9", 443), ("www.google.com", 443)]
PUBLIC_IP_URLS = ["https://1.1.1.1/cdn-cgi/trace", "https://api.ipify.org"]
IPV6_TESTS = ["www.google.com", "www.cloudflare.com", "2606:4700:4700::1111", "2620:fe::9"]
UNUSED_DNS = "192.0.2.53"  # reserved for documentation. Nothing lives there, so any answer was intercepted.
REBIND_NAMES = ["10-11-12-13.sslip.io", "10-11-12-13.nip.io"]  # public names that point at a private address
NTP_SERVERS = ["time.cloudflare.com", "pool.ntp.org"]
SPEED_DOWN = "https://speed.cloudflare.com/__down?bytes={}"
SPEED_UP = "https://speed.cloudflare.com/__up"

# LAN scan limits
MAX_HOSTS = 1024
WORKERS = 64
CONNECT_TIMEOUT = 0.6

# Router ports worth knowing about: port -> (name, status, why it matters)
ROUTER_PORTS = {
    21: ("FTP", "check", "File access with plain-text logins."),
    22: ("SSH", "info", ""),
    23: ("Telnet", "problem", "Logins travel in plain text."),
    80: ("web page (HTTP)", "info", ""),
    443: ("web page (HTTPS)", "info", ""),
    445: ("file sharing", "check", "Routers rarely need this. Look for a USB storage feature."),
    7547: ("ISP remote management (TR-069)", "check", "Lets the provider change settings. Common on ISP-supplied routers."),
    8080: ("web page (8080)", "info", ""),
    8443: ("web page (8443)", "info", ""),
}

# Device ports. Entries with a probe are confirmed with a harmless hello before they are reported.
DEVICE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 873: "rsync",
    1883: "MQTT", 2049: "NFS", 2375: "Docker API", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL",
    5555: "Android debugging", 5900: "VNC", 6379: "Redis", 8080: "HTTP 8080", 8443: "HTTPS 8443",
    9100: "printer", 9200: "Elasticsearch", 27017: "MongoDB", 32400: "Plex",
}
GUEST_PORTS = [22, 80, 139, 443, 445, 2375, 3389, 5000, 8080, 8443, 9100, 32400]
RANK = {"problem": 0, "check": 1, "info": 2, "ok": 3, "skipped": 4}


# ---------- Network facts ----------
@dataclass
class Net:
    """The connection this computer is using right now."""
    iface: str
    ip: str
    prefix: int
    gateway: str
    mac: str = ""
    dns: list = field(default_factory=list)
    wireless: bool = False
    vpn: bool = False
    speed: int | None = None        # Mb/s
    duplex: str = ""
    defaults: list = field(default_factory=list)
    v6: list = field(default_factory=list)
    v6_routers: list = field(default_factory=list)

    @property
    def lan(self):
        return ipaddress.ip_network(f"{self.ip}/{self.prefix}", strict=False)


def run_cmd(args, timeout=30):
    """Run a command and return its text output. Missing tools and timeouts return an empty string."""
    try:
        env = {**os.environ, "LC_ALL": "C"}
        done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
        return done.stdout + done.stderr
    except (OSError, subprocess.TimeoutExpired):
        return ""


def run_json(args):
    try:
        return json.loads(run_cmd(args) or "[]")
    except ValueError:
        return []


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, ValueError):
        return ""


def linux_dns():
    """Real DNS servers, looking past the local systemd-resolved stub at 127.0.0.53."""
    for path in ("/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf", "/etc/resolv.conf"):
        found = [s for s in re.findall(r"^\s*nameserver\s+(\S+)", read_text(path), re.M) if not s.startswith("127.")]
        if found:
            return list(dict.fromkeys(found))
    return []


def facts_linux():
    route = run_json(["ip", "-j", "route", "get", PING_TARGET])
    if not route or "dev" not in route[0]:
        return None
    dev, source = route[0]["dev"], route[0].get("prefsrc", "")
    link = (run_json(["ip", "-j", "addr", "show", "dev", dev]) or [{}])[0]
    addresses = link.get("addr_info", [])
    prefix = next((a["prefixlen"] for a in addresses if a.get("local") == source), 32)
    sys_dir = Path("/sys/class/net") / dev
    speed = read_text(sys_dir / "speed")
    defaults = [f"{r.get('dev')} via {r.get('gateway', 'direct')}" for r in run_json(["ip", "-j", "route", "show", "default"])]
    routers = {r.get("gateway") for r in run_json(["ip", "-6", "-j", "route", "show", "default"]) if r.get("gateway")}
    return Net(
        iface=dev, ip=source, prefix=prefix, gateway=route[0].get("gateway", ""), mac=link.get("address", ""),
        dns=linux_dns(), wireless=(sys_dir / "wireless").exists() or (sys_dir / "phy80211").exists(),
        vpn=(sys_dir / "tun_flags").exists() or link.get("link_type") == "none",
        speed=int(speed) if speed.isdigit() else None, duplex=read_text(sys_dir / "duplex"), defaults=defaults,
        v6=[a["local"] for a in addresses if a.get("family") == "inet6" and a.get("scope") == "global"],
        v6_routers=sorted(routers))


WINDOWS_FACTS = r"""
$ErrorActionPreference='SilentlyContinue'
$r=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object {$_.RouteMetric+$_.InterfaceMetric})
if(!$r.Count){exit}
$i=$r[0].InterfaceIndex; $a=Get-NetAdapter -InterfaceIndex $i -IncludeHidden
$p=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4)[0]
[pscustomobject]@{
 iface=[string]$a.Name; mac=([string]$a.MacAddress).Replace('-',':').ToLower(); ip=$p.IPAddress; prefix=$p.PrefixLength; gateway=$r[0].NextHop
 speed=[int]($a.ReceiveLinkSpeed/1e6); duplex=$(if($a.FullDuplex){'full'}else{''})
 wireless=([string]$a.PhysicalMediaType -match '802\.11'); vpn=([string]$a.InterfaceDescription -match 'WireGuard|Wintun|TAP-|VPN|Tailscale')
 dns=@(Get-DnsClientServerAddress -InterfaceIndex $i | ForEach-Object {$_.ServerAddresses})
 defaults=@($r | ForEach-Object {"$($_.InterfaceAlias) via $($_.NextHop)"})
 v6=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 | Where-Object {$_.IPAddress -notlike 'fe80*'} | ForEach-Object {$_.IPAddress})
 v6_routers=@(Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $i | ForEach-Object {$_.NextHop})
} | ConvertTo-Json -Compress
"""


def facts_windows():
    data = run_json(["powershell", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_FACTS])
    return Net(**data) if data and data.get("ip") else None


# ---------- Probes ----------
def tcp_open(host, port, timeout=CONNECT_TIMEOUT):
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def talk(host, port, hello=b"", size=1024, timeout=1.5):
    """Open a connection, optionally send a hello, and return whatever comes back first."""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            if hello:
                s.sendall(hello)
            return s.recv(size)
    except OSError:
        return b""


def ping(host, count=1, size=None, dont_fragment=False, wait=1):
    """Return (reply times in ms, raw output) using the system ping."""
    if WINDOWS:
        args = ["ping", "-n", str(count), "-w", str(wait * 1000)]
        args += ["-l", str(size)] if size else []
        args += ["-f"] if dont_fragment else []
    else:
        args = ["ping", "-n", "-c", str(count), "-i", "0.2", "-W", str(wait)]
        args += ["-s", str(size)] if size else []
        args += ["-M", "do"] if dont_fragment else []
    out = run_cmd(args + [host], timeout=count * (wait + 1) + 5)
    times = []
    for line in out.splitlines():
        found = re.search(r"[=<]\s?([\d.]+)\s?ms", line) if "ttl=" in line.lower() else None
        if found:
            times.append(float(found.group(1)))
    return times, out


def dns_ask(name, server, qtype=1, timeout=2.0):
    """Ask one DNS question over UDP. Returns (response code, addresses, ms), or None with no reply."""
    qid = secrets.token_bytes(2)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    packet = qid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)
    try:
        info = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
        with socket.socket(info[0], socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect(info[4])
            start = time.perf_counter()
            s.send(packet)
            data = s.recv(4096)
            while data[:2] != qid:
                data = s.recv(4096)
            return (*dns_parse(data), (time.perf_counter() - start) * 1000)
    except (OSError, IndexError, struct.error, ValueError):
        return None


def dns_parse(data):
    """Response code plus every A, AAAA and PTR answer in a DNS reply."""
    def name_at(pos):
        parts, end, jumps = [], None, 0
        while data[pos]:
            if data[pos] >= 0xC0:                       # compression pointer
                end, jumps = end or pos + 2, jumps + 1
                pos = ((data[pos] & 0x3F) << 8) | data[pos + 1]
                if jumps > 20:
                    raise ValueError("bad name")
            else:
                parts.append(data[pos + 1:pos + 1 + data[pos]].decode("ascii", "replace"))
                pos += 1 + data[pos]
        return ".".join(parts), end or pos + 1

    questions, answers = struct.unpack(">HH", data[4:8])
    pos, found = 12, []
    for _ in range(questions):
        pos = name_at(pos)[1] + 4
    for _ in range(answers):
        pos = name_at(pos)[1]
        kind, _, _, length = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        if kind in (1, 28):
            found.append(str(ipaddress.ip_address(data[pos:pos + length])))
        elif kind == 12:
            found.append(name_at(pos)[0])
        pos += length
    return data[3] & 0x0F, found


def first_hops(target, count=4):
    """Addresses of the first few routers on the way out. '' marks a hop that did not answer."""
    if WINDOWS:
        out = run_cmd(["tracert", "-d", "-h", str(count), "-w", "800", target], timeout=40)
        rows = re.findall(r"^\s*(\d+)\s+(.*)$", out, re.M)
        return [(re.findall(r"(\d+\.\d+\.\d+\.\d+)", row) or [""])[-1] for _, row in rows][:count]
    hops = []
    for ttl in range(1, count + 1):                     # no root needed: read the ICMP error off the socket
        hop = ""
        for _ in range(2):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.IPPROTO_IP, 11, 1)  # IP_RECVERR
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                try:
                    s.connect((target, 33433 + ttl))
                    s.send(b"homecheck")
                    poller = select.poll()
                    poller.register(s, 0)
                    if poller.poll(1000):
                        for level, kind, blob in s.recvmsg(512, 512, 0x2000)[1]:    # MSG_ERRQUEUE
                            if level == socket.IPPROTO_IP and kind == 11 and len(blob) >= 24:
                                hop = socket.inet_ntoa(blob[20:24])
                except OSError:
                    pass
            if hop:
                break
        hops.append(hop)
        if hop == target:
            break
    return hops


def fetch(url, data=None, headers=None, timeout=6, limit=200_000, direct=False):
    """Small HTTP helper. direct=True ignores proxy settings, for devices on the LAN."""
    handlers = [urllib.request.ProxyHandler({})] if direct else []
    request = urllib.request.Request(url, data=data, headers={"User-Agent": "HomeCheck/" + VERSION, **(headers or {})})
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=timeout) as reply:
            return reply.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def public_ip():
    for url in PUBLIC_IP_URLS:
        found = re.search(r"(?:^|ip=)(\d+\.\d+\.\d+\.\d+)\s*$", fetch(url), re.M)
        if found:
            return found.group(1)
    return ""


def clean(text):
    """Names come from other devices. Keep them short and free of control characters."""
    return "".join(c for c in text if c.isprintable())[:60]


def is_private(address):
    """Private, carrier-shared, link-local and unique-local addresses."""
    try:
        ip = ipaddress.ip_address(str(address).split("%")[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))


# ---------- Raw packets (Linux with sudo) ----------
def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def mac_text(raw):
    return ":".join(f"{b:02x}" for b in raw)


def raw_exchange(iface, protocol, frames, seconds, parse):
    """Send Ethernet frames and pass each reply to parse() until the time is up."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol)) as s:
        s.bind((iface, protocol))
        for frame in frames:
            s.send(frame)
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            if select.select([s], [], [], left)[0]:
                parse(s.recv(2048))


def arp_scan(net, addresses):
    """Map each address to the set of hardware addresses that answered for it."""
    seen, me = {}, mac_bytes(net.mac)

    def frame(target):
        sender = b"\0" * 4 if target == net.ip else socket.inet_aton(net.ip)     # a probe for our own address
        return (b"\xff" * 6 + me + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
                + me + sender + b"\0" * 6 + socket.inet_aton(target)).ljust(60, b"\0")

    def parse(data):
        if data[12:14] == b"\x08\x06" and data[20:22] == b"\0\x02" and data[22:28] != me:
            seen.setdefault(socket.inet_ntoa(data[28:32]), set()).add(mac_text(data[22:28]))

    frames = [frame(a) for a in addresses]
    raw_exchange(net.iface, 0x0806, frames, 1.5, parse)
    raw_exchange(net.iface, 0x0806, [f for a, f in zip(addresses, frames) if a not in seen], 1.5, parse)
    return seen


def dhcp_offers(net, seconds=4):
    """Broadcast one DHCP DISCOVER and collect every OFFER. No lease is requested."""
    xid, me, offers = secrets.token_bytes(4), mac_bytes(net.mac), {}
    body = (struct.pack(">BBBB", 1, 1, 6, 0) + xid + struct.pack(">HH", 0, 0x8000) + b"\0" * 16 + me.ljust(16, b"\0") + b"\0" * 192
            + b"\x63\x82\x53\x63" + b"\x35\x01\x01" + b"\x37\x05\x01\x03\x06\x33\x36" + b"\xff").ljust(300, b"\0")
    udp = struct.pack(">HHHH", 68, 67, 8 + len(body), 0) + body
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4)
    total = sum(struct.unpack(">10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    header = header[:10] + struct.pack(">H", ~(total + (total >> 16)) & 0xFFFF) + header[12:]

    def parse(data):
        start = 14 + (data[14] & 0x0F) * 4
        if data[23] != 17 or data[start:start + 4] != b"\0\x43\0\x44" or data[start + 12:start + 16] != xid:
            return
        options, pos = {}, start + 8 + 240
        while pos < len(data) and data[pos] != 255:
            if data[pos] == 0:
                pos += 1
                continue
            options[data[pos]] = data[pos + 2:pos + 2 + data[pos + 1]]
            pos += 2 + data[pos + 1]
        if options.get(53) != b"\x02":
            return
        many = lambda raw: [socket.inet_ntoa(raw[i:i + 4]) for i in range(0, len(raw) - 3, 4)]
        server = (many(options.get(54, b"")) or [socket.inet_ntoa(data[26:30])])[0]
        offers[(server, mac_text(data[6:12]))] = {
            "server": server, "mac": mac_text(data[6:12]), "address": socket.inet_ntoa(data[start + 24:start + 28]),
            "gateway": (many(options.get(3, b"")) or [""])[0], "dns": many(options.get(6, b""))}

    raw_exchange(net.iface, 0x0800, [b"\xff" * 6 + me + b"\x08\x00" + header + udp], seconds, parse)
    return list(offers.values())


# ---------- UPnP ----------
def upnp_find(gateway, seconds=2.5):
    """Description addresses of every router that answers UPnP discovery."""
    ask = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:{}\r\n\r\n")
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        for version in (1, 2):
            for target in ("239.255.255.250", gateway):     # asking the router directly gets past a PC firewall
                try:
                    s.sendto(ask.format(version).encode(), (target, 1900))
                except OSError:
                    pass
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, sender = s.recvfrom(4096)
            except OSError:
                break
            place = re.search(rb"(?im)^location:\s*(http://\S+)", data)
            host = re.match(r"http://([\d.]+)", place.group(1).decode("ascii", "ignore")) if place else None
            if host and is_private(host.group(1)):
                found.setdefault(sender[0], place.group(1).decode())
    return found


def upnp_read(location):
    """Outside address and open port mappings from one UPnP router."""
    try:
        tree = ET.fromstring(fetch(location, direct=True))
    except ET.ParseError:
        return None
    text = lambda node, tag: next((e.text or "" for e in node.iter() if e.tag.split("}")[-1] == tag), "")
    for service in (e for e in tree.iter() if e.tag.split("}")[-1] == "service"):
        kind = text(service, "serviceType")
        if re.search(r":WAN(IP|PPP)Connection:\d$", kind):
            break
    else:
        return None
    control = urllib.request.urljoin(text(tree, "URLBase") or location, text(service, "controlURL"))
    if urlsplit(control).hostname != urlsplit(location).hostname:
        return None                                          # a device must not point these questions somewhere else

    def call(action, args=""):
        body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{kind}">'
                f"{args}</u:{action}></s:Body></s:Envelope>")
        reply = fetch(control, body.encode(), {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{kind}#{action}"'}, direct=True)
        try:
            return ET.fromstring(reply) if reply else None
        except ET.ParseError:
            return None

    outside = call("GetExternalIPAddress")
    mappings = []
    for index in range(100):                                 # the router reports an error past the last entry
        entry = call("GetGenericPortMappingEntry", f"<NewPortMappingIndex>{index}</NewPortMappingIndex>")
        if entry is None or not text(entry, "NewInternalClient"):
            break
        mappings.append({"outside": clean(text(entry, "NewExternalPort")), "protocol": clean(text(entry, "NewProtocol")),
                         "to": clean(f"{text(entry, 'NewInternalClient')}:{text(entry, 'NewInternalPort')}"),
                         "name": clean(text(entry, "NewPortMappingDescription"))})
    return {"wan": text(outside, "NewExternalIPAddress") if outside is not None else "", "mappings": mappings}


def natpmp_wan(gateway):
    """Outside address according to the router's NAT-PMP service, or ''."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect((gateway, 5351))
            s.send(b"\0\0")
            data = s.recv(16)
            return socket.inet_ntoa(data[8:12]) if len(data) >= 12 and data[1] == 128 and data[2:4] == b"\0\0" else ""
    except OSError:
        return ""


# ---------- Service probes: a polite hello that shows whether a login is required ----------
def smb1_enabled(host):
    message = (b"\xffSMB\x72\0\0\0\0\x18\x01\x28" + b"\0" * 12 + b"\xff\xff\xfe\xca\0\0\0\0" + b"\0" + struct.pack("<H", 12) + b"\x02NT LM 0.12\0")
    reply = talk(host, 445, struct.pack(">I", len(message)) + message)
    return reply[4:8] == b"\xffSMB" and reply[9:13] == b"\0" * 4 and reply[36:37] not in (b"", b"\0") and reply[37:39] != b"\xff\xff"


def docker_open(host):
    return "ApiVersion" in fetch(f"http://{host}:2375/version", timeout=2, direct=True)


def redis_open(host):
    return talk(host, 6379, b"PING\r\n").startswith(b"+PONG")


def mqtt_open(host):
    reply = talk(host, 1883, b"\x10\x15\0\x04MQTT\x04\x02\0\x05\0\x09homecheck")
    return len(reply) >= 4 and reply[0] == 0x20 and reply[3] == 0


def vnc_open(host):
    """True when a VNC server offers security type 1 (no password)."""
    try:
        with socket.create_connection((host, 5900), 1.5) as s:
            s.settimeout(1.5)
            banner = s.recv(12)
            if not banner.startswith(b"RFB 003.00"):
                return False
            s.sendall(banner)
            offer = s.recv(64)
            return offer[:4] == b"\0\0\0\x01" if banner[10:11] == b"3" else 1 in offer[1:1 + offer[0]]
    except (OSError, IndexError):
        return False


# Open port -> (probe or None, status, headline, why it matters, what to do). None means the open port alone is the finding.
SERVICE_FINDINGS = {
    2375: (docker_open, "problem", "Docker can be controlled by anyone on the LAN", "That is full control of the host with no login.", "Remove the TCP listener on 2375 or put it behind TLS."),
    6379: (redis_open, "problem", "Redis has no password", "Anyone on the LAN can read and change its data.", "Stop publishing the port, or set requirepass."),
    5900: (vnc_open, "problem", "VNC has no password", "Anyone on the LAN can use that screen.", "Set a password or turn it off."),
    445: (smb1_enabled, "problem", "File sharing still accepts SMBv1", "It is obsolete and was the WannaCry route.", "On Unraid: Settings > SMB > Enable NetBIOS: No."),
    23: (None, "problem", "Telnet is on", "Logins travel in plain text. Printers and cameras often ship this way.", "Turn it off, or move the device to the IoT network if you cannot."),
    1883: (mqtt_open, "check", "MQTT accepts connections with no login", "Anyone on this network can read and send sensor messages.", "Add a username and password on the broker."),
    5555: (None, "check", "Android debugging is on", "Common on a Shield or Fire TV after sideloading.", "Turn off network debugging when you are done with it."),
    21: (None, "check", "FTP is on", "Logins travel in plain text. Printers often ship this way.", "Turn it off, or use SMB or SFTP."),
    873: (None, "check", "rsync is listening", "Its shares can be open without a login.", "Make sure each module needs one."),
    3306: (None, "check", "MySQL is reachable from the LAN", "Containers rarely need a published database port.", "Keep it on the internal Docker network."),
    5432: (None, "check", "PostgreSQL is reachable from the LAN", "Containers rarely need a published database port.", "Keep it on the internal Docker network."),
    9200: (None, "check", "Elasticsearch is reachable from the LAN", "Older versions have no login.", "Stop publishing the port."),
    27017: (None, "check", "MongoDB is reachable from the LAN", "Older versions have no login.", "Stop publishing the port."),
}


# ---------- Run state ----------
class Run:
    """Options, facts, findings and devices for one run."""

    def __init__(self, args, net):
        self.args, self.net = args, net
        self.findings, self.devices, self.mappings = [], [], []
        self.check, self.public, self.wan = "", "", ""
        self.online = None

    def add(self, status, title, detail="", fix=""):
        self.findings.append({"check": self.check, "status": status, "title": title, "detail": detail, "fix": fix})

    def is_online(self):
        if self.online is None:
            with futures.ThreadPoolExecutor(len(ONLINE_TESTS)) as pool:
                self.online = any(pool.map(lambda t: tcp_open(*t, timeout=4), ONLINE_TESTS))
        return self.online

    def upnp_routers(self):
        """Discovery runs once and is shared by the NAT and UPnP checks."""
        if not hasattr(self, "_upnp"):
            self._upnp = {ip: upnp_read(url) for ip, url in upnp_find(self.net.gateway).items()}
            self._upnp = {ip: data for ip, data in self._upnp.items() if data}
        return self._upnp


CHECKS = {}


def check(name, about, internet=False, root=False, optional=False):
    """Register a check so --list, --only and --skip can find it."""
    def wrap(func):
        CHECKS[name] = {"run": func, "about": about, "internet": internet, "root": root, "optional": optional}
        return func
    return wrap


# ---------- Checks: this connection ----------
@check("link", "Cable speed, duplex, interface errors, VPN in the way")
def check_link(run):
    net = run.net
    if net.vpn:
        run.add("check", "This computer is on a VPN", f"Traffic leaves through {net.iface}, so most results describe the VPN and not your home network.",
                "Turn the VPN off and run this again.")
    if len(net.defaults) > 1:
        run.add("info", "This computer has more than one way out", ", ".join(net.defaults), "Fine if you meant it. Unplug one if you see odd results.")
    if net.wireless:
        run.add("info", "Testing over Wi-Fi", "A wired computer gives cleaner numbers. Slowness here may only be the Wi-Fi.")
    elif net.duplex == "half":
        run.add("problem", "The wired link is half duplex", f"{net.iface} at {net.speed} Mb/s.", "Set both ends to auto. Then swap the cable.")
    elif net.speed and net.speed < 1000:
        run.add("check", f"The wired link is only {net.speed} Mb/s", "Gigabit needs all four pairs in the cable. One bad pair drops the link to 100.",
                "Swap the cable first, then try another switch port.")
    elif net.speed:
        run.add("ok", f"Wired link is {net.speed} Mb/s")
    stats = Path("/sys/class/net") / net.iface / "statistics"
    bad, packets = (int(read_text(stats / name) or 0) for name in ("rx_crc_errors", "rx_packets"))
    if bad and bad * 100_000 > packets:
        run.add("check", "This computer is receiving damaged frames", f"{bad} checksum errors in {packets} packets.", "Swap the cable, then the switch port.")
    if net.lan.prefixlen >= 24 and str(net.lan.network_address) in ("192.168.0.0", "192.168.1.0", "10.0.0.0"):
        run.add("info", f"Your network uses a very common range ({net.lan})",
                "Hotels, offices and other homes use it too. A VPN back home breaks when both ends match.", "Only worth changing if you use a VPN to get home.")


@check("latency", "Lost or slow pings to the router and the internet")
def check_latency(run):
    count = 10 if WINDOWS else 30
    targets = [("your router", run.net.gateway)] + ([("the internet", PING_TARGET)] if run.is_online() else [])
    with futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda t: ping(t[1], count)[0], targets))
    for (label, address), times in zip(targets, results):
        lost = count - len(times)
        if not times:
            run.add("info", f"No ping reply from {label}", f"{address} may simply ignore pings.")
            continue
        middle, worst = statistics.median(times), max(times)
        detail = f"{lost} of {count} lost, typical {middle:.0f} ms, worst {worst:.0f} ms ({address})."
        router = label == "your router"
        blame = "Wi-Fi signal or interference" if run.net.wireless else "a cable, a switch port or a busy router"
        through_clean = router and len(results) > 1 and count - len(results[1]) <= 1
        if lost > 1 and through_clean:                       # routers answer pings last, so judge by what gets past it
            run.add("info", "The router skips some pings", detail + " Traffic through it is clean, so this is not a fault.")
        elif lost >= count * 0.2:
            run.add("problem", f"Heavy packet loss to {label}", detail, f"Look at {blame}." if router else "If the router line is clean, call the ISP.")
        elif lost > 1:
            run.add("check", f"Some packet loss to {label}", detail, f"Run it again. If it repeats, look at {blame}." if router else "Run it again at another time of day.")
        elif router and middle > (30 if run.net.wireless else 5):
            run.add("check", "The router is slow to answer", detail, f"Look at {blame}.")
        else:
            run.add("ok", f"Clean path to {label}", detail)


@check("mtu", "Large packets getting stuck", internet=True)
def check_mtu(run):
    def passes(payload):
        return any(ping(PING_TARGET, 1, payload, True)[0] for _ in range(2))

    if not passes(56):
        return run.add("skipped", "Packet size test needs ping, and something is blocking it")
    if passes(1472):
        return run.add("ok", "Full-size packets get through")
    low, high = 56, 1472
    while high - low > 1:                                    # find the largest packet that survives
        middle = (low + high) // 2
        low, high = (middle, high) if passes(middle) else (low, middle)
    size = low + 28
    output = ping(PING_TARGET, 1, 1472, True)[1].lower()
    told = "frag" in output or "mtu" in output
    if size >= 1488 and told:
        run.add("ok", f"Largest packet is {size} bytes", "Normal for PPPoE.")
    elif told:
        run.add("info", f"Largest packet is {size} bytes", "The network says so properly, so apps adjust. A VPN or tunnel is the usual reason.")
    else:
        run.add("problem", f"Packets over {size} bytes vanish", "Nothing reports the limit, so some sites and VPNs connect and then hang.",
                f"Set the router's WAN MTU to {size}, or turn on MSS clamping.")


@check("clock", "This computer's clock", internet=True)
def check_clock(run):
    for server in NTP_SERVERS:
        try:
            address = socket.getaddrinfo(server, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2)
                sent = time.time()
                s.sendto(b"\x23" + b"\0" * 47, address)
                data, back = s.recv(64), time.time()
        except OSError:
            continue
        seconds, fraction = struct.unpack(">II", data[40:48])
        off = (seconds - 2208988800 + fraction / 2 ** 32) - (sent + back) / 2
        text = f"Off by {abs(off):.1f} seconds." if abs(off) < 90 else f"Off by {abs(off) / 60:.0f} minutes."
        if abs(off) > 60:
            run.add("problem", "The clock is wrong", text, "Turn on automatic time. Certificates and login codes fail when it drifts.")
        elif abs(off) > 2:
            run.add("check", "The clock is drifting", text, "Turn on automatic time.")
        else:
            run.add("ok", "The clock is right")
        return
    run.add("info", "No time server answered", "The router may block outside NTP. Fine if it serves time itself.")


# ---------- Checks: the way out ----------
@check("nat", "Double NAT and carrier NAT", internet=True)
def check_nat(run):
    run.public = public_ip()
    wans = [data["wan"] for data in run.upnp_routers().values() if data["wan"]]
    run.wan = natpmp_wan(run.net.gateway) or (wans[0] if wans else "")
    hops = first_hops(PING_TARGET)
    path = "Path out: " + " > ".join(h or "no reply" for h in hops) + "."
    shared = ipaddress.ip_network("100.64.0.0/10")
    beyond = [ipaddress.ip_address(h) for h in hops[1:] if h and h != run.net.gateway]
    carrier = [h for h in beyond if h in shared]
    inside = [h for h in beyond if h.is_private and h not in shared]
    effect = "Port forwards, game hosting, a VPN server at home and direct Plex remote access will not work until this is fixed."
    if carrier or (run.wan and ipaddress.ip_address(run.wan) in shared):
        run.add("check", "Your ISP is sharing one public address (carrier NAT)", f"{path} {effect}",
                "Ask the ISP for a public address, or use Tailscale or a similar service to get home.")
    elif run.wan and run.public and run.wan != run.public:
        run.add("problem" if is_private(run.wan) else "check", "Two devices are doing NAT",
                f"The router's outside address is {run.wan}, but the internet sees {run.public}. {effect}", "Put the ISP modem in bridge mode, or the inner router in access point mode.")
    elif run.wan and run.wan == run.public:
        run.add("ok", "No double NAT", f"The router holds the public address {run.public}.")
    elif inside:
        run.add("check", "There may be a second router in the path",
                f"{path} {inside[0]} is a private address beyond your router. Some ISPs use these internally, so confirm it.",
                f"Compare the router's WAN address with {run.public or 'your public address'}. If they differ, put the ISP modem in bridge mode.")
    else:
        run.add("ok", "No sign of double NAT", f"{path} To be certain, the router's WAN address should be {run.public or 'your public address'}.")


@check("dns", "Who answers DNS, whether devices can dodge it, tampering", internet=True)
def check_dns(run):
    net = run.net
    nets6 = [ipaddress.ip_network(f"{a}/64", strict=False) for a in net.v6]
    local = lambda s: is_private(s) or any(ipaddress.ip_address(s) in n for n in nets6 if ":" in s)
    inside, outside = [s for s in net.dns if local(s)], [s for s in net.dns if not local(s)]
    if not net.dns:
        return run.add("problem", "This computer has no DNS server", "", "Check the DHCP settings on the router.")
    with futures.ThreadPoolExecutor(8) as pool:
        replies = dict(zip(net.dns, pool.map(lambda s: dns_ask("example.com", s) or dns_ask("example.com", s), net.dns)))
    dead = [s for s, reply in replies.items() if not reply]
    if dead:
        run.add("problem", f"A DNS server is not answering: {', '.join(dead)}", "Every lookup that tries it first waits several seconds.", "Remove it from the DHCP settings.")
    if inside and outside:
        run.add("check", "This computer mixes your router's DNS with a public one", f"Local: {', '.join(inside)}. Public: {', '.join(outside)}.",
                "Lookups that use the public one skip your filtering and local names. Hand out only the router.")
    server = next((s for s in inside + outside if s not in dead), None)
    if not server:
        return
    # A made-up name should not exist. An address means someone rewrites failed lookups.
    fake = dns_ask(f"hc-{secrets.token_hex(8)}.com", server)
    if fake and fake[1]:
        run.add("check", "Failed lookups are being rewritten", f"A made-up name came back as {fake[1][0]}.", "Usually the ISP's DNS. Set the router to use 1.1.1.1, 9.9.9.9 or 8.8.8.8.")
    # Port 53 interception and bypass
    caught = dns_ask("example.com", UNUSED_DNS, timeout=1.5) or dns_ask("example.com", UNUSED_DNS, timeout=1.5)
    if caught:
        run.add("ok", "DNS is intercepted by your router", "Devices with hardcoded DNS still go through it. On Firewalla this is DNS Booster.",
                "Apps using DNS over HTTPS can still get around it. Firewalla has a DoH target list you can block.")
    elif dns_ask("example.com", "1.1.1.1") or dns_ask("example.com", "8.8.8.8"):
        run.add("check", "Devices can go around your DNS", "A question sent straight to a public server got through, so anything with hardcoded DNS skips your filtering.",
                "Firewalla: turn DNS Booster on for this device (it is on by default). Other routers: redirect or block outbound port 53.")
    else:
        run.add("ok", "Outside DNS servers are blocked", "Devices have to use yours.")
    # DNS rebinding: does the router hand back private addresses for public names?
    rebind = [reply for reply in (dns_ask(name, server) for name in REBIND_NAMES) if reply]
    if any(is_private(a) for reply in rebind for a in reply[1]):
        run.add("info", "DNS rebinding protection is off", "A web page can point its own name at a device on your network. Common, and it keeps Plex simple.",
                "Put a password on every admin page, including the NAS, cameras and printer.")
    elif rebind:
        run.add("info", "DNS rebinding protection looks on", "Good for security, but it can force Plex apps onto a slow relay.", "If Plex says indirect at home, allow plex.direct on the router.")
    if not dead and not (inside and outside):
        run.add("ok", "DNS is answering", ", ".join(f"{s} in {reply[2]:.0f} ms" for s, reply in replies.items()))


@check("ipv6", "Half-working IPv6")
def check_ipv6(run):
    public = [a for a in run.net.v6 if not is_private(a)]
    if not public:
        return run.add("ok", "No public IPv6 on this computer", "Nothing extra to protect.")
    if len(run.net.v6_routers) > 1:
        run.add("check", "More than one IPv6 router is advertising", ", ".join(run.net.v6_routers), "One should be your router. Find the other, often an old router or a hotspot.")

    def reach(host):
        try:
            for info in socket.getaddrinfo(host, 443, socket.AF_INET6, socket.SOCK_STREAM):
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                    s.settimeout(3)
                    s.connect(info[4])
                    return True
        except OSError:
            return False

    with futures.ThreadPoolExecutor(4) as pool:
        works = any(pool.map(reach, IPV6_TESTS))
    if works:
        run.add("info", "IPv6 is live", f"This computer has its own public address ({public[0]}). NAT does not hide it, so the router's firewall is the only shield.",
                "Confirm inbound IPv6 is blocked. Port forward lists do not cover it.")
    elif run.is_online():
        run.add("problem", "IPv6 is half working", f"This computer has a public address ({public[0]}) but cannot reach anything with it. Apps pause before falling back.",
                "Fix IPv6 on the router's WAN, or turn it off on the LAN.")


@check("bufferbloat", "Lag while the line is busy", internet=True, optional=True)
def check_bufferbloat(run):
    def handshake():
        start = time.perf_counter()
        return (time.perf_counter() - start) * 1000 if tcp_open(PING_TARGET, 443, 3) else None

    def sample(seconds, stop=None):
        times, end = [], time.monotonic() + seconds
        while time.monotonic() < end and not (stop and stop.is_set()):
            times.append(handshake())
            time.sleep(0.1)
        return [t for t in times if t is not None]

    def load(upload, done, moved):
        block = bytes(65536)

        def body():                                          # counts as it goes and stops when time is up
            for _ in range(8_000_000 // len(block)):
                if done.is_set():
                    return
                moved.append(len(block))
                yield block

        headers = {"User-Agent": "HomeCheck/" + VERSION}
        if upload:
            headers["Content-Length"] = str(8_000_000 // len(block) * len(block))
            request = urllib.request.Request(run.args.speed_up, body(), headers)
        else:
            request = urllib.request.Request(run.args.speed_down.format(25_000_000), headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=20) as reply:
                while not done.is_set() and (chunk := reply.read(65536)):
                    moved.append(0 if upload else len(chunk))
        except (OSError, ValueError):
            pass

    idle = sample(2)
    if not idle:
        return run.add("skipped", "Could not measure idle lag")
    base = statistics.median(idle)
    for upload in (False, True):
        word, done, moved = "upload" if upload else "download", threading.Event(), []
        streams = [threading.Thread(target=load, args=(upload, done, moved), daemon=True) for _ in range(4)]
        start = time.monotonic()
        for stream in streams:
            stream.start()
        watcher = threading.Thread(target=lambda: ([s.join() for s in streams], done.set()), daemon=True)
        watcher.start()
        busy = sample(8, done)
        elapsed = time.monotonic() - start
        done.set()
        if sum(moved) < 1_000_000:
            run.add("skipped", f"The {word} test could not move enough data")
            continue
        if len(busy) < 3:
            run.add("ok", f"The line finished the {word} test too fast to show any lag")
            continue
        extra = max(0, statistics.median(busy) - base)
        rate = sum(moved) * 8 / elapsed / 1e6
        detail = f"{base:.0f} ms idle, {base + extra:.0f} ms during a {rate:.0f} Mb/s {word}."
        if extra > 100:
            run.add("problem", f"Heavy lag during {word}s", detail, "Turn on Smart Queue on the Firewalla (or SQM) and set it a little under your real speed.")
        elif extra > 30:
            run.add("check", f"Some lag during {word}s", detail, "Smart Queue or SQM on the router helps games and calls.")
        else:
            run.add("ok", f"Little lag during {word}s", detail)


# ---------- Checks: your network ----------
@check("dhcp", "A second DHCP server", root=True)
def check_dhcp(run):
    offers = dhcp_offers(run.net)
    if not offers:
        return run.add("check", "No DHCP server answered", "Fine if every device has a fixed address. Otherwise new devices cannot join.", "Check that DHCP is on at the router.")
    lines = [f"{o['server']} ({o['mac']}) hands out gateway {o['gateway'] or 'none'} and DNS {', '.join(o['dns']) or 'none'}" for o in offers]
    if len(offers) > 1:
        return run.add("problem", f"{len(offers)} DHCP servers are answering", ". ".join(lines) + ".",
                       "Only the router should. The other is often an old router or an access point in router mode. Turn off DHCP there.")
    offer = offers[0]
    if offer["gateway"] and offer["gateway"] != run.net.gateway:
        run.add("check", "DHCP hands out a different gateway than this computer uses", lines[0] + f". This computer uses {run.net.gateway}.", "Look for a fixed address here or a wrong DHCP setting.")
    if any(is_private(d) for d in offer["dns"]) and any(not is_private(d) for d in offer["dns"]):
        run.add("check", "DHCP hands out your router and a public DNS server", ", ".join(offer["dns"]), "Devices pick either one, so filtering works only some of the time. Hand out only the router.")
    run.add("ok", "One DHCP server", lines[0] + ".")


@check("upnp", "Ports opened to the internet by devices")
def check_upnp(run):
    routers = run.upnp_routers()
    if not routers:
        return run.add("ok", "UPnP is off or not answering", "Devices cannot open ports by themselves.")
    if len(routers) > 1:
        run.add("check", "More than one router is announcing itself", ", ".join(routers), "The extra one is often an access point left in router mode.")
    run.mappings = [m for data in routers.values() for m in data["mappings"]]
    if not run.mappings:
        return run.add("info", "UPnP is on, with nothing open right now", "Any device can open a port to the internet without asking.", "Turn it off unless a game console needs it.")
    risky = {"22", "23", "80", "443", "445", "2375", "3389", "5900", "8080", "8443"}
    bad = any(m["to"].rsplit(":", 1)[-1] in risky for m in run.mappings)
    text = "; ".join(f"{m['protocol']} {m['outside']} to {m['to']}" + (f" ({m['name']})" if m["name"] else "") for m in run.mappings[:12])
    run.add("problem" if bad else "check", f"UPnP has {len(run.mappings)} port{'s'[:len(run.mappings) != 1]} open to the internet", text + ".",
            "Close anything you do not recognize, then turn UPnP off or limit it to one device.")


@check("gateway", "Services on the router itself")
def check_gateway(run):
    host = run.net.gateway
    with futures.ThreadPoolExecutor(len(ROUTER_PORTS)) as pool:
        found = [port for port, is_open in zip(ROUTER_PORTS, pool.map(lambda p: tcp_open(host, p, 1), ROUTER_PORTS)) if is_open]
    for port in found:
        name, status, why = ROUTER_PORTS[port]
        if status != "info":
            run.add(status, f"The router has {name} open", why, "Turn it off in the router's admin settings.")
    if 80 in found and 443 not in found and 8443 not in found:
        run.add("check", "The router's admin page has no HTTPS", "The password crosses your network in plain text.", "Turn on HTTPS, or manage it only over a cable.")
    plain = [ROUTER_PORTS[p][0] for p in found if ROUTER_PORTS[p][1] == "info"]
    run.add("info" if plain else "ok", "Router services open to this network" if plain else "No admin services open on the router",
            ", ".join(plain), "Normal from your main network. Guest and IoT networks should not reach them. Test that with --guest." if plain else "")


def find_devices(run, network):
    """Everything on one network as {ip: set of MACs}. ARP with sudo, otherwise a nudge plus the ARP table."""
    net = run.net
    addresses = [str(a) for a in network.hosts()][:MAX_HOSTS]
    attached = network.overlaps(net.lan)
    if ROOT and attached and net.mac:
        return arp_scan(net, addresses)
    if attached:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for index, address in enumerate(addresses):
                try:
                    s.sendto(b"", (address, 9))
                except OSError:
                    pass
                if index % 64 == 63:
                    time.sleep(0.1)
        time.sleep(2)
        table = read_text("/proc/net/arp") if LINUX else run_cmd(["arp", "-a"]).replace("-", ":")
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+(?:0x\d+\s+0x([0-9a-f]+)\s+)?((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", table.lower())
        wanted = set(addresses)
        return {ip: {mac} for ip, flags, mac in pairs if ip in wanted and (not flags or int(flags, 16) & 2) and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")}
    with futures.ThreadPoolExecutor(WORKERS) as pool:            # another subnet: look for common ports
        tries = [(a, p) for a in addresses for p in (443, 80, 22, 445)]
        return {a: set() for (a, _), hit in zip(tries, pool.map(lambda t: tcp_open(*t), tries)) if hit}


@check("lan", "Devices, risky services, duplicate addresses")
def check_lan(run):
    net, networks = run.net, []
    for text in [str(net.lan)] + run.args.lan:
        network = ipaddress.ip_network(text, strict=False)
        if network.version != 4 or not is_private(network.network_address) or network.num_addresses > MAX_HOSTS:
            run.add("skipped", f"Did not scan {network}", "Only private networks up to /22 are scanned.")
        else:
            networks.append(network)
    found = {}
    for network in networks:
        found.update(find_devices(run, network))
    # Duplicate addresses only show up with real ARP replies (sudo on Linux)
    for address, macs in sorted(found.items()):
        if address == net.ip:
            run.add("problem", "Another device is using this computer's address", f"{address} is also {', '.join(sorted(macs))}.", "Give one of them a different address or a DHCP reservation.")
        elif len(macs) > 1:
            run.add("problem", f"Two devices answer for {address}", ", ".join(sorted(macs)) + ". Or it is one computer on both cable and Wi-Fi.", "Find both by hardware address and fix the one with a static address.")
    found.pop(net.ip, None)
    if not found:
        return run.add("info", "No other devices found", "Normal on guest Wi-Fi with client isolation.")
    jobs = [(address, port) for address in found for port in DEVICE_PORTS]
    with futures.ThreadPoolExecutor(WORKERS) as pool:
        opened = [job for job, hit in zip(jobs, pool.map(lambda j: tcp_open(*j), jobs)) if hit]
        resolver = next((s for s in net.dns if is_private(s) and ":" not in s), net.gateway)
        reverse = lambda ip: dns_ask(".".join(reversed(ip.split("."))) + ".in-addr.arpa", resolver, 12, 1)
        names = {ip: clean(reply[1][0].split(".")[0]) for ip, reply in zip(found, pool.map(reverse, found)) if reply and reply[1]}
    for address in sorted(found, key=ipaddress.ip_address):
        mac = min(found[address], default="")
        run.devices.append({"ip": address, "mac": mac, "name": names.get(address, ""), "router": address == net.gateway,
                            "random_mac": bool(mac) and bool(int(mac[:2], 16) & 2), "ports": [p for a, p in opened if a == address]})
    label = lambda ip: f"{ip} ({names[ip]})" if ip in names else ip
    nothing_risky = True
    for port, (probe, status, title, why, fix) in SERVICE_FINDINGS.items():
        hosts = [a for a, p in opened if p == port and a != net.gateway]       # the router has its own check
        if probe and hosts:
            with futures.ThreadPoolExecutor(WORKERS) as pool:
                hosts = [h for h, hit in zip(hosts, pool.map(probe, hosts)) if hit]
        if hosts:
            nothing_risky = False
            run.add(status, title, f"{', '.join(map(label, sorted(hosts, key=ipaddress.ip_address)))}. {why}", fix)
    if nothing_risky:
        run.add("ok", "No risky services found")
    if not (ROOT and net.mac):
        run.add("skipped", "Duplicate addresses not checked", "Needs sudo on Linux.")
    unnamed = sum(1 for d in run.devices if not d["name"])
    run.add("info", f"{len(run.devices)} devices on your network", f"{unnamed} have no name in DNS." if unnamed else "", "Look down the list. Rename or remove anything you do not recognize.")


@check("wifi", "Wi-Fi security, signal and channel (Linux with NetworkManager)")
def check_wifi(run):
    out = run_cmd(["nmcli", "-t", "-f", "ACTIVE,SSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS", "dev", "wifi", "list"]) if LINUX else ""
    rows = [[clean(part.replace("\\:", ":")) for part in re.split(r"(?<!\\):", line)] for line in out.splitlines()]
    rows = [dict(zip(("active", "ssid", "channel", "freq", "signal", "security", "wpa", "rsn"), r)) for r in rows if len(r) == 8]
    if not rows:
        return run.add("skipped", "Wi-Fi not checked", "No Wi-Fi radio here, or not Linux with NetworkManager.")
    mine = set(run.args.ssid) | {r["ssid"] for r in rows if r["active"] == "yes" and r["ssid"]}
    if not mine:
        return run.add("skipped", "Not on Wi-Fi", "Add --ssid YourNetwork to check it from here.")
    for ssid in sorted(mine):
        radios = [r for r in rows if r["ssid"] == ssid]
        if not radios:
            run.add("info", f"{ssid} is not in range")
            continue
        kinds = {r["security"].strip() for r in radios}
        before = len(run.findings)
        if any(k in ("", "--") for k in kinds):
            run.add("problem", f"{ssid} has no password", "", "Turn on WPA2 or WPA3.")
        if any("WEP" in k for k in kinds):
            run.add("problem", f"{ssid} uses WEP", "It can be cracked in minutes.", "Switch to WPA2 or WPA3.")
        elif any("WPA1" in k for k in kinds) or any("tkip" in r["wpa"] + r["rsn"] for r in radios):
            run.add("check", f"{ssid} still allows old WPA or TKIP", "Weak, and it caps speed at 54 Mb/s.", "Set WPA2 with AES, or WPA2/WPA3.")
        if len(kinds) > 1:
            run.add("check", f"Radios named {ssid} use different security", " / ".join(sorted(kinds)), "One access point is set differently, or it is not yours.")
        active = next((r for r in radios if r["active"] == "yes"), None)
        if active and int(active["signal"] or 0) < 45:
            run.add("check", f"Weak signal here ({active['signal']}%)", f"Channel {active['channel']}.", "Move closer or add an access point.")
        odd = sorted({r["channel"] for r in radios if r["freq"].startswith("24") and r["channel"] not in ("1", "6", "11")}, key=int)
        if odd:
            run.add("check", f"{ssid} is on 2.4 GHz channel {', '.join(odd)}", "It overlaps two of the usual channels, so it gets interference from both.", "Use 1, 6 or 11.")
        if len(run.findings) == before:
            run.add("ok", f"{ssid} looks fine", f"{' / '.join(sorted(kinds))}, {len(radios)} radios in range.")


# ---------- Guest and IoT isolation ----------
def check_guest(run):
    """Run from the guest or IoT network. Tries everything the last main-network report found."""
    run.check, net = "guest", run.net
    last = load_last(guest=False)
    targets = {}
    for item in filter(None, run.args.isolated_from.split(",")):
        host, _, port = item.strip().partition(":")
        targets.setdefault(host, set()).update([int(port)] if port else GUEST_PORTS)
    routers = {net.gateway}
    if not targets and last:
        for device in last.get("devices", []):
            if device["router"]:                             # it answers on every network, so only its admin pages count
                routers.add(device["ip"])
            else:
                targets[device["ip"]] = set(device["ports"]) or set(GUEST_PORTS)
    if not targets:
        return run.add("skipped", "Nothing to test against", "Run a normal check from your main network first, or use --isolated-from 192.168.1.10,fileserver.local:445.")
    if last and not run.args.isolated_from and net.lan.overlaps(ipaddress.ip_network(last["network"]["lan"])):
        return run.add("skipped", "This is still your main network", f"{net.lan} is where the last report was made.", "Join the guest or IoT Wi-Fi, then run --guest again.")
    jobs = [(host, port) for host, ports in targets.items() for port in sorted(ports)]
    with futures.ThreadPoolExecutor(WORKERS) as pool:
        reached = [job for job, hit in zip(jobs, pool.map(lambda j: tcp_open(*j, timeout=1.5), jobs)) if hit]
        pings = [h for h, reply in zip(targets, pool.map(lambda h: ping(h, 2)[0], targets)) if reply]
    names = {d["ip"]: d["name"] for d in (last or {}).get("devices", [])}
    if reached:
        lines = [f"{h}{f' ({names[h]})' if names.get(h) else ''} on {', '.join(DEVICE_PORTS.get(p, str(p)) for x, p in reached if x == h)}" for h in dict.fromkeys(h for h, _ in reached)]
        run.add("problem", f"This network can reach {len(lines)} device{'s'[:len(lines) != 1]} on your main network", "; ".join(lines) + ".",
                "Add a block rule from this network to the main one. With a Firewalla as the router, that rule goes on the Firewalla and not in Omada.")
    elif pings:
        run.add("check", "Ports are blocked, but pings get through", ", ".join(pings), "A block-all rule is cleaner than blocking single ports.")
    else:
        run.add("ok", "Isolated from your main network", f"Tried {len(jobs)} ports on {len(targets)} devices. None answered.")
    jobs = [(router, port) for router in sorted(routers) for port in ROUTER_PORTS]
    with futures.ThreadPoolExecutor(WORKERS) as pool:
        admin = [job for job, hit in zip(jobs, pool.map(lambda j: tcp_open(*j, timeout=1), jobs)) if hit]
    if admin:
        lines = [f"{r}: {', '.join(ROUTER_PORTS[p][0] for x, p in admin if x == r)}" for r in sorted({r for r, _ in admin})]
        run.add("check", "This network can reach the router's admin services", "; ".join(lines) + ".", "Allow only DNS and DHCP to the router from guest and IoT networks.")
    others = [ip for ip in find_devices(run, net.lan) if ip not in (net.gateway, net.ip)] if net.lan.num_addresses <= MAX_HOSTS else []
    if others:
        run.add("check", f"{len(others)} other device{'s are' if len(others) != 1 else ' is'} visible here", ", ".join(others[:10]), "Turn on client isolation for guests. IoT gear sometimes needs to see each other.")


# ---------- Reports ----------
def load_last(guest):
    """Most recent saved report of the same kind, or None."""
    for path in sorted(REPORTS.glob("homecheck-guest-*.json" if guest else "homecheck-2*.json"), reverse=True):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return None


def compare(run, last):
    """Note new devices, newly opened ports and new port mappings since the last report."""
    if not last or last.get("network", {}).get("lan") != str(run.net.lan):
        return
    run.check, when = "changes", last["time"][:10]
    key = lambda d: d["mac"] or d["ip"]
    old = {key(d): d for d in last.get("devices", [])}
    if old and run.devices:
        fresh = [d for d in run.devices if key(d) not in old]
        if fresh:
            text = ", ".join(f"{d['ip']}{' ' + d['name'] if d['name'] else ''}{' (made-up hardware address, often a phone or container)' if d['random_mac'] else ''}" for d in fresh[:15])
            run.add("check", f"{len(fresh)} new device{'s'[:len(fresh) != 1]} since {when}", text, "Make sure you know what each one is.")
        for d in run.devices:
            extra = [p for p in d["ports"] if key(d) in old and p not in old[key(d)]["ports"]]
            if extra:
                run.add("check", f"{d['name'] or d['ip']} opened something new since {when}", ", ".join(DEVICE_PORTS.get(p, str(p)) for p in extra))
    known = {(m["protocol"], m["outside"], m["to"]) for m in last.get("mappings", [])}
    fresh = [m for m in run.mappings if (m["protocol"], m["outside"], m["to"]) not in known]
    if fresh:
        run.add("check", f"New UPnP port since {when}", "; ".join(f"{m['protocol']} {m['outside']} to {m['to']}" for m in fresh))


def save(run, guest):
    now = dt.datetime.now().astimezone()
    network = {**asdict(run.net), "lan": str(run.net.lan), "public": run.public, "wan": run.wan}
    report = {"tool": "homecheck", "version": VERSION, "time": now.isoformat(timespec="seconds"), "guest": guest,
              "network": network, "findings": run.findings, "devices": run.devices, "mappings": run.mappings}
    path = REPORTS / f"homecheck-{'guest-' if guest else ''}{now:%Y%m%d-%H%M%S}.json"
    REPORTS.mkdir(exist_ok=True)
    path.write_text(json.dumps(report, indent=1), encoding="utf-8")
    owner = os.environ.get("SUDO_UID")
    if ROOT and owner:                                       # sudo should not leave root-owned files behind
        for item in (REPORTS, path):
            os.chown(item, int(owner), int(os.environ.get("SUDO_GID", owner)))
    if os.name == "posix":
        path.chmod(0o600)
    return path


def show(run, color):
    paint = {"problem": "\033[1;31m", "check": "\033[1;33m", "info": "\033[36m", "ok": "\033[32m", "skipped": "\033[2m"}
    for f in sorted(run.findings, key=lambda f: RANK[f["status"]]):
        tag = f["status"].upper().ljust(8)
        print(f"{paint[f['status']]}{tag}\033[0m {f['title']}" if color else f"{tag} {f['title']}")
        for text in (f["detail"], f"Fix: {f['fix']}" if f["fix"] and f["status"] in ("problem", "check") else f["fix"]):
            if text:
                print(" " * 9 + text)
    count = {s: sum(f["status"] == s for f in run.findings) for s in RANK}
    print(f"\n{count['problem']} problem{'s'[:count['problem'] != 1]}, {count['check']} to look at, {count['ok']} fine, {count['skipped']} skipped.")
    return count


# ---------- Command line ----------
def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Find common gotchas on a home network. Read-only.")
    names = lambda text: [n.strip() for n in text.split(",") if n.strip()]
    parser.add_argument("--list", action="store_true", help="show every check and exit")
    parser.add_argument("--only", type=names, default=[], metavar="A,B", help="run only these checks")
    parser.add_argument("--skip", type=names, default=[], metavar="A,B", help="leave these out")
    parser.add_argument("--lan", action="append", default=[], metavar="NET", help="also scan this private network, such as 192.168.30.0/24")
    parser.add_argument("--ssid", action="append", default=[], metavar="NAME", help="also check this Wi-Fi name")
    parser.add_argument("--guest", action="store_true", help="run from guest or IoT Wi-Fi to test isolation")
    parser.add_argument("--isolated-from", default="", metavar="HOSTS", help="with --guest, test these hosts, such as 192.168.1.10,fileserver.local:445")
    parser.add_argument("--bufferbloat", action="store_true", help="measure lag under load (up to 130 MB of data)")
    parser.add_argument("--no-save", action="store_true", help="do not write a report file")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--speed-down", default=SPEED_DOWN, help=argparse.SUPPRESS)
    parser.add_argument("--speed-up", default=SPEED_UP, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    unknown = [n for n in args.only + args.skip if n not in CHECKS]
    if unknown:
        parser.error(f"unknown check: {', '.join(unknown)}. Choose from {', '.join(CHECKS)}")
    for text in args.lan:
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError:
            parser.error(f"not a network: {text}")
    return args


def main(argv=None):
    args = parse_args(argv)
    if args.list:
        for name, item in CHECKS.items():
            notes = [n for n, on in (("needs sudo", item["root"]), ("needs internet", item["internet"]), (f"add --{name}", item["optional"])) if on]
            print(f"{name:12} {item['about']}{'  (' + ', '.join(notes) + ')' if notes else ''}")
        return 0
    net = facts_linux() if LINUX else facts_windows() if WINDOWS else None
    if not net or not net.gateway:
        print("No usable network connection found. Linux needs the ip command. macOS is not supported.", file=sys.stderr)
        return 2
    run, quiet = Run(args, net), args.json
    if not quiet:
        kind = "Wi-Fi" if net.wireless else f"wired, {net.speed} Mb/s" if net.speed else "wired"
        print(f"HomeCheck {VERSION}   {net.ip}/{net.prefix} on {net.iface} ({kind})   router {net.gateway}\n")
    if args.guest:
        check_guest(run)
    else:
        for name, item in CHECKS.items():
            wanted = name in args.only if args.only else name not in args.skip and (not item["optional"] or getattr(args, name))
            if not wanted:
                continue
            run.check = name
            if not quiet and sys.stdout.isatty():
                print(f"\r\033[Kchecking {name}...", end="", flush=True)
            if item["root"] and not ROOT:
                run.add("skipped", f"{item['about']}: not checked", "Needs sudo on Linux. On Windows use dhcptest from NetKit." if WINDOWS else "Run again with sudo to include it.")
            elif item["internet"] and not run.is_online():
                run.add("skipped", f"{item['about']}: not checked", "No internet from this computer.")
            else:
                try:
                    item["run"](run)
                except Exception as error:                   # one broken check should not end the run
                    run.add("skipped", f"{item['about']}: could not finish", f"{type(error).__name__}: {error}")
        if run.online is False:
            run.check = "nat"
            run.add("problem", "No internet from this computer", "Local checks still ran.", "Use Triage in the manual: Internet is down, local network works.")
        compare(run, load_last(guest=False))
        if not quiet and sys.stdout.isatty():
            print("\r\033[K", end="")
    path = None if args.no_save or args.only else save(run, args.guest)
    if quiet:
        print(json.dumps({"network": asdict(net), "findings": run.findings, "devices": run.devices, "mappings": run.mappings}, indent=1))
        return int(any(f["status"] == "problem" for f in run.findings))
    count = show(run, sys.stdout.isatty() and "NO_COLOR" not in os.environ)
    if path:
        print(f"Saved {path}\nOpen it in the manual under Home. It lists your devices, so keep it private.")
    return int(count["problem"] > 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
