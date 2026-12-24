"""Offline tests for homecheck.py. Run: python3 -m unittest (from this folder)."""
import json
import struct
import unittest
from unittest import mock

import homecheck as hc


def make_run(argv=(), **facts):
    base = dict(iface="eth0", ip="192.168.1.20", prefix=24, gateway="192.168.1.1", mac="aa:bb:cc:00:00:01",
                dns=["192.168.1.1"], speed=1000, duplex="full", defaults=["eth0 via 192.168.1.1"])
    run = hc.Run(hc.parse_args(list(argv)), hc.Net(**{**base, **facts}))
    run.online = True
    return run


def titles(run, status=None):
    return [f["title"] for f in run.findings if status in (None, f["status"])]


class Link(unittest.TestCase):
    def test_slow_cable_half_duplex_vpn(self):
        for facts, want in (({"speed": 100}, "The wired link is only 100 Mb/s"), ({"duplex": "half", "speed": 100}, "The wired link is half duplex"),
                            ({"vpn": True}, "This computer is on a VPN"), ({}, "Wired link is 1000 Mb/s")):
            run = make_run(**facts)
            with mock.patch.object(hc, "read_text", return_value="0"):
                hc.check_link(run)
            self.assertIn(want, titles(run))


class Nat(unittest.TestCase):
    def outcome(self, hops, wan="", public="23.45.67.50"):
        run = make_run()
        run._upnp = {}
        with mock.patch.multiple(hc, public_ip=lambda: public, natpmp_wan=lambda g: wan, first_hops=lambda t: hops):
            hc.check_nat(run)
        return run.findings[0]["status"], run.findings[0]["title"]

    def test_cases(self):
        self.assertEqual(self.outcome(["192.168.1.1", "100.70.0.1", "8.0.0.1"])[1], "Your ISP is sharing one public address (carrier NAT)")
        self.assertEqual(self.outcome(["192.168.1.1", "192.168.100.1"], "192.168.100.2"), ("problem", "Two devices are doing NAT"))
        self.assertEqual(self.outcome(["192.168.1.1", "10.20.0.1", "8.0.0.1"])[0], "check")
        # A private hop at the ISP is fine when the router itself holds the public address
        self.assertEqual(self.outcome(["192.168.1.1", "10.20.0.1"], "23.45.67.50"), ("ok", "No double NAT"))
        self.assertEqual(self.outcome(["192.168.1.1", "", "8.0.0.1"])[0], "ok")


class Ipv6(unittest.TestCase):
    def test_half_working_and_none(self):
        run = make_run(v6=["2607:f8b0:1::5"], v6_routers=["fe80::1", "fe80::2"])
        with mock.patch.object(hc.socket, "getaddrinfo", side_effect=OSError):
            hc.check_ipv6(run)
        self.assertEqual(titles(run, "problem"), ["IPv6 is half working"])
        self.assertEqual(titles(run, "check"), ["More than one IPv6 router is advertising"])
        run = make_run(v6=["fd00::5"])                       # unique-local only
        hc.check_ipv6(run)
        self.assertEqual(titles(run), ["No public IPv6 on this computer"])


class Wifi(unittest.TestCase):
    SCAN = ("yes:Home\\: Upstairs:3:2422 MHz:38:WPA1 WPA2:pair_tkip pair_ccmp group_tkip psk:pair_ccmp group_tkip psk\n"
            "no:Home\\: Upstairs:44:5220 MHz:80:WPA2::pair_ccmp group_ccmp psk\n"
            "no:Cafe:6:2437 MHz:90:::\n"
            "no:Tidy:149:5745 MHz:70:WPA3::pair_ccmp group_ccmp sae\n")

    def scan(self, *argv):
        run = make_run(argv, wireless=True)
        with mock.patch.multiple(hc, run_cmd=lambda *a, **k: self.SCAN, LINUX=True):
            hc.check_wifi(run)
        return run

    def test_connected_network(self):
        found = titles(self.scan())
        for want in ("Home: Upstairs still allows old WPA or TKIP", "Radios named Home: Upstairs use different security",
                     "Weak signal here (38%)", "Home: Upstairs is on 2.4 GHz channel 3"):
            self.assertIn(want, found)
        self.assertNotIn("Cafe has no password", found)      # not ours

    def test_named_networks(self):
        self.assertIn("Cafe has no password", titles(self.scan("--ssid", "Cafe")))
        self.assertIn("Tidy looks fine", titles(self.scan("--ssid", "Tidy"), "ok"))


class Parsing(unittest.TestCase):
    def test_dns_reply_with_compressed_names(self):
        question = b"\x07example\x03com\0" + struct.pack(">HH", 1, 1)
        cname = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 6) + b"\x03www\xc0\x0c"
        a = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
        ptr = b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, 6) + b"\x03nas\xc0\x14"
        reply = b"\0\1\x81\x80" + struct.pack(">HHHH", 1, 3, 0, 0) + question + cname + a + ptr
        self.assertEqual(hc.dns_parse(reply), (0, ["93.184.216.34", "nas.com"]))

    def test_windows_text(self):
        trace = "\r\nTracing route to 1.1.1.1 over a maximum of 4 hops\r\n\r\n  1    <1 ms    <1 ms    <1 ms  192.168.1.1 \r\n  2     *        *        *     Request timed out.\r\n  3     9 ms     8 ms     9 ms  100.64.0.1 \r\n"
        echo = "Reply from 1.1.1.1: bytes=32 time=12ms TTL=57\r\nReply from 1.1.1.1: bytes=32 time<1ms TTL=57\r\n    Minimum = 0ms, Maximum = 12ms, Average = 6ms\r\n"
        with mock.patch.multiple(hc, WINDOWS=True, run_cmd=lambda *a, **k: trace):
            self.assertEqual(hc.first_hops("1.1.1.1"), ["192.168.1.1", "", "100.64.0.1"])
        with mock.patch.multiple(hc, WINDOWS=True, run_cmd=lambda *a, **k: echo):
            self.assertEqual(hc.ping("1.1.1.1", 2)[0], [12.0, 1.0])

    def test_windows_facts(self):
        reply = {"iface": "Ethernet", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.9", "prefix": 24, "gateway": "192.168.1.1", "speed": 1000, "duplex": "full",
                 "wireless": False, "vpn": False, "dns": ["192.168.1.1"], "defaults": ["Ethernet via 192.168.1.1"], "v6": [], "v6_routers": []}
        self.assertEqual({w for w in reply if f"{w}=" not in hc.WINDOWS_FACTS}, set())     # the PowerShell fills every field
        with mock.patch.object(hc, "run_cmd", return_value=json.dumps(reply)):
            self.assertEqual(str(hc.facts_windows().lan), "192.168.1.0/24")


class Lan(unittest.TestCase):
    def test_refuses_public_and_huge_networks(self):
        run = make_run(["--lan", "8.8.8.0/24", "--lan", "10.0.0.0/8"], ip="192.168.1.20")
        with mock.patch.object(hc, "find_devices", return_value={}) as scan:
            hc.check_lan(run)
        self.assertEqual([str(c.args[1]) for c in scan.call_args_list], ["192.168.1.0/24"])
        self.assertEqual(len(titles(run, "skipped")), 2)


    def test_reports_only_confirmed_services(self):
        run, up = make_run(), {("192.168.1.5", 2375), ("192.168.1.5", 1883), ("192.168.1.6", 23), ("192.168.1.1", 80)}
        found = {"192.168.1.1": {"a8:aa:aa:00:00:01"}, "192.168.1.5": {"a8:aa:aa:00:00:05"}, "192.168.1.6": {"da:aa:aa:00:00:06"}}
        findings = {**hc.SERVICE_FINDINGS, 2375: (lambda h: True, *hc.SERVICE_FINDINGS[2375][1:]), 1883: (lambda h: False, *hc.SERVICE_FINDINGS[1883][1:])}
        with mock.patch.multiple(hc, find_devices=lambda r, n: dict(found), tcp_open=lambda h, p, timeout=0: (h, p) in up, SERVICE_FINDINGS=findings,
                                 dns_ask=lambda *a, **k: (0, ["evil\x1b[31mname.lan"], 1.0)):
            hc.check_lan(run)
        self.assertEqual(titles(run, "problem"), ["Docker can be controlled by anyone on the LAN", "Telnet is on"])
        self.assertNotIn("MQTT accepts connections with no login", titles(run))
        self.assertEqual([d["name"] for d in run.devices], ["evil[31mname"] * 3)       # control characters removed
        self.assertEqual([d["random_mac"] for d in run.devices], [False, False, True])


class Changes(unittest.TestCase):
    def test_new_device_port_and_mapping(self):
        old = {"time": "2026-12-01T10:00:00-09:00", "network": {"lan": "192.168.1.0/24"}, "mappings": [],
               "devices": [{"ip": "192.168.1.5", "mac": "aa:aa:aa:00:00:05", "name": "nas", "ports": [445], "random_mac": False}]}
        run = make_run()
        run.devices = [{"ip": "192.168.1.6", "mac": "aa:aa:aa:00:00:05", "name": "nas", "ports": [445, 2375], "random_mac": False},
                       {"ip": "192.168.1.9", "mac": "da:aa:aa:00:00:09", "name": "", "ports": [], "random_mac": True}]
        run.mappings = [{"protocol": "TCP", "outside": "32400", "to": "192.168.1.6:32400", "name": "Plex"}]
        hc.compare(run, old)
        self.assertEqual(titles(run), ["1 new device since 2026-12-01", "nas opened something new since 2026-12-01", "New UPnP port since 2026-12-01"])


class BusyLine(unittest.TestCase):
    def test_lag_levels(self):
        for busy_ms, status in ((250, "problem"), (60, "check"), (5, "ok")):
            run, loading = make_run(["--bufferbloat"]), []

            class Reply:                                     # a slow download that adds lag while it runs
                left = 40
                def __enter__(self): loading.append(1); return self
                def __exit__(self, *a): loading.clear()
                def read(self, n=0):
                    hc.time.sleep(0.05); self.left -= 1
                    return b"x" * 100_000 if self.left > 0 else b""

            def connect(host, port, timeout):
                hc.time.sleep((busy_ms if loading else 1) / 1000)
                return True

            with mock.patch.object(hc, "tcp_open", connect), mock.patch.object(hc.urllib.request, "urlopen", lambda *a, **k: Reply()):
                hc.check_bufferbloat(run)
            self.assertEqual(run.findings[0]["status"], status, run.findings)


if __name__ == "__main__":
    unittest.main()
