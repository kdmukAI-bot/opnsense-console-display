#!/usr/bin/env python3
"""Run the real console_display.py against a pretend box and render its pages as PNGs.

The pretend box answers every command and file read the script makes with made-up output
for the README's example household, shaped like what FreeBSD and OPNsense print (the
formats were checked in their source, not on a box). It runs an hour of pretend time in a
few seconds, so the hour charts fill, then writes .cache/preview/page-N.png and prints
each page as plain text.

usage: python3 dev/preview.py    (needs Pillow, for the PNGs)

This tests the drawing and the parsers against output the same author wrote, so it
catches mistakes in the script but not wrong guesses about the box; on-box-checks.md
covers those.
"""

import contextlib
import datetime
import importlib.util
import json
import random
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True     # no __pycache__ beside the modules it loads
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT / ".cache" / "preview"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cd = load("console_display", ROOT / "console_display.py")

START = time.mktime((2026, 12, 3, 13, 5, 0, 0, 0, -1))
WAN_IP = "203.0.113.10"

# key, device, OPNsense description, VLAN, third address byte, Mb/s down, Mb/s up
NETS = [
    ("opt1", "vlan0.100", "HOME", 100, 100, 300.0, 36.0),
    ("opt2", "vlan0.110", "MEDIA", 110, 110, 42.0, 1.4),
    ("opt3", "vlan0.120", "WORK", 120, 120, 3.5, 3.0),
    ("opt4", "vlan0.200", "IOT", 200, 200, 1.2, 0.4),
    ("opt5", "vlan0.210", "LOCALONLY", 210, 210, 0.1, 12.0),
    ("opt6", "vlan0.230", "LAB", 230, 230, 6.0, 0.4),
    ("opt7", "vlan0.240", "GUEST", 240, 240, 4.0, 0.3),
    ("lan", "igc3", "MGMT", None, 1, 0.1, 0.02),
]
BY_KEY = dict((n[0], n) for n in NETS)

# name, network key, host number, share of the network's download and upload, and
# whether it talks to the camera recorder in lab instead of the internet.
DEVICES = [
    ("desktop", "opt1", 20, 0.85, 0.5, False),
    ("laptop", "opt1", 21, 0.1, 0.4, False),
    ("phone", "opt1", 22, 0.05, 0.1, False),
    ("family-tv", "opt2", 20, 0.7, 0.4, False),
    ("game-console", "opt2", 21, 0.25, 0.5, False),
    ("bedroom-tv", "opt2", 22, 0.05, 0.1, False),
    ("work-laptop", "opt3", 20, 1, 1, False),
    ("thermostat", "opt4", 20, 0.1, 0.2, False),
    ("smart-plug", "opt4", 21, 0.5, 0.5, False),
    ("kitchen-smart-speaker", "opt4", 22, 0.4, 0.3, False),
    ("yard-cam", "opt5", 30, 0.6, 0.55, True),
    ("doorbell-cam", "opt5", 31, 0.4, 0.45, True),
    ("nas", "opt6", 20, 1, 1, False),
    ("guest-phone", "opt7", 50, 1, 1, False),
    ("switch", "lan", 2, 1, 1, False),
]
RECORDER = "10.0.230.21"

UUIDS = iter("%08x-0000-4000-8000-%012x" % (i, i) for i in range(1, 999))
PROBE_RULE = next(UUIDS)
KILL_HOME = next(UUIDS)
KILL_LAB = next(UUIDS)
# One scanner much busier than the rest, as happens.
SCANNERS = ["198.51.100.23", "203.0.113.200", "192.0.2.45", "198.51.100.77",
            "192.0.2.180", "198.51.100.140", "203.0.113.61", "192.0.2.7",
            "198.51.100.9", "203.0.113.122"]
SCANNER_WEIGHTS = [30, 8, 6, 5, 4, 4, 3, 2, 2, 1]
PORTS = [22, 22, 22, 3389, 3389, 23, 80, 445, 8080, 5900]


def ip(key, host):
    return f"10.0.{BY_KEY[key][4]}.{host}"


def mac(key, host):
    return "02:00:00:%02x:%02x:%02x" % (BY_KEY[key][3] or 1, BY_KEY[key][4], host)


def rule(interface, action, description, sequence, destination="any", gateway="",
         log="0", uuid=None, port=""):
    return {"@attributes": {"uuid": uuid or next(UUIDS)}, "enabled": "1",
            "sequence": str(sequence), "action": action, "interface": interface,
            "destination_net": destination, "destination_port": port, "gateway": gateway,
            "log": log, "description": description}


DHCP = "the firewall's DHCP, DNS, and time"
RULES = [
    rule("wan", "block", "probes from the internet | logged", 1, log="1", uuid=PROBE_RULE),
    rule("opt1", "pass", "the internet, through the VPN", 10, gateway="WG_US_GW"),
    rule("opt1", "block", "kill switch", 11, uuid=KILL_HOME),
    rule("opt1", "pass", "every other network", 12, destination="internal"),
    rule("opt1", "pass", "the firewall's admin pages", 13, destination="(self)"),
    rule("opt2", "pass", DHCP + " | DNS", 20, destination="(self)"),
    rule("opt2", "pass", DHCP + " | NTP", 21, destination="(self)"),
    rule("opt2", "pass", "the media server in lab, one port", 22, destination="nas"),
    rule("opt2", "block", "the other networks", 23, destination="internal", log="1"),
    rule("opt2", "block", "DNS servers on the internet", 24, log="1", port="53"),
    rule("opt2", "pass", "the internet, direct", 25),
    rule("opt3", "pass", DHCP, 30, destination="(self)"),
    rule("opt3", "block", "the other networks", 31, destination="internal", log="1"),
    rule("opt3", "pass", "the internet, direct", 32),
    rule("opt4", "pass", DHCP, 40, destination="(self)"),
    rule("opt4", "block", "the other networks", 41, destination="internal", log="1"),
    rule("opt4", "pass", "the internet, direct", 42),
    rule("opt5", "pass", "the camera recorder in lab, one port", 50, destination="nvr"),
    rule("opt5", "pass", DHCP, 51, destination="(self)"),
    rule("opt5", "block", "the internet", 52, log="1"),
    rule("opt6", "pass", "the internet, through the VPN abroad", 60,
         gateway="WG_ABROAD_GW"),
    rule("opt6", "block", "kill switch", 61, uuid=KILL_LAB),
    rule("opt6", "pass", DHCP, 62, destination="(self)"),
    rule("opt6", "block", "the other networks", 63, destination="internal"),
    rule("opt7", "pass", DHCP, 70, destination="(self)"),
    rule("opt7", "block", "the firewall's other services", 71, destination="(self)",
         log="1"),
    rule("opt7", "block", "the other networks", 72, destination="internal", log="1"),
    rule("opt7", "pass", "the internet, direct", 73),
    rule("lan", "block", "the internet", 80),
    rule("lan", "block", "the other networks", 81, destination="internal"),
]

SETTINGS = """
[display]
link_down = 1000
link_up = 1000

[rules]
probes = %s
kill_switches =
    %s
    %s

[network home]
color = blue
note = the family's own trusted devices
can_reach =
    + the internet, through the VPN
    + every other network
    + the firewall's admin pages
reached_from =
    - the other networks
[network media]
color = pink
note = entertainment, kept away from the computers
can_reach =
    + the internet, direct
    - DNS servers on the internet
    - the other networks
    + the firewall's DHCP, DNS, and time
reached_from =
    + home
[network work]
color = cyan
note = work devices, kept apart from the family's
can_reach =
    + the internet, direct
    - the other networks
    + the firewall's DHCP, DNS, and time
reached_from =
    + home
[network iot]
color = green
note = smart-home gadgets that only need the internet
can_reach =
    + the internet, direct
    - the other networks
    + the firewall's DHCP, DNS, and time
reached_from =
    + home
[network LOCALONLY]
name = local-only
color = yellow
note = devices that must never reach the internet
can_reach =
    - the internet
    - the other networks
    + the firewall's DHCP, DNS, and time
reached_from =
    + home
[network lab]
color = teal
note = home servers: storage, media, and camera recordings
can_reach =
    + the internet, through the VPN abroad
    - the other networks
    + the firewall's DHCP, DNS, and time
reached_from =
    + home
[network guest]
color = purple
note = visitors' devices
can_reach =
    + the internet, direct
    - the other networks
    + the firewall's DHCP, DNS, and time
    - the firewall's admin pages
reached_from =
    + home
[network mgmt]
color = gray
note = managing the firewall and switches
can_reach =
    - the internet
    - the other networks
reached_from =
    + home

[tunnel WG_US]
name = VPN US
[tunnel WG_ABROAD]
name = VPN abroad
""" % (PROBE_RULE, KILL_HOME, KILL_LAB)


class Clock:
    now = START


class FakeLog:
    """The firewall log: probes and stopped devices, a few lines a second."""

    def __init__(self, box):
        self.box = box

    # The house's devices stopped, one kind of try each: (chance a second, network key,
    # the logged rule's description, host, destination (or one for each port), port;
    # None for a ping).
    STOPPED = [
        (0.04, "opt5", "the internet", (30, 31, 32),
         dict([(443, "203.0.113.35"), (123, "198.51.100.123"), (53, "192.0.2.53")]),
         (443, 443, 123, 53)),
        (0.02, "opt4", "the other networks", (21,), ip("opt1", 20), (8009,)),
        (0.03, "opt2", "DNS servers on the internet", (20,), "192.0.2.53", (53,)),
        (0.01, "opt2", "the other networks", (21,), ip("opt1", 20), (445,)),
        (0.008, "opt7", "the firewall's other services", (50,), ip("opt7", 1), (443,)),
        (0.005, "opt7", "the other networks", (50,), ip("opt1", 22), (None,)),
        (0.006, "opt3", "the other networks", (20,), ip("opt1", 20), (3389,)),
    ]

    def read_lines(self):
        rng = self.box.rng
        lines = []
        for _ in range(rng.choice((1, 2, 3, 4))):
            port = rng.choice(PORTS)
            source = rng.choices(SCANNERS, SCANNER_WEIGHTS)[0]
            lines.append(self.line(PROBE_RULE, "igc0", "block", source, WAN_IP, port))
        # The last few minutes are scripted, so the live list shows each kind of try.
        scripted = [s for s in SCRIPT if START + 3600 - s[0] == Clock.now]
        if Clock.now <= START + 3600 - SCRIPT[0][0]:
            scripted = [(None, i, rng.choice(self.STOPPED[i][3]),
                         rng.choice(self.STOPPED[i][5]))
                        for i, s in enumerate(self.STOPPED) if rng.random() < s[0]]
        for _, i, host, port in scripted:
            _, key, description, _, dst, _ = self.STOPPED[i]
            label = next(r for r in RULES if r["interface"] == key and r["log"] == "1"
                         and r["description"] == description)["@attributes"]["uuid"]
            lines.append(self.line(label, BY_KEY[key][1], "block", ip(key, host),
                                   dst[port] if isinstance(dst, dict) else dst,
                                   port))
        return lines

    def line(self, label, iface, action, src, dst, port):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S-06:00", time.localtime(Clock.now))
        head = f"85,,,{label},{iface},match,{action},in,4,0x0,,64,12345,0,DF"
        if port is None:
            csv = f"{head},1,icmp,84,{src},{dst},request,4321,1"
        else:
            csv = (f"{head},6,tcp,60,{src},{dst},{self.box.rng.randint(1024, 65000)},"
                   f"{port},0,S,1234567,,64240,,mss;sackOK;TS;nop;wscale")
        return f"<134>1 {stamp} fw.example filterlog 4321 - [meta sequenceId=\"1\"] {csv}"


# (seconds before the hour is up, which of FakeLog.STOPPED, host, port), oldest first.
# Those after the hour (negative) appear in the mockups, which run on from there.
SCRIPT = [(190, 0, 30, 443), (170, 1, 21, 8009), (150, 2, 20, 53), (128, 6, 20, 3389),
          (105, 4, 50, 443), (80, 0, 31, 123), (60, 3, 21, 445), (40, 5, 50, None),
          (25, 0, 30, 53), (12, 0, 30, 53), (-56, 1, 21, 8009), (-61, 4, 50, 22)]


class FakeBox:
    def __init__(self):
        self.rng = random.Random(7)
        self.counters = dict()     # device -> [in, out]
        self.state_bytes = dict()  # state line -> [b0, b1]
        self.rule_packets = dict([(PROBE_RULE, 1000), (KILL_HOME, 0), (KILL_LAB, 0)])
        self.last = START
        self.queries = 100000.0

    # Counters move with time: each network at its rate, with some wobble.
    def advance(self):
        seconds = Clock.now - self.last
        self.last = Clock.now
        if seconds <= 0:
            return
        rng = self.rng
        wan_in = wan_out = 0
        for key, dev, _, _, _, down, up in NETS:
            burst = 3 if rng.random() < 0.05 else 1
            d = down * rng.uniform(0.6, 1.4) * burst * seconds * 1e6 / 8
            u = up * rng.uniform(0.7, 1.3) * seconds * 1e6 / 8
            c = self.counters.setdefault(dev, [0, 0])
            c[0] += u
            c[1] += d
            if key not in ("opt5", "lan"):
                wan_in += d * 1.03
                wan_out += u * 1.03
            for dname, dkey, host, sd, su, local in DEVICES:
                if dkey != key:
                    continue
                if local:
                    line = f"all tcp {RECORDER}:554 <- {ip(dkey, host)}:40000"
                else:
                    line = f"all tcp 93.184.216.{host}:443 <- {ip(dkey, host)}:51000"
                b = self.state_bytes.setdefault(line, [0, 0])
                b[0] += u * su
                b[1] += d * sd
        for dev, share in (("wg0", 0.8), ("wg1", 0.02)):
            c = self.counters.setdefault(dev, [0, 0])
            c[0] += wan_in * share
            c[1] += wan_out * share
        c = self.counters.setdefault("igc0", [0, 0])
        c[0] += wan_in
        c[1] += wan_out
        self.rule_packets[PROBE_RULE] += rng.randint(0, 4)
        self.queries += 41 * seconds

    def run(self, argv, ok_codes=(0,), stdin=None):
        self.advance()
        cmd = " ".join(argv)
        if cmd.startswith("netstat"):
            rows = []
            for dev, (b_in, b_out) in self.counters.items():
                rows.append({"name": dev, "network": "<Link#1>", "address": "",
                             "received-bytes": int(b_in), "sent-bytes": int(b_out)})
                rows.append({"name": dev, "network": "10.0.0.0/24", "address": "x",
                             "received-bytes": 5, "sent-bytes": 5})
            return json.dumps({"statistics": {"interface": rows}})
        if cmd.startswith("sysctl"):
            ticks = int((Clock.now - START) * 128)
            busy = int(ticks * 0.06)
            return "\n".join([
                "kern.cp_times: " + " ".join(f"{busy} 0 {busy} 0 {ticks - 2 * busy}"
                                             for _ in range(4)),
                "dev.cpu.0.temperature: 57.5C",
                "hw.physmem: 8341622784", "hw.pagesize: 4096",
                "vm.stats.vm.v_active_count: 200000", "vm.stats.vm.v_wire_count: 400000",
                "vm.stats.vm.v_laundry_count: 0",
                "kstat.zfs.misc.arcstats.size: 1100000000",
                "kern.boottime: { sec = %d, usec = 5 } Thu Nov 27 09:00:00 2026"
                % (START - 6 * 86400 - 15000),
            ])
        if cmd == "ifconfig":
            out = []
            out.append(f"igc0: flags=8863<UP> metric 0 mtu 1500\n\tdescription: WAN\n"
                       f"\tinet {WAN_IP} netmask 0xffffff00 broadcast 203.0.113.255\n"
                       f"\tstatus: active")
            for key, dev, descr, vlan, third, _, _ in NETS:
                text = f"{dev}: flags=8843<UP> metric 0 mtu 1500\n\tdescription: {descr}\n"
                text += f"\tinet 10.0.{third}.1 netmask 0xffffff00 broadcast x\n"
                if vlan:
                    text += (f"\tvlan: {vlan} vlanproto: 802.1q vlanpcp: 0 parent "
                             "interface: igc2\n")
                out.append(text + "\tstatus: active")
            out.append("wg0: flags=80c1<UP> metric 0 mtu 1420\n\tinet 10.64.0.2/32\n")
            out.append("wg1: flags=80c1<UP> metric 0 mtu 1420\n\tinet 10.65.0.2/32\n")
            return "\n".join(out) + "\n"
        if cmd.startswith("pluginctl -g interfaces"):
            interfaces = {"wan": {"if": "igc0", "descr": "WAN", "enable": "1",
                                  "ipaddr": "dhcp"}}
            for key, dev, descr, _, _, _, _ in NETS:
                interfaces[key] = {"if": dev, "descr": descr, "enable": "1"}
            interfaces["opt8"] = {"if": "wg0", "descr": "WG_US", "enable": "1"}
            interfaces["opt9"] = {"if": "wg1", "descr": "WG_ABROAD", "enable": "1"}
            return json.dumps(interfaces)
        if cmd.startswith("pluginctl -g OPNsense.Firewall"):
            return json.dumps(RULES)
        if cmd.startswith("pluginctl -g OPNsense.Gateways"):
            return json.dumps([{"name": "WAN_GW", "interface": "wan"},
                               {"name": "WG_US_GW", "interface": "opt8"},
                               {"name": "WG_ABROAD_GW", "interface": "opt9"}])
        if cmd.startswith("pluginctl -g ifgroups"):
            return ""       # no interface groups
        if cmd.startswith("pluginctl -g dnsmasq"):
            ranges = [{"interface": key, "start_addr": f"10.0.{third}.50",
                       "end_addr": f"10.0.{third}.250"} for key, _, _, _, third, _, _
                      in NETS]
            # The kitchen speaker's lease carries no name, so its reservation names it.
            reserved = DEVICES[::2] + [d for d in DEVICES
                                       if d[0] == "kitchen-smart-speaker"]
            hosts = [{"host": d[0], "ip": ip(d[1], d[2]), "hwaddr": mac(d[1], d[2])}
                     for d in reserved]
            return json.dumps({"dhcp_ranges": ranges, "hosts": hosts})
        if cmd == "pfctl -si":
            # Each connection takes two entries, in and out.
            return ("State Table                          Total             Rate\n"
                    f"  current entries                  {2 * len(self.state_bytes):>9}\n")
        if cmd == "pfctl -vss":
            out = []
            for line, (b0, b1) in self.state_bytes.items():
                out.append(f"{line}       ESTABLISHED:ESTABLISHED")
                out.append("   [1 + 2] wscale 7  [3 + 4] wscale 7")
                out.append(f"   age 00:10:00, expires in 23:59:59, 10:12 pkts, "
                           f"{int(b0)}:{int(b1)} bytes, rule 12")
                # The same connection leaving through WAN, which must not count twice.
                src = line.split(" <- ")[1]
                out.append(f"all tcp {WAN_IP}:1234 ({src}) -> 93.184.216.1:443       "
                           "ESTABLISHED:ESTABLISHED")
                out.append(f"   age 00:10:00, expires in 23:59:59, 10:12 pkts, "
                           f"{int(b0)}:{int(b1)} bytes, rule 3")
            return "\n".join(out) + "\n"
        if cmd == "pfctl -vsr":
            out = []
            for i, (label, packets) in enumerate(self.rule_packets.items()):
                out.append(f'@{i} block drop in log quick on igc0 all label "{label}"')
                out.append(f"  [ Evaluations: 99  Packets: {packets}  Bytes: 0  "
                           "States: 0     ]")
            return "\n".join(out) + "\n"
        if cmd == "pfctl -sm":
            return "states        hard limit   812000\nsrc-nodes     hard limit   812000\n"
        if cmd == "arp -an":
            out = [f"? ({WAN_IP}) at 02:aa:00:00:00:01 on igc0 permanent [ethernet]"]
            for d in DEVICES:
                dev = BY_KEY[d[1]][1]
                out.append(f"? ({ip(d[1], d[2])}) at {mac(d[1], d[2])} on {dev} expires "
                           "in 1100 seconds [vlan]")
            for host in range(60, 72):
                out.append(f"? ({ip('opt1', host)}) at {mac('opt1', host)} on vlan0.100 "
                           "expires in 900 seconds [vlan]")
            return "\n".join(out) + "\n"
        if cmd.startswith("wg show"):
            return (f"wg0\tpubkeyUS=\t{int(Clock.now) - 41}\n"
                    f"wg1\tpubkeyAB=\t{int(Clock.now) - 97}\n")
        if cmd.startswith("unbound-control"):
            return (f"total.num.queries={self.queries:.0f}\n"
                    f"total.num.cachehits={self.queries * 0.78:.0f}\n")
        if cmd.startswith("zpool"):
            return "128000000000\t9000000000\n"
        if cmd.startswith("nvmecontrol"):
            return ("SMART/Health Information Log\n Temperature:   0\n"
                    "Temperature:                    314 K, 40.85 C, 105.53 F\n"
                    "Percentage used:                3\n")
        raise cd.SourceError(f"the pretend box doesn't know {cmd!r}")

    def read(self, path, tail=None, head=None, root_only=False):
        if path == cd.DNSMASQ_LEASES:
            lines = []
            for d in DEVICES:
                name = "*" if d[0] == "kitchen-smart-speaker" else d[0]
                lines.append(f"{int(Clock.now) + 3600} {mac(d[1], d[2])} {ip(d[1], d[2])}"
                             f" {name} 01:{mac(d[1], d[2])}")
            if Clock.now > START + 1200:
                lines.append(f"{int(Clock.now) + 3600} 02:7a:c1:00:00:09 "
                             f"{ip('opt7', 77)} visitor-tablet *")
            return "\n".join(lines) + "\n"
        if path == cd.VERSION_FILE:
            return json.dumps({"product_version": "26.7.10"})
        if path == cd.FIRMWARE_STATUS:
            return json.dumps({"connection": "ok", "repository": "ok",
                               "upgrade_packages": [], "upgrade_major_version": ""})
        if path.startswith(cd.AUDIT_LOG_DIR):
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S-06:00",
                                  time.localtime(START - 1500))
            return (f"<38>1 {stamp} fw.example audit 1 - [meta sequenceId=\"9\"] "
                    "/index.php: Successful login for user 'root' from: 10.0.1.20 "
                    "(using /index.php)\n")
        raise FileNotFoundError(path)

    def exists(self, path):
        return path in (cd.DNSMASQ_LEASES, "/var/run/dpinger_WAN_GW.sock")

    def mtime(self, path):
        if path == cd.FIRMWARE_STATUS:
            return START - 7200
        if path.startswith(cd.CONFIG_BACKUP_DIR):
            return START - 780
        return None

    def glob(self, pattern):
        if pattern == cd.DPINGER_SOCKETS:
            return ["/var/run/dpinger_WAN_GW.sock"]
        if pattern.startswith(cd.CONFIG_BACKUP_DIR):
            return [cd.CONFIG_BACKUP_DIR + "/config-1764790000.xml"]
        if pattern.startswith(cd.AUDIT_LOG_DIR):
            return [cd.AUDIT_LOG_DIR + "/audit_20261203.log"]
        return []

    def unix_read(self, path):
        if path == "/var/run/dpinger_WAN_GW.sock":
            return f"WAN_GW {4400 + self.rng.randint(0, 900)} 300 0\n"
        raise FileNotFoundError(path)

    def open_log(self, path):
        return FakeLog(self)


def morning(live, rng):
    """The day before the hour that runs, in today's counts: quieter overnight, busier
    by day, shared out the way the hour shares them.
    """
    for h in range(time.localtime(START).tm_hour):
        busy = 0.6 + 0.4 * (7 <= h <= 22)
        live.probe_hours[h] = int(rng.uniform(6000, 9500) * busy)
        live.stopped_hours[h] = int(rng.uniform(260, 520) * busy)
    probes, stopped = sum(live.probe_hours), sum(live.stopped_hours)
    live.probes_today, live.stopped_today = probes, stopped
    for source, weight in zip(SCANNERS, SCANNER_WEIGHTS):
        live.probe_sources[source] = probes * weight // sum(SCANNER_WEIGHTS)
    for port in PORTS:
        live.probe_ports[cd.PORT_NAMES[port]] += probes // len(PORTS)
    chances = sum(s[0] for s in FakeLog.STOPPED)
    for chance, key, _, hosts, _, _ in FakeLog.STOPPED:
        for host in hosts:
            name = live.name_of(ip(key, host))
            live.stopped_by_device[(name, key)] += int(stopped * chance / chances
                                                       / len(hosts))
    # The kitchen speaker uploaded all night and is quiet now: page 1's totals for the
    # day catch it, where a list of the busiest devices right now would miss it.
    speaker = live.devices[mac("opt4", 22)] = cd.Device(live.name_of(ip("opt4", 22)),
                                                        "opt4")
    speaker.up, speaker.down = 4.2e9, 0.3e9
    live.net_internet["opt4"] = [speaker.down, speaker.up]     # page 1's split by network


@contextlib.contextmanager
def pretend_clock():
    """The script times rates and schedules on the monotonic clock and shows the wall
    clock; while this lasts, the pretend box's clock stands in for both.
    """
    real_time, real_monotonic = time.time, time.monotonic
    time.time = time.monotonic = lambda: Clock.now
    try:
        yield
    finally:
        time.time, time.monotonic = real_time, real_monotonic


def step(live, seconds=1):
    Clock.now += seconds
    live.tick(Clock.now)
    live.run_due_jobs()


def warm_up():
    """The pretend box's display after an hour of running, a kill switch on lab having
    just fired. Run it inside pretend_clock().
    """
    Clock.now = START
    settings_path = OUT / "settings.conf"
    OUT.mkdir(parents=True, exist_ok=True)
    settings_path.write_text(SETTINGS)
    box = FakeBox()
    live = cd.Live(box, cd.Settings.load(str(settings_path)), log_failures=False)
    live.run_due_jobs()
    morning(live, box.rng)
    for _ in range(3600):
        step(live)
    box.rule_packets[KILL_LAB] += 3
    step(live, 5)
    return live


# Page 4's states for the README: the warmed-up box as it is, then busier and hotter.
BOX_STATES = ["healthy", "busy", "critical", "just booted"]


def box_state(live, state):
    """Set the box's readings for one of BOX_STATES (healthy leaves them as they are)."""
    now = int(Clock.now)

    def load_by_age(load_at):
        # A fresh processor chart from a function of how many seconds ago.
        chart = cd.HourChart()
        for t in range(now - 3500, now + 1, 10):
            load = load_at(now - t)
            if load is not None:
                chart.add(load, t)
        return chart

    gib = 2 ** 30
    if state == "busy":
        live.temp = 76
        live.memory = (5.0 * gib, 8 * gib)
        live.disk = (70e9, 128e9)
        live.drive = (52, 60)
        live.state_count, live.state_limit, live.connections = 30000, 50000, 15000
        live.cpu_hour = load_by_age(lambda ago: 65 if 1500 < ago < 2400 else 15)
        live.firmware = ("3 updates", cd.YELLOW)
        live.settings_saved = now - 2 * 86400
        _, user, address = live.last_login
        live.last_login = (datetime.datetime.fromtimestamp(now - 2 * 86400 - 3600), user,
                           address)
    elif state == "critical":
        live.temp = 88
        live.memory = (7.4 * gib, 8 * gib)
        live.disk = (115e9, 128e9)
        live.drive = (68, 92)
        live.state_count, live.state_limit, live.connections = 90000, 100000, None
        live.cpu_hour = load_by_age(lambda ago: 95 if ago < 900 else
                                    60 if ago < 1500 else 20)
        live.firmware = ("check failed", cd.YELLOW)
        live.settings_saved = now - 11 * 86400
        live.last_login = (datetime.datetime.fromtimestamp(now - 600), "root",
                           "203.0.113.200")
    elif state == "just booted":
        live.boot_time = now - 300
        live.cpu_hour = load_by_age(lambda ago: 30 if ago < 300 else None)
        live.firmware = ("not checked", cd.GRAY)
        live.last_login = None


def main():
    with pretend_clock():
        live = warm_up()
        screens = [cd.draw_page(live, p, Clock.now, 12, p == 3, 0)
                   for p in range(cd.ROTATING)]
        screens.append(cd.draw_page(live, cd.ROTATING, Clock.now, 60, True, 3))
    if live.errors:
        for name, e in live.errors.items():
            print(f"source failed: {name}: {type(e).__name__}: {e}", file=sys.stderr)
    for warning in live.model.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    for i, s in enumerate(screens):
        print(s.ansi(color=False))
        print()
    # Between the header and the footer, nothing reaches the right margin.
    for i, s in enumerate(screens):
        for row in range(1, cd.ROWS - 1):
            if any(ch != " " or bg != cd.BG for ch, _, bg in s.cells[row][cd.RIGHT:]):
                print(f"page {i + 1}, row {row}: text in the right margin",
                      file=sys.stderr)
    try:
        mock = load("render_mockups", ROOT / "mockups" / "render_mockups.py")
    except ImportError as e:
        print(f"no PNGs: {e}", file=sys.stderr)
        return
    font = mock.load_font()
    for i, s in enumerate(screens):
        mock.render(s.cells, font).save(OUT / f"page-{i + 1}.png")
    print(f"wrote {OUT}/page-1.png to page-{len(screens)}.png")


if __name__ == "__main__":
    main()
