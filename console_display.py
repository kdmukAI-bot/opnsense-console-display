#!/usr/local/bin/python3
"""A live dashboard for an OPNsense firewall's HDMI console.

Draws four pages on the console's ninth screen (Alt+F9): traffic, firewall activity, the
box's health, and how each network is set up. It reads what the box already records and
changes nothing in OPNsense. See README.md for the design and on-box-checks.md for how to
try it on a box.

Modes:
  console_display.py                     run the display (what the start script does)
  console_display.py --check             try every source once and report what it found
  console_display.py --print N [--plain] draw page N (1 to 5) once on this terminal
  console_display.py --check-settings F  check a settings file and exit (runs anywhere)

Python 3.8 or later, standard library only. Run it as root: the firewall's tables and the
console need it.

What it keeps: the screen shows live detail, down to device names, but nothing it stores
records what a device did. On disk it keeps only the hardware (MAC) addresses of devices
already seen, with no times. Today's totals, the hour charts, and the feeds live in
memory only. If a source fails, it writes one line to the system log naming the source,
with no device, address, or destination.
"""

import argparse
import collections
import configparser
import datetime
import glob
import ipaddress
import json
import math
import os
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import syslog
import termios
import threading
import time
import traceback

SHARE_DIR = "/usr/local/share/console-display"
FONT_FILE = SHARE_DIR + "/terminus-12x24b.fnt"
SETTINGS_FILE = "/usr/local/etc/console-display.conf"
STATE_DIR = "/var/db/console-display"
KNOWN_DEVICES_FILE = STATE_DIR + "/known-devices.txt"
SWITCHED_FLAG = "/var/run/console-display.switched"
TTY = "/dev/ttyv8"
VT_NUMBER = 9

FILTER_LOG = "/var/log/filter/latest.log"
AUDIT_LOG_DIR = "/var/log/audit"
DNSMASQ_LEASES = "/var/db/dnsmasq.leases"
KEA_LEASES = "/var/db/kea/kea-leases4.csv"
FIRMWARE_STATUS = "/tmp/pkg_upgrade.json"
VERSION_FILE = "/usr/local/opnsense/version/core"
CONFIG_BACKUP_DIR = "/conf/backup"
UNBOUND_CONF = "/var/unbound/unbound.conf"
DPINGER_SOCKETS = "/var/run/dpinger_*.sock"
PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"

COLS, ROWS = 85, 25
RIGHT = COLS - 2          # pages stop short of this column: a margin like the left's
ROTATE_SECONDS = 20       # pages 1 to 4 each show this long
HOLD_SECONDS = 60         # after an arrow key, the page holds this long
POINTER_SECONDS = 60      # how often the console's mouse pointer is hidden again
DEVICE_COLUMNS = 3        # the networks page's list of the devices on a network
ACCESS_LINES = 8          # the most lines the networks page shows of what one can reach
ACCESS_GAP = 4            # spaces between the networks page's two access lists
MAX_NETWORKS = 8          # the room the pages have for networks
BUILT_IN_GROUPS = ("openvpn", "enc0", "wireguard")    # groups OPNsense always has
COMMAND_TIMEOUT = 15

# Limits on what a device or a stray file can make the script hold or read. A house
# never comes near them; they keep a misbehaving device from growing memory or work.
READ_LIMIT = 4 * 2**20        # bytes of a file read at once
LEASE_TAIL = 2**20            # bytes read from the end of Kea's lease file
STATE_SAMPLE_LIMIT = 50000    # above this many table entries, device traffic pauses
MAX_DEVICES = 2000            # devices with traffic today (page 1)
MAX_STOPPED = 1000            # devices ranked on page 3; past this, "other devices"
MAX_SOURCES = 1000            # probe sources ranked on page 2; past this, "others"
MAX_KNOWN_DEVICES = 10000     # MAC addresses on the known-device list
OTHER_DEVICES = "other devices"     # page 3's name for devices it doesn't list one by one
OTHER_SOURCES = "others"            # page 2's name for sources past MAX_SOURCES
EVERYONE = "everyone nearby"        # page 3's name for a broadcast or group address

# The console's 16 colors are set at boot with kern.vt.color.N.rgb (see README.md); here
# they are only slot numbers. Slot N is SGR color N, in the ANSI order vt(4) uses.
(BG, DRED, DGREEN, ORANGE, NAVY, PURPLE, TEAL, GRAY,
 TRACK, RED, GREEN, YELLOW, BLUE, PINK, CYAN, WHITE) = range(16)
COLOR_NAMES = dict([
    ("orange", ORANGE), ("purple", PURPLE), ("teal", TEAL), ("gray", GRAY),
    ("grey", GRAY), ("red", RED), ("green", GREEN), ("yellow", YELLOW), ("blue", BLUE),
    ("pink", PINK), ("cyan", CYAN), ("white", WHITE),
])

EIGHTHS_H = " ▏▎▍▌▋▊▉█"     # left-aligned partial blocks, 0 to 8 eighths
EIGHTHS_V = " ▁▂▃▄▅▆▇█"     # bottom-aligned partial blocks, 0 to 8 eighths

# Interfaces that are never a network of the house's own.
NOT_NETWORKS = ("wg", "lo", "ovpn", "tun", "tap", "enc", "pflog", "pfsync", "gif", "gre",
                "ipsec", "tailscale")

# Plain names for the ports internet scanners try, for the inbound page. Ports with the
# same name are counted together.
PORT_NAMES = dict([
    (22, "remote login"), (2222, "remote login"), (23, "old remote login"),
    (2323, "old remote login"), (3389, "remote desktop"), (5900, "screen sharing"),
    (80, "web admin"), (81, "web admin"), (443, "web admin"), (8080, "web admin"),
    (8443, "web admin"), (8888, "web admin"), (445, "file sharing"),
    (139, "file sharing"), (21, "file transfer"), (25, "mail"), (587, "mail"),
    (3306, "database"), (1433, "database"), (5432, "database"), (6379, "database"),
    (27017, "database"), (9200, "database"), (5060, "phone (SIP)"),
    (7547, "ISP router admin"), (8291, "router admin"), (5555, "Android debug"),
    (1723, "old VPN"), (3128, "web proxy"), (1080, "proxy"), (9100, "printer"),
])

# What the house's own devices were after when they were stopped, by port. The same port
# can mean something else here: 443 from the internet is a try at a web admin page, but
# from a device it is just the web, unless it was aimed at the firewall.
DEVICE_PORT_NAMES = dict([
    (53, "DNS"), (853, "private DNS"), (80, "web"), (443, "web"), (8080, "web"),
    (123, "time"), (22, "remote login"), (23, "old remote login"),
    (3389, "remote desktop"), (5900, "screen sharing"), (445, "file sharing"),
    (139, "file sharing"), (548, "file sharing"), (2049, "file sharing"),
    (8008, "casting"), (8009, "casting"), (554, "video stream"),
    (1900, "device discovery"), (5353, "device discovery"), (25, "mail"),
    (587, "mail"), (631, "printer"), (9100, "printer"), (1883, "smart home"),
    (8883, "smart home"), (500, "VPN"), (4500, "VPN"), (1194, "VPN"), (51820, "VPN"),
])
FIREWALL_PORT_NAMES = dict([(80, "admin pages"), (443, "admin pages")])

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


# ---------------------------------------------------------------------------------------
# Settings

class SettingsError(Exception):
    pass


class NetworkSetting:
    def __init__(self, match, name, color, note, hide, can_reach=(), reached_from=()):
        self.match = match      # an OPNsense interface description or internal name
        self.name = name        # what the pages call it
        self.color = color
        self.note = note
        self.hide = hide
        self.can_reach = list(can_reach)        # (allowed, words), for page 5
        self.reached_from = list(reached_from)


class Settings:
    """What the box can't tell the display. See console-display.conf.example."""

    def __init__(self):
        self.link_down = 1000.0     # Mb/s, for the scales
        self.link_up = 1000.0
        self.drive = "nvme0"
        self.wan_gateway = None
        self.probe_rule = None
        self.kill_switches = []
        self.networks = []          # NetworkSetting, in the order the pages show them
        self.tunnels = dict()       # device or description, lowercased -> display name

    @classmethod
    def load(cls, path):
        settings = cls()
        if not os.path.exists(path):
            return settings
        parser = configparser.ConfigParser(interpolation=None, empty_lines_in_values=False)
        parser.optionxform = str.lower
        try:
            with open(path, encoding="utf-8") as f:
                parser.read_file(f)
        except (configparser.Error, UnicodeDecodeError) as e:
            raise SettingsError(f"{path}: {e}")
        allowed = dict([
            ("display", ("link_down", "link_up", "drive", "wan_gateway")),
            ("rules", ("probes", "kill_switches")),
            ("network", ("name", "color", "note", "hide", "can_reach", "reached_from")),
            ("tunnel", ("name",)),
        ])
        for section in parser.sections():
            kind, _, name = section.partition(" ")
            name = name.strip()
            if kind not in allowed or (kind in ("network", "tunnel")) != bool(name):
                raise SettingsError(f"unknown section [{section}]")
            values = parser[section]
            for key in values:
                if key not in allowed[kind]:
                    raise SettingsError(f"[{section}]: unknown setting {key!r}")
            if kind == "display":
                settings.link_down = _positive(values, "link_down", settings.link_down)
                settings.link_up = _positive(values, "link_up", settings.link_up)
                settings.drive = values.get("drive", settings.drive).strip()
                settings.wan_gateway = values.get("wan_gateway", "").strip() or None
            elif kind == "rules":
                probe = values.get("probes", "").strip().lower()
                if probe and not UUID_RE.match(probe):
                    raise SettingsError(f"[rules] probes: {probe!r} is not a rule UUID")
                settings.probe_rule = probe or None
                for uuid in values.get("kill_switches", "").split():
                    uuid = uuid.lower()
                    if not UUID_RE.match(uuid):
                        raise SettingsError(f"[rules] kill_switches: {uuid!r} is not a "
                                            "rule UUID")
                    settings.kill_switches.append(uuid)
            elif kind == "network":
                color_text = values.get("color", "gray").strip().lower()
                if color_text in COLOR_NAMES:
                    color = COLOR_NAMES[color_text]
                elif color_text.isdigit() and 1 <= int(color_text) <= 15:
                    color = int(color_text)
                else:
                    raise SettingsError(f"[{section}] color: {color_text!r} is not one of "
                                        + ", ".join(sorted(COLOR_NAMES)))
                hide = values.get("hide", "no").strip().lower()
                if hide not in ("yes", "no"):
                    raise SettingsError(f"[{section}] hide: use yes or no")
                settings.networks.append(NetworkSetting(
                    name, values.get("name", "").strip() or name, color,
                    values.get("note", "").strip(), hide == "yes",
                    _access_lines(values, section, "can_reach"),
                    _access_lines(values, section, "reached_from")))
            elif kind == "tunnel":
                settings.tunnels[name.lower()] = values.get("name", name).strip() or name
        return settings


def _access_lines(values, section, key):
    """Page 5's lines on what a network can reach or is reached from: one per line, each
    starting with + (allowed) or - (not allowed).
    """
    lines = []
    for line in values.get(key, "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line[0] not in "+-" or not line[1:].strip():
            raise SettingsError(f"[{section}] {key}: {line!r} needs + or - and some words")
        lines.append((line[0] == "+", line[1:].strip()))
    return lines


def _positive(values, key, default):
    text = values.get(key)
    if text is None:
        return default
    try:
        number = float(text)
    except ValueError:
        number = 0
    if number < 1:
        raise SettingsError(f"[display] {key}: {text!r} is not a speed of 1 Mb/s or more")
    return number


# ---------------------------------------------------------------------------------------
# The box: every command run and file read goes through here, so a test can stand in
# for it.

class SourceError(Exception):
    pass


class Box:
    def run(self, argv, ok_codes=(0,), stdin=None):
        try:
            done = subprocess.run(argv, stdin=stdin, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=COMMAND_TIMEOUT,
                                  env=dict(PATH=PATH, LANG="C"))
        except FileNotFoundError:
            raise SourceError(f"{argv[0]} is missing")
        except subprocess.TimeoutExpired:
            raise SourceError(f"{argv[0]} took over {COMMAND_TIMEOUT} s")
        if done.returncode not in ok_codes:
            raise SourceError(f"{argv[0]} exited with {done.returncode}")
        return done.stdout.decode("utf-8", "replace")

    def read(self, path, tail=None, head=None, root_only=False):
        """A file's text: all of it (up to READ_LIMIT bytes), its first `head` bytes, or
        the whole lines in its last `tail` bytes. Only a regular file, and not through a
        link, so a file another account put in /tmp can't point the script at a device
        or a pipe that never ends; with root_only, it must also belong to root.
        """
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with open(fd, "rb") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise SourceError(f"{path} is not a regular file")
            if root_only and info.st_uid != 0:
                raise SourceError(f"{path} does not belong to root")
            if tail is not None:
                # From one byte early, so the first line can be told whole or cut.
                start = max(0, info.st_size - tail)
                f.seek(max(0, start - 1))
                data = f.read(tail + 1 if start else tail)
                if start:
                    data = data.partition(b"\n")[2]
            elif head is not None:
                data = f.read(head)
            else:
                data = f.read(READ_LIMIT + 1)
                if len(data) > READ_LIMIT:
                    raise SourceError(f"{path} is over {READ_LIMIT // 2**20} MB")
        return data.decode("utf-8", "replace")

    def mtime(self, path):
        try:
            return os.stat(path).st_mtime
        except OSError:
            return None

    def exists(self, path):
        return os.path.exists(path)

    def glob(self, pattern):
        return sorted(glob.glob(pattern))

    def unix_read(self, path):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(path)
            chunks = []
            while True:
                chunk = s.recv(1024)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", "replace")

    def open_log(self, path):
        return LogTail(path)


class LogTail:
    """New lines of a log that moves to a new file each day, as OPNsense's latest.log
    links do. Starts at the end: lines from before the display started aren't counted.
    """

    def __init__(self, path):
        self.path = path
        self.f = None
        self.rest = b""

    def _open(self, at_end):
        # Cleared first, so a failed open is tried again on the next read.
        self.f = None
        self.f = open(self.path, "rb")
        if at_end:
            self.f.seek(0, os.SEEK_END)
        self.rest = b""

    def read_lines(self):
        if self.f is None:
            self._open(at_end=True)
            return []
        data = self.f.read()
        try:
            moved = os.stat(self.path).st_ino != os.fstat(self.f.fileno()).st_ino
        except FileNotFoundError:
            moved = False
        if moved:
            self.f.close()
            self._open(at_end=False)
            data += b"\n" + self.f.read()
        lines = (self.rest + data).split(b"\n")
        self.rest = lines.pop()
        return [line.decode("utf-8", "replace") for line in lines if line]


# ---------------------------------------------------------------------------------------
# Parsers for what the box prints. Each takes text and returns plain data.

def parse_netstat(text):
    """`netstat -ibn --libxo json`: each interface's (bytes in, bytes out), from its link
    row (the other rows are per address).
    """
    found = dict()

    def walk(node):
        if isinstance(node, dict):
            if "received-bytes" in node and "name" in node:
                if str(node.get("network", "")).startswith("<Link"):
                    found[node["name"]] = (int(node["received-bytes"]),
                                           int(node["sent-bytes"]))
            else:
                for value in node.values():
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(json.loads(text))
    if not found:
        raise SourceError("no interface counters in netstat's output")
    return found


def parse_sysctl(text):
    """`sysctl -i name ...` lines of "name: value"."""
    values = dict()
    for line in text.splitlines():
        name, sep, value = line.partition(": ")
        if sep:
            values[name.strip()] = value.strip()
    return values


def parse_ifconfig(text):
    """`ifconfig`: per interface, its IPv4 networks, VLAN tag and parent, and link."""
    interfaces = dict()
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            name = line.split(":", 1)[0]
            current = interfaces[name] = dict(inet=[], vlan=None, parent=None,
                                              active=None, description="")
            continue
        if current is None:
            continue
        words = line.split()
        if not words:
            continue
        if words[0] == "inet" and len(words) >= 2 and "/" in words[1]:
            current["inet"].append(ipaddress.IPv4Interface(words[1]))
        elif words[0] == "inet" and "netmask" in words[2:-1]:
            # Also "inet A --> B netmask M", a point-to-point link's line.
            mask = words[words.index("netmask") + 1]
            prefix = (bin(int(mask, 16)).count("1") if mask.startswith("0x")
                      else ipaddress.IPv4Network("0.0.0.0/" + mask).prefixlen)
            current["inet"].append(ipaddress.IPv4Interface(f"{words[1]}/{prefix}"))
        elif words[0] == "vlan:" and len(words) >= 2:
            current["vlan"] = int(words[1])
            if "interface:" in words:
                current["parent"] = words[words.index("interface:") + 1]
        elif words[0] == "status:":
            current["active"] = words[1] == "active"
        elif words[0] == "description:":
            current["description"] = line.split(":", 1)[1].strip()
    return interfaces


ARP_RE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]{17}) on (\S+)(.*)")
KNOWN_MAC_RE = re.compile(r"[0-9a-f:-]{1,64}$")      # a line of the known-device list


def parse_arp(text):
    """`arp -an`: (address, MAC, interface) for each device the box has heard from, its
    own addresses left out.
    """
    entries = []
    for line in text.splitlines():
        m = ARP_RE.search(line)
        if m and "permanent" not in m.group(4):
            entries.append((m.group(1), m.group(2), m.group(3)))
    return entries


def parse_dnsmasq_leases(text):
    """/var/db/dnsmasq.leases: one IPv4 lease per line, "expiry MAC address name id"."""
    leases = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit() and ":" not in parts[2]:
            name = "" if parts[3] == "*" else parts[3]
            leases.append(dict(ip=parts[2], mac=parts[1].lower(), name=name,
                               expire=int(parts[0])))
    return leases


def parse_kea_leases(text):
    """Kea's lease file (CSV with a header); the last row for an address is current."""
    rows = text.splitlines()
    if not rows:
        return []
    header = rows[0].split(",")
    try:
        col = dict((name, header.index(name))
                   for name in ("address", "hwaddr", "expire", "hostname", "state"))
    except ValueError:
        raise SourceError("unexpected Kea lease file header")
    latest = dict()
    for row in rows[1:]:
        cells = row.split(",")
        if len(cells) < len(header):
            continue
        latest[cells[col["address"]]] = dict(
            ip=cells[col["address"]], mac=cells[col["hwaddr"]].lower(),
            name=cells[col["hostname"]].rstrip("."), expire=int(cells[col["expire"]] or 0),
            state=cells[col["state"]])
    return [lease for lease in latest.values() if lease.pop("state") == "0"]


PF_RULE_COUNTERS_RE = re.compile(r"Packets:\s*(\d+)")
PF_LABEL_RE = re.compile(r' label "([^"]+)"')


def parse_pf_rules(text):
    """`pfctl -vsr`: packets matched per rule label, summed over the pf rules that share
    one (an OPNsense rule can become several).
    """
    packets = collections.Counter()
    label = None
    for line in text.splitlines():
        if line.startswith("@") or (line and not line[0].isspace()):
            m = PF_LABEL_RE.search(line)
            label = m.group(1).lower() if m else None
        elif label is not None:
            m = PF_RULE_COUNTERS_RE.search(line)
            if m:
                packets[label] += int(m.group(1))
                label = None
    return packets


PF_BYTES_RE = re.compile(r"(\d+):(\d+) bytes")


def _host(token):
    """The address in a pfctl host token: "10.0.0.5:443" or "2001:db8::1[443]"."""
    if "[" in token:
        return token.split("[", 1)[0]
    if token.count(":") == 1:
        return token.split(":", 1)[0]
    return token


def parse_pf_states(text):
    """`pfctl -vss`: each connection the firewall is tracking. Inbound ones print as
    "destination <- source", outbound ones as "source -> destination"; an address in
    parentheses is the other side of a translation. Bytes are "from the side that started
    the connection:to it".
    Returns a list of (key, left, arrow, right, bytes_0, bytes_1).
    """
    states = []
    current = None
    for line in text.splitlines():
        if not line:
            continue
        if not line[0].isspace():
            words = line.split()
            arrow = "<-" if "<-" in words else "->" if "->" in words else None
            if arrow is None or len(words) < 5:
                current = None
                continue
            i = words.index(arrow)
            # The key leaves out the last word, the connection's progress.
            current = [" ".join(words[:-1]), _host(words[2]), arrow, _host(words[i + 1]),
                       0, 0]
            states.append(current)
        elif current is not None:
            m = PF_BYTES_RE.search(line)
            if m:
                current[4] = int(m.group(1))
                current[5] = int(m.group(2))
                current = None
    return states


def parse_state_count(text):
    """`pfctl -si`: the entries in the connection table now, or None if the line isn't
    there (then the script reads the whole table, as it would below the limit).
    """
    m = re.search(r"^\s*current entries\s+(\d+)", text, re.M)
    return int(m.group(1)) if m else None


def parse_wg_handshakes(text):
    """`wg show all latest-handshakes`: each tunnel's newest handshake (Unix time)."""
    latest = dict()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2].isdigit():
            latest[parts[0]] = max(latest.get(parts[0], 0), int(parts[2]))
    return latest


def parse_unbound(text):
    values = dict()
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep:
            try:
                values[name.strip()] = float(value)
            except ValueError:
                pass
    return values


def parse_nvme(text):
    """`nvmecontrol logpage -p 2`: (temperature in C, percentage of rated wear used)."""
    temp = re.search(r"^Temperature:\s+\d+ K,\s+([\d.]+) C", text, re.M)
    used = re.search(r"^Percentage used:\s+(\d+)", text, re.M)
    return (float(temp.group(1)) if temp else None,
            int(used.group(1)) if used else None)


def to_everyone(address, network):
    """Whether a packet was for every device nearby rather than one: a broadcast, or a
    group address such as device discovery uses. The network is the one the address
    falls in, if any.
    """
    ip = ipaddress.ip_address(address)
    return (ip.is_multicast or ip == ipaddress.ip_address("255.255.255.255")
            or (network is not None and ip == network.address.network.broadcast_address))


def parse_filter_line(line):
    """A firewall log line (OPNsense's filterlog CSV, after the syslog header):
    (rule label, action, interface, source, destination, protocol, destination port).
    """
    fields = line.rsplit(" ", 1)[-1].split(",")
    if len(fields) < 9 or fields[6] not in ("block", "pass", "reject", "match"):
        return None
    label, iface, action, version = fields[3].lower(), fields[4], fields[6], fields[8]
    try:
        if version == "4":
            proto, src, dst = fields[16], fields[18], fields[19]
            port = fields[21] if proto in ("tcp", "udp") and len(fields) > 21 else ""
        elif version == "6":
            proto, src, dst = fields[12], fields[15], fields[16]
            port = fields[18] if proto in ("tcp", "udp") and len(fields) > 18 else ""
        else:
            return None
    except IndexError:
        return None
    try:
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
    except ValueError:
        return None
    # Only ASCII digits: str.isdigit also takes digits such as "²", which int() refuses.
    if not (port.isascii() and port.isdigit() and len(port) <= 5):
        port = None
    return (label, action, iface, src, dst, proto, int(port) if port else None)


# OPNsense writes its local logs in the syslog protocol's format (RFC 5424; checked):
# "<priority>1", the time, host, program, process, message ID, the structured data ("-"
# or bracketed elements, whose quoted values can hold "]"), then the message.
SYSLOG_RE = re.compile(r'<\d{1,3}>1 (\S+) \S+ (\S+) \S+ \S+ '
                       r'(?:-|(?:\[(?:[^\]"]|"(?:[^"\\]|\\.)*")*\])+) ?(.*)')
LOG_TIME_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)")
# The web GUI's message starts with the page that logged it, "/index.php: ".
WEB_LOGIN_RE = re.compile(r"(?:\S+: )?Successful login for user '([^']+)' from:? (\S+)")
SSH_LOGIN_RE = re.compile(r"Accepted \S+ for (\S+) from (\S+) port")


def parse_last_login(text):
    """The newest login in an audit log: (time, user, from address), or None.

    A failed login puts the user name as typed into the log, so a name can be made to
    look like a login. Only a message that starts as a login counts, and only from the
    program that logs it: "audit" for the web GUI, sshd (or its sshd-session) for SSH.
    """
    found = None
    for line in text.splitlines():
        header = SYSLOG_RE.match(line)
        if not header:
            continue
        stamp, program, message = header.groups()
        if program == "audit":
            m = WEB_LOGIN_RE.match(message)
        elif program.startswith("sshd"):
            m = SSH_LOGIN_RE.match(message)
        else:
            continue
        t = LOG_TIME_RE.match(stamp)
        if not m or not t:
            continue
        when = datetime.datetime(*(int(v) for v in t.groups()))
        found = (when, m.group(1), m.group(2).rstrip(","))
    return found


# ---------------------------------------------------------------------------------------
# OPNsense's settings, read one part at a time with pluginctl (never config.xml itself).

def config_items(node):
    """A configuration list as a list of dicts, each with its "uuid" when it has one.
    pluginctl prints one item as a dict and several as a list.
    """
    if node is None or node == "":
        return []
    if isinstance(node, dict):
        if node and all(UUID_RE.match(str(k)) and isinstance(v, dict)
                        for k, v in node.items()):
            items = []
            for uuid, item in node.items():
                item = dict(item)
                item["uuid"] = uuid
                items.append(item)
            return items
        node = [node]
    items = []
    for item in node:
        if isinstance(item, dict):
            item = dict(item)
            attributes = item.get("@attributes")
            if isinstance(attributes, dict) and "uuid" in attributes:
                item["uuid"] = attributes["uuid"]
            items.append(item)
    return items


def text(value):
    """A configuration value as text: pluginctl prints an empty element as [] or {}."""
    return value.strip() if isinstance(value, str) else ""


def read_config(box):
    def get(path):
        out = box.run(["pluginctl", "-g", path]).strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except ValueError:
            return out

    interfaces = get("interfaces")
    if not isinstance(interfaces, dict):
        raise SourceError("pluginctl -g interfaces returned no interfaces")
    return dict(
        interfaces=interfaces,
        rules=config_items(get("OPNsense.Firewall.Filter.rules.rule")),
        gateways=config_items(get("OPNsense.Gateways.gateway_item")),
        groups=config_items(get("ifgroups.ifgroupentry")),
        dnsmasq=get("dnsmasq") or dict(),
    )


# ---------------------------------------------------------------------------------------
# What the box is set up as: networks, tunnels, and the rules the display follows.

class Network:
    def __init__(self, key, device, name):
        self.key = key              # OPNsense's internal name, such as opt2
        self.device = device        # such as vlan0.100
        self.name = name
        self.color = GRAY
        self.note = ""
        self.address = None         # the firewall's address on it (IPv4Interface)
        self.vlan = None
        self.parent = None
        self.dhcp = "off"
        self.reserved = 0
        self.internet = ("none", RED)
        self.tunnel = None
        self.can_reach = []         # (allowed, words), from the settings file
        self.reached_from = []


class Tunnel:
    def __init__(self, device, name):
        self.device = device
        self.name = name
        self.gateways = set()


class Model:
    """The box's setup, rebuilt from its settings every few minutes."""

    def __init__(self):
        self.networks = []          # the ones the pages show, in display order
        self.all_networks = []      # hidden ones too, for finding a device's network
        self.tunnels = []
        self.wan_device = None
        self.wan_gateway = None
        self.firewall_addresses = set()
        self.probe_rule = None      # its rule dict, if found
        self.probe_label = None
        self.kill_switches = dict()     # label -> network key (or None)
        self.logged_blocks = dict()     # label -> list of network keys
        self.counted_blocks = dict()    # label -> list of network keys
        self.dnsmasq_hosts = dict()     # reserved address -> name
        self.warnings = []

    @property
    def shown(self):
        return self.networks[:MAX_NETWORKS]

    def network_of(self, address):
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        for n in self.all_networks:
            if n.address is not None and ip in n.address.network:
                return n
        return None

    def on_internet(self, address):
        """Whether an address is out on the internet: not on one of the house's networks,
        not the firewall's own, and not a broadcast or group address, which stay nearby.
        """
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if address in self.firewall_addresses or self.network_of(address) is not None:
            return False
        return not (to_everyone(address, None) or ip.is_link_local or ip.is_loopback
                    or ip.is_unspecified)

    def by_key(self, key):
        for n in self.all_networks:
            if n.key == key:
                return n
        return None

    def by_device(self, device):
        for n in self.all_networks:
            if n.device == device:
                return n
        return None


def enabled(cfg):
    return text(cfg.get("enable")) not in ("", "0")


def build_model(settings, config, ifconfig):
    model = Model()
    interfaces = config["interfaces"]
    for info in ifconfig.values():
        for inet in info["inet"]:
            model.firewall_addresses.add(str(inet.ip))

    wan = interfaces.get("wan")
    if isinstance(wan, dict):
        model.wan_device = text(wan.get("if")) or None

    by_key = dict()
    for key, cfg in interfaces.items():
        if key == "wan" or not isinstance(cfg, dict) or not enabled(cfg):
            continue
        device = text(cfg.get("if"))
        if not device or device.startswith(NOT_NETWORKS):
            continue
        info = ifconfig.get(device)
        if not info or not info["inet"]:
            continue
        n = Network(key, device, text(cfg.get("descr")) or key.upper())
        n.address = info["inet"][0]
        n.vlan = info["vlan"]
        n.parent = info["parent"]
        by_key[key] = n

    # Display order: the settings file's, then the rest in OPNsense's order.
    ordered = []
    hidden = []
    for setting in settings.networks:
        for n in by_key.values():
            if n in ordered or n in hidden:
                continue
            if setting.match.lower() in (n.name.lower(), n.key):
                n.name = setting.name
                n.color = setting.color
                n.note = setting.note
                n.can_reach = setting.can_reach
                n.reached_from = setting.reached_from
                (hidden if setting.hide else ordered).append(n)
                break
        else:
            model.warnings.append(f"no network named {setting.match!r} in OPNsense")
    for key in sorted(by_key, key=_interface_order):
        n = by_key[key]
        if n not in ordered and n not in hidden:
            ordered.append(n)
    model.networks = ordered
    model.all_networks = ordered + hidden
    if len(ordered) > MAX_NETWORKS:
        model.warnings.append(f"{len(ordered)} networks; the pages show the first "
                              f"{MAX_NETWORKS}")

    # Tunnels: WireGuard interfaces, named by the settings, their OPNsense description,
    # or their device name.
    assigned = dict()
    for key, cfg in interfaces.items():
        if isinstance(cfg, dict) and text(cfg.get("if")).startswith("wg"):
            assigned[text(cfg.get("if"))] = (key, text(cfg.get("descr")))
    for device in sorted(d for d in ifconfig if d.startswith("wg")):
        key, descr = assigned.get(device, (None, ""))
        name = (settings.tunnels.get(device.lower())
                or settings.tunnels.get(descr.lower()) or descr or device)
        tunnel = Tunnel(device, name)
        tunnel.key = key
        model.tunnels.append(tunnel)
    tunnel_by_key = dict((t.key, t) for t in model.tunnels if t.key)

    # Gateways: which belong to a tunnel, and which one is the internet's (an enabled
    # IPv4 gateway on WAN: the default one, else the lowest priority number).
    gateway_tunnel = dict()
    wan_gateways = []
    for gw in config["gateways"]:
        name, key = text(gw.get("name")), text(gw.get("interface"))
        if key in tunnel_by_key:
            tunnel_by_key[key].gateways.add(name)
            gateway_tunnel[name] = tunnel_by_key[key]
        if (key == "wan" and name and text(gw.get("disabled")) != "1"
                and text(gw.get("ipprotocol")) != "inet6"):
            wan_gateways.append((text(gw.get("defaultgw")) != "1",
                                 _number(gw.get("priority")) or 255, len(wan_gateways),
                                 name))
    if wan_gateways:
        model.wan_gateway = min(wan_gateways)[3]
    if settings.wan_gateway:
        model.wan_gateway = settings.wan_gateway

    # Interface groups: their member networks, and where their rules come in the order.
    groups = dict()
    for name in BUILT_IN_GROUPS:
        groups[name] = ([], 10)
    for g in config.get("groups", []):
        name = text(g.get("ifname"))
        if name:
            members = [m.strip() for m in text(g.get("members")).split(",") if m.strip()]
            groups[name] = (members, _number(g.get("sequence")))

    # Rules, in the order the firewall checks them: floating rules first, then interface
    # groups', then single interfaces', each set by its sequence numbers.
    rules = [r for r in config["rules"] if text(r.get("enabled")) != "0"]
    rules.sort(key=lambda r: (_rule_priority(r, interfaces, groups),
                              _number(r.get("sequence"))))
    kill = set(settings.kill_switches)
    decided = set()     # networks whose internet route the rules have settled
    for rule in rules:
        uuid = text(rule.get("uuid")).lower()
        keys = [k.strip() for k in text(rule.get("interface")).split(",") if k.strip()]
        inverted = text(rule.get("interfacenot")) == "1"
        if uuid and uuid == settings.probe_rule:
            model.probe_rule = rule
            model.probe_label = uuid
        if uuid in kill:
            model.kill_switches[uuid] = keys[0] if keys and not inverted else None
            continue
        action = text(rule.get("action")) or "pass"
        inside = _rule_networks(keys, inverted, groups, by_key)
        if (action in ("block", "reject") and inside and uuid
                and uuid != settings.probe_rule):
            target = model.logged_blocks if text(rule.get("log")) == "1" else \
                model.counted_blocks
            target[uuid] = inside
        if text(rule.get("direction")) == "out":
            continue        # traffic toward the network, not where it goes
        for key in inside:
            n = by_key[key]
            if key not in decided and _covers_internet(rule, key, keys):
                decided.add(key)
                if action != "pass":
                    continue
                gateway = text(rule.get("gateway"))
                tunnel = gateway_tunnel.get(gateway)
                if tunnel is not None:
                    n.tunnel = tunnel
                    n.internet = (f"through {tunnel.name}", GREEN)
                elif gateway and gateway != model.wan_gateway:
                    n.internet = (f"through {gateway}", YELLOW)
                elif model.tunnels:
                    n.internet = ("direct, not through a VPN", YELLOW)
                else:
                    n.internet = ("direct", GREEN)
    for uuid in kill - set(model.kill_switches):
        model.warnings.append(f"kill-switch rule {uuid} not found among the rules")
    if settings.probe_rule and model.probe_rule is None:
        model.warnings.append("the probe rule named in the settings was not found")
    elif model.probe_rule is not None and text(model.probe_rule.get("log")) != "1":
        model.warnings.append("the probe rule does not log, so page 2 sees no probes")

    # DHCP (Dnsmasq): ranges and reservations per network.
    dnsmasq = config["dnsmasq"] if isinstance(config["dnsmasq"], dict) else dict()
    ranges = config_items(dnsmasq.get("dhcp_ranges"))
    hosts = config_items(dnsmasq.get("hosts"))
    for n in by_key.values():
        # A range with no interface set serves whichever network holds its addresses.
        mine = [r for r in ranges if text(r.get("start_addr")).count(".") == 3
                and (text(r.get("interface")) == n.key
                     or (not text(r.get("interface"))
                         and _in_network(text(r.get("start_addr")), n)))]
        if mine:
            first = mine[0]
            n.dhcp = (f".{text(first['start_addr']).rsplit('.', 1)[1]} to "
                      f".{text(first.get('end_addr')).rsplit('.', 1)[-1]}")
            if len(mine) > 1:
                n.dhcp += f" (+{len(mine) - 1})"
        n.reserved = sum(1 for h in hosts
                         if any(_in_network(ip, n) for ip in _addresses(h)))
    for h in hosts:
        for ip in _addresses(h):
            if text(h.get("host")):
                model.dnsmasq_hosts[ip] = text(h.get("host"))
    return model


def _addresses(host):
    """A Dnsmasq reservation's addresses: its ip field can hold a list."""
    return [a.strip() for a in text(host.get("ip")).split(",") if a.strip()]


def _rule_priority(rule, interfaces, groups):
    """Where a rule's set comes in the firewall's order, as OPNsense's FilterRuleField
    works it out: floating rules (several interfaces, or inverted) first, then interface
    groups' by the group's sequence, then single interfaces'.
    """
    keys = [k.strip() for k in text(rule.get("interface")).split(",") if k.strip()]
    if len(keys) != 1 or text(rule.get("interfacenot")) == "1":
        return 200000
    cfg = interfaces.get(keys[0])
    if keys[0] in groups or (isinstance(cfg, dict) and text(cfg.get("type")) == "group"):
        return 300000 + groups.get(keys[0], ([], 0))[1]
    return 400000


def _rule_networks(keys, inverted, groups, by_key):
    """The house's networks a rule applies to, with groups expanded to their members.
    A rule with no interface, or an inverted one, applies to every network it doesn't
    name.
    """
    named = []
    for key in keys:
        named.extend(groups[key][0] if key in groups else [key])
    if inverted or not keys:
        return [k for k in by_key if k not in named]
    found = []
    for key in named:
        if key in by_key and key not in found:
            found.append(key)
    return found


def _covers_internet(rule, key, keys):
    """Whether a rule decides where a network's IPv4 internet traffic goes, so the first
    one that does is its route. A rule limited to some ports, protocols, devices, or to
    IPv6 doesn't, and neither does one that lets later rules match too (not "quick").
    """
    if text(rule.get("quick")) == "0":
        return False
    if text(rule.get("ipprotocol")) not in ("", "inet", "inet46"):
        return False
    if text(rule.get("protocol")).lower() not in ("", "any", "tcp/udp"):
        return False
    if text(rule.get("source_port")) or text(rule.get("destination_port")):
        return False
    sources = [v.strip() for v in text(rule.get("source_net")).split(",") if v.strip()]
    if text(rule.get("source_not")) == "1":
        return False
    if sources and "any" not in sources and key not in sources \
            and not any(k in sources for k in keys):
        return False
    destination = text(rule.get("destination_net"))
    if text(rule.get("destination_not")) == "1":
        # "Everything but" some addresses, such as the private ranges: the internet.
        return destination not in ("", "any")
    return destination in ("", "any")


def load_settings(path):
    """The settings, or the defaults and the problem if the file can't be used."""
    try:
        return Settings.load(path), None
    except SettingsError as e:
        return Settings(), e


def _interface_order(key):
    """lan, then opt1, opt2, and so on."""
    if key == "lan":
        return (0, 0, key)
    if key.startswith("opt") and key[3:].isdigit():
        return (1, int(key[3:]), key)
    return (2, 0, key)


def _number(value):
    try:
        return float(text(value) or 0)
    except ValueError:
        return 0


def _in_network(address, network):
    try:
        return ipaddress.ip_address(address) in network.address.network
    except ValueError:
        return False


# ---------------------------------------------------------------------------------------
# Live data

def mean(values):
    return sum(values) / len(values) if values else 0


class HourChart:
    """The last hour in 39 columns of 90 seconds each (58.5 minutes: with its scale, the
    chart then stops where the left column's text and lines do). The last column is the
    period still in progress: it shows the average so far, moves each second, and locks
    in when its 90 seconds are up, which shifts the chart left one column.
    """
    COLUMNS, SECONDS = 39, 90

    def __init__(self):
        self.done = []          # (period start, average)
        self.current = []
        self.period = None

    def add(self, value, now):
        period = int(now // self.SECONDS)
        if self.period is not None and period != self.period:
            if self.current:
                self.done.append((self.period * self.SECONDS, mean(self.current)))
            # Periods with no samples (the display stopped) stay empty, and periods
            # ahead of a clock that was set back are dropped.
            self.done = [d for d in self.done
                         if (period - self.COLUMNS) * self.SECONDS < d[0]
                         < period * self.SECONDS]
            self.current = []
        self.period = period
        self.current.append(value)

    def columns(self, now):
        """40 values, oldest first, None where there is no data; and each start time."""
        period = int(now // self.SECONDS)
        by_start = dict(self.done)
        if self.current:
            by_start[self.period * self.SECONDS] = mean(self.current)
        starts = [(period - self.COLUMNS + 1 + i) * self.SECONDS
                  for i in range(self.COLUMNS)]
        return [by_start.get(s) for s in starts], starts


class Counters:
    """Byte counters turned into rates (Mb/s) and today's totals (bytes). The times
    passed in are the monotonic clock's, so setting the box's clock doesn't upset rates.
    """

    def __init__(self):
        self.last = dict()          # device -> (bytes in, bytes out, time)
        self.rate = dict()          # device -> (Mb/s in, Mb/s out)
        self.today = dict()         # device -> [bytes in, bytes out]

    def update(self, counts, now):
        for device, (b_in, b_out) in counts.items():
            prev = self.last.get(device)
            self.last[device] = (b_in, b_out, now)
            if prev is None or now <= prev[2]:
                continue
            d_in, d_out = b_in - prev[0], b_out - prev[1]
            if d_in < 0 or d_out < 0:
                continue        # the counters started over
            seconds = now - prev[2]
            self.rate[device] = (d_in * 8 / seconds / 1e6, d_out * 8 / seconds / 1e6)
            total = self.today.setdefault(device, [0, 0])
            total[0] += d_in
            total[1] += d_out

    def reset_day(self):
        self.today = dict()


class Device:
    def __init__(self, name, network):
        self.name = name
        self.network = network
        self.down = 0           # bytes today, with the internet only
        self.up = 0
        self.rate_down = 0.0    # Mb/s, over the last sample
        self.rate_up = 0.0


class Live:
    """Everything the pages show. The main thread samples the fast sources each second;
    a worker thread runs the slower ones on their own schedules. Both hold the lock while
    they change anything, and the pages hold it while they draw.
    """

    def __init__(self, box, settings, writes_files=False, log_failures=True,
                 settings_error=None):
        self.box = box
        self.settings = settings
        self.writes_files = writes_files
        self.log_failures = log_failures
        self.lock = threading.RLock()
        self.failing = dict()       # source -> (its failure was logged, error)
        self.logged_at = dict()     # source -> when its last failure was logged
        if settings_error is not None:
            self.failing["settings file"] = (True, settings_error)
        self.errors = dict()        # source -> exception, for --check
        self.timings = dict()       # source -> seconds, for --check
        self.model = Model()
        self.ifconfig = dict()
        self.day = None
        self.started = time.time()

        self.counters = Counters()
        self.wan_hour_down = HourChart()
        self.wan_hour_up = HourChart()
        self.probe_hour = HourChart()
        self.stopped_hour = HourChart()
        self.cpu_hour = HourChart()
        self.cpu_times = None
        self.cpu = None
        self.temp = None
        self.memory = None          # (used, total) bytes
        self.boot_time = None

        self.log = None
        self.probes_today = 0
        self.probe_hours = [0] * 24                         # today's, by hour
        self.probe_ports = collections.Counter()
        self.probe_sources = collections.Counter()          # address -> n
        self.probe_feed = collections.deque(maxlen=8)       # (time, source, port name)
        self.stopped_today = 0
        self.stopped_hours = [0] * 24
        self.stopped_counted = 0    # from unlogged rules' counters, for the next tick
        self.stopped_by_device = collections.Counter()      # (name, network key) -> n
        self.stopped_feed = collections.deque(maxlen=40)    # (time, net key, name,
                                                            #  where, its key, what)
        self.rule_packets = None
        self.kill_fired = dict()        # label -> time, on the monotonic clock

        self.gateway = None         # (status, color, delay ms, loss %)
        self.handshakes = dict()
        self.states = None
        self.states_at = None
        self.state_count = None     # every state in the table
        self.connections = None     # inbound states: each connection once
        self.state_limit = None
        self.devices = dict()       # MAC or address -> Device
        self.sampled = [0, 0]       # bytes today, down and up, credited to the house's
                                    # devices from every connection, inside ones too
        self.net_internet = dict()  # network key -> [down, up] bytes today, with the
                                    # internet: page 1 splits the internet's totals by it
        self.arp = []
        self.leases = []
        self.known_macs = None
        self.new_devices = collections.deque(maxlen=3)      # (time, name, net key)
        self.dns = None             # (lookups a second, share from memory)
        self.dns_samples = collections.deque()
        self.disk = None            # (used, size) bytes
        self.drive = None           # (temperature, wear %)
        self.version = None
        self.firmware = None        # (text, color)
        self.settings_saved = None
        self.last_login = None

        self.jobs = [
            # name, seconds between runs, function
            ["ifconfig", 60, self.job_ifconfig],
            ["OPNsense settings", 300, self.job_config],
            ["pf states", 5, self.job_states],
            ["pf rules", 5, self.job_rules],
            ["gateway monitor", 5, self.job_gateway],
            ["WireGuard", 5, self.job_wireguard],
            ["ARP table", 10, self.job_arp],
            ["DHCP leases", 10, self.job_leases],
            ["Unbound", 10, self.job_unbound],
            ["disk", 60, self.job_disk],
            ["state limit", 300, self.job_state_limit],
            ["drive", 300, self.job_drive],
            ["firmware", 300, self.job_firmware],
            ["settings saves", 60, self.job_settings_saved],
            ["logins", 60, self.job_logins],
        ]
        # Due and run times are the monotonic clock's: a clock set back an hour would
        # otherwise stop every job for that hour.
        self.due = dict((name, 0) for name, _, _ in self.jobs)
        self.ran = dict()
        self.wake = threading.Event()

    # -- running sources -----------------------------------------------------------

    def guard(self, name, fn, *args):
        """Run one source; on failure note it, and log one line naming only the source.
        A source logs a failure at most once an hour, so one that keeps failing and
        recovering doesn't fill the log, and logs its recovery only if it logged the
        failure.
        """
        start = time.monotonic()
        try:
            result = fn(*args)
        except Exception as e:
            self.errors[name] = e
            logged, _ = self.failing.get(name, (False, None))
            last = self.logged_at.get(name)
            if (self.log_failures and not logged
                    and (last is None or start - last > 3600)):
                syslog.syslog(syslog.LOG_WARNING, f"{name} failed ({type(e).__name__})")
                self.logged_at[name] = start
                logged = True
            self.failing[name] = (logged, e)
            return None
        finally:
            self.timings[name] = time.monotonic() - start
        if name in self.failing:
            logged, _ = self.failing.pop(name)
            if self.log_failures and logged:
                syslog.syslog(syslog.LOG_NOTICE, f"{name} works again")
        self.errors.pop(name, None)
        return result

    def run_due_jobs(self):
        for name, every, fn in self.jobs:
            now = time.monotonic()
            if now >= self.due[name]:
                self.due[name] = now + every
                self.ran[name] = now
                self.guard(name, fn)

    def request_config(self):
        """Read OPNsense's settings soon (page 5 opened), unless they are fresh."""
        ran = self.ran.get("OPNsense settings")
        if ran is None or time.monotonic() - ran > 60:
            self.due["OPNsense settings"] = 0
            self.wake.set()

    def worker(self, stop):
        while not stop.is_set():
            self.run_due_jobs()
            wait = min(self.due.values()) - time.monotonic()
            self.wake.wait(min(5.0, max(0.2, wait)))
            self.wake.clear()

    # -- the day -------------------------------------------------------------------

    def roll_day(self, now):
        day = time.localtime(now)[:3]
        if self.day == day:
            return
        if self.day is not None:
            self.counters.reset_day()
            self.probes_today = 0
            self.probe_hours = [0] * 24
            self.probe_ports = collections.Counter()
            self.probe_sources = collections.Counter()
            self.stopped_today = 0
            self.stopped_hours = [0] * 24
            self.stopped_by_device = collections.Counter()
            self.devices = dict()       # each comes back with its first traffic
            self.sampled = [0, 0]
            self.net_internet = dict()
        self.day = day

    # -- fast sources, each second -------------------------------------------------

    def tick(self, now):
        counts = self.guard("netstat", lambda: parse_netstat(
            self.box.run(["netstat", "-ibn", "--libxo", "json"])))
        names = ["kern.cp_times", "dev.cpu.0.temperature", "hw.physmem", "hw.pagesize",
                 "vm.stats.vm.v_active_count", "vm.stats.vm.v_wire_count",
                 "vm.stats.vm.v_laundry_count", "kstat.zfs.misc.arcstats.size"]
        if self.boot_time is None:
            names.append("kern.boottime")
        values = self.guard("sysctl", lambda: parse_sysctl(
            self.box.run(["sysctl", "-i"] + names)))
        lines = self.guard("firewall log", self.read_log)
        mono = time.monotonic()
        with self.lock:
            self.roll_day(now)
            if counts:
                self.counters.update(counts, mono)
                wan = self.counters.rate.get(self.model.wan_device)
                if wan:
                    self.wan_hour_down.add(wan[0], now)
                    self.wan_hour_up.add(wan[1], now)
            else:
                self.counters.rate = dict()     # no stale rates while netstat fails
            if values:
                self.take_sysctl(values, now)
            else:
                self.cpu = self.temp = self.memory = None
            kinds = collections.Counter()
            if lines is not None:
                for line in lines:
                    try:
                        kinds[self.take_log_line(line, now)] += 1
                    except Exception:
                        pass        # a line the parser doesn't follow: skip just that one
                self.probe_hour.add(kinds["probe"] * 60, now)
            if lines is not None or self.stopped_counted:
                self.stopped_hour.add((kinds["stopped"] + self.stopped_counted) * 60, now)
                self.stopped_counted = 0

    def read_log(self):
        if self.log is None:
            self.log = self.box.open_log(FILTER_LOG)
        return self.log.read_lines()

    def take_sysctl(self, values, now):
        if "kern.cp_times" in values:
            times = [int(v) for v in values["kern.cp_times"].split()]
            # Five numbers per processor: user, nice, system, interrupt, idle.
            busy = sum(t for i, t in enumerate(times) if i % 5 != 4)
            idle = sum(t for i, t in enumerate(times) if i % 5 == 4)
            if self.cpu_times is not None:
                d_busy, d_idle = busy - self.cpu_times[0], idle - self.cpu_times[1]
                if d_busy >= 0 and d_idle >= 0 and d_busy + d_idle > 0:
                    self.cpu = 100 * d_busy / (d_busy + d_idle)
                    self.cpu_hour.add(self.cpu, now)
            self.cpu_times = (busy, idle)
        temp = values.get("dev.cpu.0.temperature", "")
        self.temp = float(temp.rstrip("C")) if temp.rstrip("C") else None
        try:
            page = int(values["hw.pagesize"])
            used = page * sum(int(values.get(name, 0)) for name in (
                "vm.stats.vm.v_active_count", "vm.stats.vm.v_wire_count",
                "vm.stats.vm.v_laundry_count"))
            # ZFS keeps its cache in wired memory and gives it back when asked, so it
            # doesn't count as used.
            used -= int(values.get("kstat.zfs.misc.arcstats.size", 0))
            self.memory = (max(used, 0), int(values["hw.physmem"]))
        except (KeyError, ValueError):
            self.memory = None
        boot = re.search(r"sec = (\d+)", values.get("kern.boottime", ""))
        if boot:
            self.boot_time = int(boot.group(1))

    def take_log_line(self, line, now):
        """Count one firewall log line; return "probe", "stopped", or None."""
        parsed = parse_filter_line(line)
        if parsed is None:
            return None
        label, action, iface, src, dst, proto, port = parsed
        model = self.model
        hour = time.localtime(now).tm_hour
        if model.probe_label is not None and label == model.probe_label:
            self.probes_today += 1
            self.probe_hours[hour] += 1
            name = PORT_NAMES.get(port, f"port {port}" if port else proto)
            self.probe_ports[name] += 1
            # The internet can send from any number of addresses, made up or not, so
            # past MAX_SOURCES new ones count together.
            source = src
            if len(self.probe_sources) >= MAX_SOURCES and src not in self.probe_sources:
                source = OTHER_SOURCES
            self.probe_sources[source] += 1
            self.probe_feed.appendleft((now, src, name))
            return "probe"
        keys = model.logged_blocks.get(label)
        if keys and action in ("block", "reject"):
            # Only lines from the rule's own inside networks: a rule with no interface
            # also stops the internet's traffic on WAN, which isn't a device of the
            # house's. A device is named only when its address is its network's own;
            # anything else it sends from (IPv6, or a made-up address) counts as one
            # "other devices" per network, and so does a new device once the ranking
            # is full, so a device inventing addresses can't grow the ranking.
            network = model.by_device(iface)
            if network is None or network.key not in keys:
                return None
            key = network.key
            name = OTHER_DEVICES
            if model.network_of(src) is network:
                name = self.name_of(src)
                if (len(self.stopped_by_device) >= MAX_STOPPED
                        and (name, key) not in self.stopped_by_device):
                    name = OTHER_DEVICES
            target = model.network_of(dst)
            what = DEVICE_PORT_NAMES.get(port) or (
                f"port {port}" if port else "ping" if proto == "icmp" else proto)
            # Where: the device it tried, by name (or address) in its network's color,
            # or an address on the internet.
            if dst in model.firewall_addresses:
                where, target_key = "the firewall", None
                what = FIREWALL_PORT_NAMES.get(port, what)
            elif to_everyone(dst, target):
                where, target_key = EVERYONE, None
            elif target is not None:
                where, target_key = self.name_of(dst), target.key
            else:
                where, target_key = dst, None
            self.stopped_today += 1
            self.stopped_hours[hour] += 1
            self.stopped_by_device[(name, key)] += 1
            self.stopped_feed.appendleft((now, key, name, where, target_key, what))
            return "stopped"
        return None

    def name_of(self, address):
        for lease in self.leases:
            if lease["ip"] == address and lease["name"]:
                return lease["name"]
        return getattr(self.model, "dnsmasq_hosts", dict()).get(address) or address

    # -- slower sources, on the worker thread --------------------------------------

    def job_ifconfig(self):
        found = parse_ifconfig(self.box.run(["ifconfig"]))
        with self.lock:
            self.ifconfig = found

    def job_config(self):
        if not self.ifconfig:
            self.job_ifconfig()
        config = read_config(self.box)
        model = build_model(self.settings, config, self.ifconfig)
        with self.lock:
            self.model = model

    def job_states(self):
        # The count first, from pf's status: a table filled by a flood would take
        # seconds to read and parse every 5 seconds, so above STATE_SAMPLE_LIMIT the
        # devices' traffic pauses and only the count shows.
        try:
            count = parse_state_count(self.box.run(["pfctl", "-si"]))
            if count is not None and count > STATE_SAMPLE_LIMIT:
                states = None
            else:
                states = parse_pf_states(self.box.run(["pfctl", "-vss"]))
        except Exception:
            with self.lock:
                self.state_count = self.connections = None
                for d in self.devices.values():
                    d.rate_down = d.rate_up = 0.0
            raise
        now = time.monotonic()
        with self.lock:
            if states is None:
                self.state_count = count
                self.connections = None
                self.states = None      # the next sample starts the counting afresh
                for d in self.devices.values():
                    d.rate_down = d.rate_up = 0.0
                return
            self.state_count = len(states)
            self.connections = sum(1 for state in states if state[2] == "<-")
            self.count_devices(states, now)

    def count_devices(self, states, now):
        """Add each connection's growth since the last sample to the house's devices at
        either end, when the other end is on the internet: a device's upload is what
        leaves the house. Traffic between two of the house's devices, or with the firewall
        itself, counts only in the house-wide sampled total, which --check compares with
        the networks' counters. Only inbound connections count: each connection through
        the firewall is tracked once on the way in and again on the way out.
        """
        model = self.model
        previous = self.states
        current = dict()
        growth = collections.defaultdict(lambda: [0, 0])
        for key, left, arrow, right, b0, b1 in states:
            if arrow != "<-":
                continue
            current[key] = (b0, b1)
            if previous is None:
                continue
            before = previous.get(key)
            if before is None:
                d0, d1 = b0, b1
            else:
                d0, d1 = b0 - before[0], b1 - before[1]
                if d0 < 0 or d1 < 0:
                    d0, d1 = b0, b1
            # The right side started the connection: it sent b0 and received b1.
            for address, other, sent, received in ((right, left, d0, d1),
                                                   (left, right, d1, d0)):
                if address in model.firewall_addresses:
                    continue
                if model.network_of(address) is None:
                    continue
                self.sampled[0] += received
                self.sampled[1] += sent
                if not model.on_internet(other):
                    continue
                g = growth[address]
                g[0] += received
                g[1] += sent
        seconds = now - self.states_at if previous is not None else None
        self.states = current
        self.states_at = now
        if seconds is None or seconds <= 0:
            return
        mac_of = dict((ip, mac) for ip, mac, _ in self.arp)
        for lease in self.leases:
            mac_of.setdefault(lease["ip"], lease["mac"])
        for d in self.devices.values():
            d.rate_down = d.rate_up = 0.0
        for address, (down, up) in growth.items():
            key = mac_of.get(address, address)
            d = self.devices.get(key)
            network = model.network_of(address)
            if d is None:
                d = self.devices[key] = Device(address, network.key)
            d.name = self.name_of(address)
            d.network = network.key
            d.down += down
            d.up += up
            t = self.net_internet.setdefault(network.key, [0, 0])
            t[0] += down
            t[1] += up
            d.rate_down = down * 8 / seconds / 1e6
            d.rate_up = up * 8 / seconds / 1e6
        # A device that keeps changing its MAC address would add a device each time.
        # Past the limit, the ones that moved the least today go.
        if len(self.devices) > MAX_DEVICES:
            ranked = sorted(self.devices.items(), key=lambda kv: kv[1].down + kv[1].up,
                            reverse=True)
            self.devices = dict(ranked[:MAX_DEVICES])

    def job_rules(self):
        packets = parse_pf_rules(self.box.run(["pfctl", "-vsr"]))
        now = time.monotonic()
        with self.lock:
            model = self.model
            before = self.rule_packets
            self.rule_packets = packets
            if before is None:
                return
            for label, count in packets.items():
                # A counter that went down started over (rules reloaded).
                grew = count - before.get(label, 0)
                if grew < 0:
                    grew = count
                if grew <= 0:
                    continue
                if label in model.kill_switches:
                    self.kill_fired[label] = now
                elif label in model.counted_blocks:
                    # Unlogged block rules: counted on page 3, in both its charts
                    # too, though not in its feed or ranking.
                    self.stopped_today += grew
                    self.stopped_hours[time.localtime().tm_hour] += grew
                    self.stopped_counted += grew

    def job_gateway(self):
        name = self.model.wan_gateway
        sockets = self.box.glob(DPINGER_SOCKETS)
        if name is None:
            wan = [s for s in sockets if os.path.basename(s)[8:].upper().startswith("WAN")]
            if not wan:
                with self.lock:
                    self.gateway = None
                return
            path = wan[0]
        else:
            path = f"/var/run/dpinger_{name}.sock"
            if not self.box.exists(path):
                with self.lock:
                    self.gateway = None     # its monitor is turned off
                return
        try:
            reply = self.box.unix_read(path).split()
            if len(reply) < 4:
                raise SourceError("short reply from the gateway monitor")
        except Exception:
            with self.lock:
                self.gateway = None
            raise
        delay, loss = int(reply[1]) / 1000, float(reply[3])
        # OPNsense's default thresholds: 200 and 500 ms, 10 and 20% loss. All zeros means
        # the monitor has no samples yet.
        if reply[1:4] == ["0", "0", "0"]:
            status = ("● starting", GRAY)
        elif delay > 500 or loss > 20:
            status = ("● down", RED)
        elif delay > 200 or loss > 10:
            status = ("● slow" if delay > 200 else "● lossy", YELLOW)
        else:
            status = ("● up", GREEN)
        with self.lock:
            self.gateway = (status[0], status[1], delay, loss)

    def job_wireguard(self):
        if not self.model.tunnels:
            return
        found = parse_wg_handshakes(self.box.run(["wg", "show", "all",
                                                  "latest-handshakes"]))
        with self.lock:
            self.handshakes = found

    def job_arp(self):
        found = parse_arp(self.box.run(["arp", "-an"]))
        with self.lock:
            self.arp = found

    def job_leases(self):
        if self.box.exists(DNSMASQ_LEASES) or not self.box.exists(KEA_LEASES):
            leases = parse_dnsmasq_leases(self.box.read(DNSMASQ_LEASES))
        else:
            # Kea adds a row for every renewal until its hourly cleanup, so a device
            # renewing nonstop could make the file large: read its header and its last
            # rows, which hold each lease's newest state.
            header = self.box.read(KEA_LEASES, head=4096).split("\n", 1)[0]
            rows = self.box.read(KEA_LEASES, tail=LEASE_TAIL)
            if not rows.startswith(header):
                rows = header + "\n" + rows
            leases = parse_kea_leases(rows)
        now = time.time()
        leases = [lease for lease in leases if lease["expire"] == 0 or lease["expire"] > now]
        with self.lock:
            self.leases = leases
            self.spot_new_devices(leases, now)

    def spot_new_devices(self, leases, now):
        """A lease for a MAC address not seen before is a new device. The list on disk
        holds only MAC addresses, oldest first, with no times; on its first run every
        current lease counts as known. It keeps at most MAX_KNOWN_DEVICES, so a device
        taking lease after lease under made-up MAC addresses can't grow it for good.
        """
        if self.known_macs is None:
            self.known_macs = dict()        # MAC -> None, oldest first
            first_run = True
            try:
                text = self.box.read(KNOWN_DEVICES_FILE, tail=MAX_KNOWN_DEVICES * 18)
                for line in text.splitlines():
                    if KNOWN_MAC_RE.match(line.strip().lower()):
                        self.known_macs[line.strip().lower()] = None
                first_run = False
            except FileNotFoundError:
                pass
            if first_run:
                for lease in leases:
                    if lease["mac"]:
                        self.known_macs[lease["mac"]] = None
                self.save_known_devices(rewrite=True)
                return
        added = []
        for lease in leases:
            mac = lease["mac"]
            if not mac or mac in self.known_macs:
                continue
            self.known_macs[mac] = None
            added.append(mac)
            network = self.model.network_of(lease["ip"])
            name = lease["name"] or "unknown " + mac[-5:]
            self.new_devices.appendleft((now, name, network.key if network else None))
        if len(self.known_macs) > MAX_KNOWN_DEVICES:
            # Drop the oldest, down to nine tenths of the limit so the file isn't
            # rewritten for every new device, keeping any that hold a lease now.
            current = set(lease["mac"] for lease in leases)
            extra = len(self.known_macs) - MAX_KNOWN_DEVICES * 9 // 10
            for mac in [m for m in self.known_macs if m not in current][:extra]:
                del self.known_macs[mac]
            self.save_known_devices(rewrite=True)
        elif added:
            self.save_known_devices(added=added)

    def save_known_devices(self, rewrite=False, added=()):
        if not self.writes_files:
            return
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        if rewrite:
            tmp = KNOWN_DEVICES_FILE + ".tmp"
            with open(tmp, "w") as f:
                f.write("".join(mac + "\n" for mac in self.known_macs))
            os.replace(tmp, KNOWN_DEVICES_FILE)
        else:
            with open(KNOWN_DEVICES_FILE, "a") as f:
                f.write("".join(mac + "\n" for mac in added))

    def job_unbound(self):
        stats = parse_unbound(self.box.run(
            ["unbound-control", "-c", UNBOUND_CONF, "stats_noreset"]))
        now = time.monotonic()
        sample = (now, stats.get("total.num.queries", 0),
                  stats.get("total.num.cachehits", 0))
        with self.lock:
            self.dns_samples.append(sample)
            while len(self.dns_samples) > 2 and self.dns_samples[1][0] <= now - 60:
                self.dns_samples.popleft()
            first = self.dns_samples[0]
            seconds = now - first[0]
            queries, hits = sample[1] - first[1], sample[2] - first[2]
            if seconds > 0 and queries >= 0:
                self.dns = (queries / seconds, hits / queries if queries else None)

    def job_disk(self):
        try:
            out = self.box.run(["zpool", "list", "-Hp", "-o", "size,allocated"])
            size, used = (int(v) for v in out.split()[:2])
        except (SourceError, ValueError):
            lines = self.box.run(["df", "-k", "/"]).splitlines()
            fields = lines[-1].split()
            size, used = int(fields[1]) * 1024, int(fields[2]) * 1024
        with self.lock:
            self.disk = (used, size)

    def job_state_limit(self):
        m = re.search(r"states\s+hard limit\s+(\d+)", self.box.run(["pfctl", "-sm"]))
        with self.lock:
            self.state_limit = int(m.group(1)) if m else None

    def job_drive(self):
        if self.settings.drive in ("", "none"):
            return
        found = parse_nvme(self.box.run(["nvmecontrol", "logpage", "-p", "2",
                                         self.settings.drive]))
        with self.lock:
            self.drive = found

    def job_firmware(self):
        found = self.box.read(VERSION_FILE).strip()
        try:
            version = json.loads(found).get("product_version")
        except ValueError:
            version = found     # older boxes keep the version as plain text
        status = ("not checked", GRAY)        # since the box started
        checked = self.box.mtime(FIRMWARE_STATUS)
        if checked is not None:
            # It sits in /tmp, where any account can make a file, so only root's counts.
            report = json.loads(self.box.read(FIRMWARE_STATUS, root_only=True))
            waiting = sum(len(report.get(k) or []) for k in (
                "upgrade_packages", "new_packages", "reinstall_packages",
                "remove_packages", "downgrade_packages", "upgrade_sets"))
            if report.get("connection") != "ok" or report.get("repository") != "ok":
                status = ("check failed", YELLOW)
            elif waiting:
                status = (f"{waiting} update{'s' if waiting > 1 else ''}", YELLOW)
            elif report.get("upgrade_major_version"):
                status = (f"{report['upgrade_major_version']} is out", YELLOW)
            else:
                status = ("up to date", GREEN)
        with self.lock:
            self.version = version
            self.firmware = status

    def job_settings_saved(self):
        times = [t for t in (self.box.mtime(p) for p in
                             self.box.glob(CONFIG_BACKUP_DIR + "/config-*.xml")) if t]
        with self.lock:
            self.settings_saved = max(times) if times else None

    def job_logins(self):
        found = None
        files = self.box.glob(AUDIT_LOG_DIR + "/audit_*.log")[-7:]
        for path in reversed(files):
            found = parse_last_login(self.box.read(path, tail=512 * 1024))
            if found:
                break
        with self.lock:
            self.last_login = found

    # -- derived values for the pages ----------------------------------------------

    def net_rates(self, n):
        """(down, up) Mb/s for a network: what its interface sends is download."""
        rate = self.counters.rate.get(n.device)
        return (rate[1], rate[0]) if rate else None

    def net_today(self, n):
        total = self.counters.today.get(n.device)
        return (total[1], total[0]) if total else (0, 0)

    def wan_today(self):
        """(down, up) bytes today on the internet's port: what it receives is download."""
        total = self.counters.today.get(self.model.wan_device)
        return (total[0], total[1]) if total else (0, 0)

    def devices_on(self, n):
        return len(set(mac for ip, mac, iface in self.arp if iface == n.device))

    def tunnel_state(self, t, now):
        """(status, color) for a tunnel, from its gateway monitor's view of a recent
        handshake, and whether a kill switch fired in the last minute.
        """
        mono = time.monotonic()
        for label, fired in self.kill_fired.items():
            key = self.model.kill_switches.get(label)
            n = self.model.by_key(key) if key else None
            if mono - fired < 60 and n is not None and n.tunnel is t:
                return ("● down", RED)
        last = self.handshakes.get(t.device)
        if not last:
            return ("● down", RED)      # page 1's next line says it never checked in
        age = now - last
        if age <= 180:
            return ("● up", GREEN)
        if age <= 600:
            return ("● quiet", YELLOW)
        return ("● down", RED)

    def devices_listed(self, n):
        """The devices on a network now, as the ARP table has them (heard from in about
        the last 20 minutes): (name, named) pairs, named ones first in alphabetical
        order, then the rest by address.
        """
        seen = dict()
        for ip, mac, iface in self.arp:
            if iface == n.device and mac not in seen:
                seen[mac] = ip
        named, unnamed = [], []
        for ip in seen.values():
            name = self.name_of(ip)
            (unnamed if name == ip else named).append(name)
        named.sort(key=str.lower)
        unnamed.sort(key=lambda a: ipaddress.ip_address(a))
        return [(name, True) for name in named] + [(ip, False) for ip in unnamed]


# ---------------------------------------------------------------------------------------
# The screen

class Screen:
    def __init__(self):
        self.cols = COLS
        self.rows = ROWS
        self.cells = [[(" ", GRAY, BG)] * COLS for _ in range(ROWS)]

    def put(self, row, col, *segments, end=None):
        """Write text at row, col and return the column after it. Each segment is a
        string (gray) or a tuple (text, fg) or (text, fg, bg). Text past column end
        (default: RIGHT, the right margin) is dropped.
        """
        end = RIGHT if end is None else end
        for seg in segments:
            if isinstance(seg, str):
                seg = (seg,)
            fg = seg[1] if len(seg) > 1 else GRAY
            bg = seg[2] if len(seg) > 2 else BG
            for ch in seg[0]:
                if ch < " " or "\x7f" <= ch <= "\x9f":
                    ch = "?"    # a control character (from a device's name) could
                                # otherwise send the console a command
                if col < end:
                    self.cells[row][col] = (ch, fg, bg)
                col += 1
        return min(col, end)

    def put_right(self, row, *segments, end=None):
        """Write text so that it ends just before column end (default: RIGHT)."""
        end = RIGHT if end is None else end
        length = sum(len(seg if isinstance(seg, str) else seg[0]) for seg in segments)
        return self.put(row, max(0, end - length), *segments, end=end)

    def band(self, row, bg):
        self.cells[row] = [(" ", WHITE, bg)] * self.cols

    def ansi(self, color=True):
        lines = []
        for line in self.cells:
            out = []
            attr = None
            for ch, fg, bg in line:
                if color and (fg, bg) != attr:
                    out.append(f"\033[38;5;{fg};48;5;{bg}m")
                    attr = (fg, bg)
                out.append(ch)
            lines.append("".join(out).rstrip() + ("\033[0m" if color else ""))
        return "\n".join(lines)


class Terminal:
    """Draws Screens on a console tty, rewriting only the cells that changed."""

    def __init__(self, fd):
        self.fd = fd
        self.shown = None

    def write(self, data):
        data = data.encode("utf-8")
        while data:
            data = data[os.write(self.fd, data):]

    def draw(self, screen):
        out = []
        if self.shown is None:
            # Hide the cursor, turn off autowrap (so writing the last cell can't scroll
            # the screen), and clear to the background color.
            out.append("\033[?25l\033[?7l\033[38;5;7;48;5;0m\033[2J")
        attr = None
        for r in range(screen.rows):
            col = None
            row = screen.cells[r]
            old = self.shown.cells[r] if self.shown else None
            for c in range(screen.cols):
                cell = row[c]
                if old is not None and old[c] == cell:
                    continue
                if col != c:
                    out.append(f"\033[{r + 1};{c + 1}H")
                ch, fg, bg = cell
                if (fg, bg) != attr:
                    out.append(f"\033[38;5;{fg};48;5;{bg}m")
                    attr = (fg, bg)
                out.append(ch)
                col = c + 1
        if out:
            self.write("".join(out))
        self.shown = screen

    def message(self, lines):
        """Clear the screen and leave a few words, as when the display stops."""
        self.write("\033[38;5;7;48;5;0m\033[2J")
        for i, line in enumerate(lines):
            self.write(f"\033[{2 + i};3H{line}")
        self.write("\033[?7h\033[?25h")
        self.shown = None


# ---------------------------------------------------------------------------------------
# Drawing helpers

# The first four pages rotate; NETWORKS is reached only with the arrow keys.
PAGES = ["TRAFFIC", "INBOUND", "OUTBOUND", "THE BOX", "NETWORKS"]
ROTATING = len(PAGES) - 1


def header(s, now, page):
    """Top band: the page tabs on the left, the date and time on the right."""
    s.band(0, NAVY)
    col = s.put(0, 0, (" OPNsense  ", WHITE, NAVY))
    for i, name in enumerate(PAGES):
        if i == ROTATING:
            col = s.put(0, col, ("│", GRAY, NAVY))
        if i == page:
            col = s.put(0, col, (f" {name} ", BG, BLUE))
        else:
            col = s.put(0, col, (f" {name} ", GRAY, NAVY))
    lt = time.localtime(now)
    stamp = (f"{time.strftime('%a', lt)} {lt.tm_mday} {time.strftime('%b', lt)}  "
             f"{time.strftime('%H:%M:%S', lt)} ")
    s.put_right(0, (stamp, WHITE, NAVY), end=COLS)


def footer(s, seconds_left, held, keys=" ← → pages"):
    row = s.rows - 1
    s.band(row, TRACK)
    s.put(row, 0, (keys, WHITE, TRACK))
    start = max(24, len(keys) + 3)
    if held:
        s.put(row, start, (f"holding: auto-rotate resumes in {seconds_left} s",
                           YELLOW, TRACK))
    else:
        s.put(row, start, (f"next page in {seconds_left} s", GRAY, TRACK))
    s.put_right(row, ("Alt+F1 console menu ", WHITE, TRACK), end=COLS)


def load_color(fraction):
    if fraction < 0.5:
        return GREEN
    if fraction < 0.85:
        return YELLOW
    return RED


def bar(s, row, col, value, full_scale, width, color=None, track=TRACK, thin=False):
    """A bar in eighths of a cell on a dark track; returns the next column. A thin bar is
    half a row tall and fills whole cells, since the font has no half-height eighths.
    """
    fraction = min(max(value / full_scale, 0), 1) if full_scale else 0
    color = load_color(fraction) if color is None else color
    if thin:
        cells = max(1 if value > 0 else 0, round(fraction * width))
        s.put(row, col, ("▄" * cells, color), ("▄" * (width - cells), track))
        return col + width
    eighths = round(fraction * width * 8)
    if value > 0 and eighths == 0:
        eighths = 1
    full, part = divmod(eighths, 8)
    filled = "█" * full + (EIGHTHS_H[part] if part else "")
    s.put(row, col, (filled, color, track), (" " * (width - len(filled)), color, track))
    return col + width


def log_fraction(value, high, low=0.1):
    """Height on a log scale from 0.1 Mb/s (empty) to the full connection (full)."""
    if value <= low:
        return 0
    return min(1, math.log10(value / low) / math.log10(high / low))


def vbar(s, axis_row, col, height, fraction, color, downward=False):
    """A vertical bar standing on axis_row (or hanging below it), filled in eighths.
    Hanging bars swap foreground and background in their partial cell, since the font
    has no top-aligned eighths.
    """
    eighths = round(fraction * height * 8)
    if fraction > 0 and eighths == 0:
        eighths = 1
    for k in range(height):
        n = max(0, min(8, eighths - k * 8))
        if not downward:
            s.put(axis_row - 1 - k, col, (EIGHTHS_V[n], color))
        elif n in (0, 8):
            s.put(axis_row + 1 + k, col, (EIGHTHS_V[n], color))
        else:
            s.put(axis_row + 1 + k, col, (EIGHTHS_V[8 - n], BG, color))


def stacked(s, row, col, width, parts):
    """One thin bar split into colored segments by share; each cell takes the color at
    its middle.
    """
    total = sum(value for value, _ in parts)
    if total <= 0:
        s.put(row, col, ("▄" * width, TRACK))
        return
    ends = []
    running = 0
    for value, color in parts:
        running += value
        ends.append((running / total * width, color))
    for c in range(width):
        middle = c + 0.5
        color = next((color for end, color in ends if middle < end), ends[-1][1])
        s.put(row, col + c, ("▄", color))


def area(s, row, col, values, height, top, color):
    """A filled graph height rows tall, one column per value (None draws nothing). The
    color is one color for all, or a function giving each value's color.
    """
    for i, v in enumerate(values):
        if v is None:
            continue
        shade = color(v) if callable(color) else color
        eighths = round(min(v / top, 1) * height * 8) if top else 0
        for k in range(height):
            n = max(0, min(8, eighths - k * 8))
            s.put(row + height - 1 - k, col + i, (EIGHTHS_V[n], shade, BG))


BIG_GLYPHS = dict([
    ("0", ["###", "#.#", "#.#", "#.#", "###"]),
    ("1", [".#.", "##.", ".#.", ".#.", "###"]),
    ("2", ["###", "..#", "###", "#..", "###"]),
    ("3", ["###", "..#", "###", "..#", "###"]),
    ("4", ["#.#", "#.#", "###", "..#", "..#"]),
    ("5", ["###", "#..", "###", "..#", "###"]),
    ("6", ["###", "#..", "###", "#.#", "###"]),
    ("7", ["###", "..#", "..#", "..#", "..#"]),
    ("8", ["###", "#.#", "###", "#.#", "###"]),
    ("9", ["###", "#.#", "###", "..#", "###"]),
    (",", [".", ".", ".", "#", "#"]),
    ("°", ["#", ".", ".", ".", "."]),
    ("C", ["###", "#..", "#..", "#..", "###"]),
    ("-", ["...", "...", "###", "...", "..."]),
    (" ", [".", ".", ".", ".", "."]),
])


def big(s, row, col, digits, color):
    """Write text in large digits over three rows; return the column after it. Each
    digit is 3 by 5 pixels, two pixel rows to a text row, drawn with half blocks.
    """
    for ch in digits:
        pixels = BIG_GLYPHS.get(ch, BIG_GLYPHS["-"]) + ["..."]
        width = len(pixels[0])
        for r in range(3):
            top, bottom = pixels[2 * r], pixels[2 * r + 1].ljust(width, ".")
            cells = "".join(
                "█" if t == "#" and b == "#" else "▀" if t == "#" else "▄" if b == "#"
                else " " for t, b in zip(top, bottom))
            s.put(row + r, col, (cells, color))
        col += width + 1
    return col


def nice_ceiling(value):
    """The smallest round number (1, 1.5, 2, 2.5, 3, 4, 5, 6, or 8 times a power of ten)
    that is at least value.
    """
    power = 10 ** max(0, math.floor(math.log10(max(value, 1))))
    for step in (1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if value <= step * power:
            return int(step * power)


def rate(v):
    if v is None:
        return "–"
    if v >= 100:
        return f"{v:.0f}"
    if v >= 0.05:
        return f"{v:.1f}"
    return "0"


def fit(words, width):
    """Cut text to width characters, ending in "…" when it had to be cut."""
    return words if len(words) <= width else words[:max(width - 1, 0)] + "…"


def gb(n_bytes):
    value = n_bytes / 1e9
    return f"{value:.1f}" if value < 100 else f"{value:.0f}"


def when(t, now):
    """A time on the box's clock: 13:52 today, otherwise the day as well."""
    lt, today = time.localtime(t), time.localtime(now)
    if lt[:3] == today[:3]:
        return time.strftime("%H:%M", lt)
    if now - t < 6 * 86400:
        return time.strftime("%a %H:%M", lt)
    return time.strftime("%d %b", lt).lstrip("0")


def hour_chart(s, row, col, chart, now, height, color, unit=""):
    """An HourChart with its scale on the left and a line under it: the value now, the
    hour's average, and its peak with when it happened.
    """
    values, starts = chart.columns(now)
    present = [v for v in values if v is not None]
    top = nice_ceiling(max(present) if present else 1)
    s.put(row, col, (f"{top}{unit}".rjust(4), GRAY))
    s.put(row + height - 1, col, (f"0{unit}".rjust(4), GRAY))
    area(s, row, col + 4, values, height, top, color)
    if not present:
        s.put(row + height, col, ("collecting", GRAY))
        return
    peak = max(present)
    peak_at = starts[values.index(peak)]
    s.put(row + height, col, ("now ", GRAY), (f"{present[-1]:.0f}{unit}", WHITE),
          ("  average ", GRAY), (f"{mean(present):.0f}{unit}", WHITE),
          ("  peak ", GRAY), (f"{peak:.0f}{unit}", WHITE),
          (f" at {time.strftime('%H:%M', time.localtime(peak_at))}", GRAY), end=col + 44)


def net_color(live, key):
    n = live.model.by_key(key) if key else None
    return n.color if n is not None else GRAY


# ---------------------------------------------------------------------------------------
# Page 1: traffic

def mirror_chart(s, row, col, live, now, height):
    """The internet's last hour: download stands above the middle, upload hangs below
    it, each on its own scale, with the hour's average and peak underneath.
    """
    downs, starts = live.wan_hour_down.columns(now)
    ups, _ = live.wan_hour_up.columns(now)
    seen_down = [v for v in downs if v is not None]
    seen_up = [v for v in ups if v is not None]
    top_down = nice_ceiling(max(seen_down) if seen_down else 1)
    top_up = nice_ceiling(max(seen_up) if seen_up else 1)
    s.put(row, col, (f"{top_down}".rjust(4), GRAY))
    s.put(row + height - 1, col, ("↓".rjust(4), GREEN))
    s.put(row + height, col, ("↑".rjust(4), CYAN))
    s.put(row + 2 * height - 1, col, (f"{top_up}".rjust(4), GRAY))
    area(s, row, col + 4, downs, height, top_down, GREEN)
    for i, v in enumerate(ups):
        if v is not None:
            vbar(s, row + height - 1, col + 4 + i, height, min(v / top_up, 1), CYAN,
                 downward=True)
    if not seen_down:
        s.put(row + 2 * height, col, ("collecting", GRAY))
        return
    peak = max(seen_down)
    peak_at = time.strftime("%H:%M", time.localtime(starts[downs.index(peak)]))
    s.put(row + 2 * height, col, ("average ", GRAY),
          (f"{mean(seen_down):.0f} ↓ {mean(seen_up):.0f} ↑", WHITE), ("   peak ", GRAY),
          (f"{peak:.0f} ↓", WHITE), (f" at {peak_at}", GRAY), end=col + 44)


def tunnel_lines(s, row, col, live, now):
    """The internet's state and each VPN tunnel's, one line each, in columns: the
    status words fill the same width, so the internet's delay and the tunnels' rates
    line up. Under one or two tunnels, how long ago each last checked in with its server.
    """
    if live.gateway is not None:
        status, color, delay, loss = live.gateway
        numbers = (("", GRAY) if status == "● starting" else
                   (f" {delay:>5.1f} ms, {loss:.0f}% loss", GRAY))
        s.put(row, col, ("INTERNET   ", WHITE), (f"{status:<7}", color), numbers)
    else:
        wan = live.ifconfig.get(live.model.wan_device or "", dict())
        up = wan.get("active")
        s.put(row, col, ("INTERNET   ", WHITE),
              ("● link up" if up else "● link down" if up is False else "● ?",
               GREEN if up else RED if up is False else GRAY),
              ("  not monitored", GRAY))
    tunnels = live.model.tunnels
    room = 3 if len(tunnels) > 2 else 2
    for i, t in enumerate(tunnels[:room]):
        status, color = live.tunnel_state(t, now)
        r = live.counters.rate.get(t.device)
        s.put(row + 1 + i, col, (f"{fit(t.name, 10):<11}", WHITE),
              (f"{status:<7}", color), (f" {rate(r[0] if r else None):>5} ↓", WHITE),
              (f" {rate(r[1] if r else None):>5} ↑", WHITE))
    if 0 < len(tunnels) <= 2:
        ages = [live.handshakes.get(t.device) for t in tunnels]
        ages = [f"{int(now - last)} s" if last else None for last in ages]
        if all(ages):
            words = f"checked in {' and '.join(ages)} ago"
        elif len(ages) == 1:
            words = "never checked in"
        else:
            words = "checked in " + " and ".join(
                f"{age} ago" if age else "never" for age in ages)
        s.put(row + 1 + len(tunnels), col, (words, GRAY))


def device_totals(s, row, col, live, upload):
    """The five devices that moved the most today in one direction, each with a bar,
    its total, and a small gray rate for right now.
    """
    s.put(row, col, ("UPLOADED TODAY" if upload else "DOWNLOADED TODAY", WHITE))
    s.put_right(row, ("Mb/s", GRAY))
    total = (lambda d: d.up) if upload else (lambda d: d.down)
    ranked = [d for d in sorted(live.devices.values(), key=lambda d: -total(d))
              if total(d) > 0][:5]
    if not ranked:
        s.put(row + 1, col, ("counting since " + when(live.started, live.started), GRAY))
        return
    for i, d in enumerate(ranked):
        r = row + 1 + i
        color = net_color(live, d.network)
        c = s.put(r, col, (f"{fit(d.name, 12):<13}", color))
        c = bar(s, r, c, total(d), total(ranked[0]), 9, color=color, thin=True)
        s.put(r, c, (f" {gb(total(d)):>4} GB", WHITE))
        s.put_right(r, (rate(d.rate_up if upload else d.rate_down), GRAY))


def page_traffic(live, now, seconds_left, held):
    s = Screen()
    header(s, now, 0)
    wan = live.counters.rate.get(live.model.wan_device)
    down = f"{wan[0]:.0f}" if wan else "-"
    up = f"{wan[1]:.0f}" if wan else "-"
    col = big(s, 2, 2, down, GREEN)
    s.put(3, col + 1, ("Mb/s", GRAY))
    s.put(5, 2, ("download", GREEN))
    col = big(s, 2, 24, up, CYAN)
    s.put(3, col + 1, ("Mb/s", GRAY))
    s.put(5, 24, ("upload", CYAN))
    tunnel_lines(s, 2, 47, live, now)

    s.put(7, 2, ("INTERNET, LAST HOUR", WHITE), ("   Mb/s", GRAY))
    mirror_chart(s, 8, 2, live, now, 2)
    device_totals(s, 7, 47, live, upload=True)
    device_totals(s, 14, 47, live, upload=False)

    # A dark-gray line over the networks, with the rates' unit set into it: "Mb/s" lands
    # at columns 36 to 39, centered over the rates (columns 30 to 44).
    s.put(14, 2, ("─" * 33, TRACK), (" Mb/s ", GRAY), ("─" * 4, TRACK))
    link = max(live.settings.link_down, live.settings.link_up)
    for i, n in enumerate(live.model.shown):
        row = 15 + i
        rates = live.net_rates(n)
        col = s.put(row, 2, (f"{fit(n.name, 10):<11}", n.color))
        col = bar(s, row, col, log_fraction(rates[0] if rates else 0, link), 1, 16,
                  color=n.color, thin=True)
        s.put(row, col, (f" {rate(rates[0] if rates else None):>5} ↓", WHITE),
              (f" {rate(rates[1] if rates else None):>5} ↑", WHITE), end=46)

    # Today's totals are the internet's, from its port's counters, split by network in
    # the shares of the devices' traffic with the internet. The networks' own counters
    # would add traffic inside the house, and count it twice between two networks.
    total_down, total_up = live.wan_today()
    totals = [(live.net_internet.get(n.key, (0, 0)), n.color)
              for n in live.model.networks]
    s.put(20, 47, ("─" * (RIGHT - 47), TRACK))     # today's totals by network below
    col = s.put(21, 47, ("↓ ", GREEN), (f"{gb(total_down):>5} GB ", WHITE))
    stacked(s, 21, col, RIGHT - col, [(t[0], c) for t, c in totals])
    col = s.put(22, 47, ("↑ ", CYAN), (f"{gb(total_up):>5} GB ", WHITE))
    stacked(s, 22, col, RIGHT - col, [(t[1], c) for t, c in totals])
    footer(s, seconds_left, held)
    return s


# ---------------------------------------------------------------------------------------
# Pages 2 and 3: what the firewall refused, coming in and going out

def short_count(n):
    """A scale label in at most four characters: 800, 1.5k, 20k, 3M."""
    if n >= 1e6:
        return f"{n / 1e6:g}M"
    if n >= 1000:
        return f"{n / 1000:g}k"
    return f"{n:g}"


def day_chart(s, row, col, title, hours, now, color):
    """Today by the hour, one column each, under a title with the busiest hour so far:
    two rows of chart with the scale on the left, and the hours beneath.
    """
    current = time.localtime(now).tm_hour
    so_far = hours[:current + 1]
    c = s.put(row, col, (title, WHITE))
    if max(so_far) > 0:
        busiest = so_far.index(max(so_far))
        s.put(row, c, (f"   busiest {busiest:02d}:00", GRAY))
    top = nice_ceiling(max(so_far))
    s.put(row + 1, col, (short_count(top).rjust(4), GRAY))
    s.put(row + 2, col, ("0".rjust(4), GRAY))
    area(s, row + 1, col + 4, so_far, 2, top, color)
    s.put(row + 3, col + 4, ("0     6     12    18", GRAY))


def shares(s, row, col, counts, rows, color):
    """The commonest of counts, up to rows of them: a name, a bar, and a percentage of
    the whole at the right margin.
    """
    ranked = counts.most_common(rows)
    total = sum(counts.values())
    if not ranked:
        s.put(row, col, ("none yet today", GRAY))
        return
    scale = max(0.1, math.ceil(ranked[0][1] / total * 10) / 10)
    for i, (name, count) in enumerate(ranked):
        c = s.put(row + i, col, (f"{fit(name, 16):<17}", GRAY))
        bar(s, row + i, c, count / total, scale, RIGHT - c - 6, color=color)
        s.put_right(row + i, (f"{count / total * 100:.0f}%", WHITE))


def ranking(s, row, col, items, width, color):
    """Rows of (name, name color, count), largest first: the name in width columns, a
    thin bar against the first, and the count at the right margin.
    """
    for i, (name, name_color, count) in enumerate(items):
        c = s.put(row + i, col, (f"{fit(name, width - 1):<{width}}", name_color))
        bar(s, row + i, c, count, items[0][2], RIGHT - c - 8, color=color, thin=True)
        s.put_right(row + i, (f"{count:,}", WHITE))


def page_inbound(live, now, seconds_left, held):
    # Red only for the number and its words: the charts and bars are dark red and the
    # lists white, so a page of refused probes doesn't read as a page of errors.
    s = Screen()
    header(s, now, 1)
    col = big(s, 2, 2, f"{live.probes_today:,}", RED)
    s.put(3, col + 1, ("all", GRAY))
    s.put(4, col + 1, ("refused", GRAY))
    s.put(5, 2, ("probes from the internet today", RED))
    day_chart(s, 2, 47, "PER HOUR, TODAY", live.probe_hours, now, DRED)

    s.put(7, 2, ("PROBES PER MINUTE, LAST HOUR", WHITE))
    if live.model.probe_rule is None:
        s.put(9, 2, ("no probe rule named in the settings, or not found", YELLOW))
    else:
        hour_chart(s, 8, 2, live.probe_hour, now, 4, DRED)
    s.put(7, 47, ("WHAT THEY TRY", WHITE))
    shares(s, 8, 47, live.probe_ports, 5, DRED)

    s.put(14, 2, ("─" * 43, TRACK))     # the live feed below, under the chart's width
    for i, (t, source, name) in enumerate(list(live.probe_feed)[:8]):
        s.put(15 + i, 2, (time.strftime("%H:%M:%S ", time.localtime(t)), GRAY),
              (f"{fit(source, 15):<16}", WHITE), (name, GRAY), end=46)
    s.put(14, 47, ("BUSIEST SOURCES TODAY", WHITE))
    ranked = live.probe_sources.most_common(8)
    if not ranked:
        s.put(15, 47, ("none yet today", GRAY))
    ranking(s, 15, 47, [(source, GRAY if source == OTHER_SOURCES else WHITE, count)
                        for source, count in ranked], 16, DRED)
    footer(s, seconds_left, held)
    return s


def page_outbound(live, now, seconds_left, held):
    s = Screen()
    header(s, now, 2)
    big(s, 2, 2, f"{live.stopped_today:,}", ORANGE)
    s.put(5, 2, ("times your devices were stopped", ORANGE))
    day_chart(s, 2, 47, "PER HOUR, TODAY", live.stopped_hours, now, ORANGE)

    logged = bool(live.model.logged_blocks)
    s.put(7, 2, ("STOPPED PER MINUTE, LAST HOUR", WHITE))
    if not logged:
        s.put(9, 2, ("no logged block rules", YELLOW))
    else:
        hour_chart(s, 8, 2, live.stopped_hour, now, 4, ORANGE)
    s.put(7, 47, ("NOISIEST DEVICES TODAY", WHITE))
    ranked = live.stopped_by_device.most_common(5)
    if not ranked:
        s.put(8, 47, ("none yet today" if logged else "no logged block rules", GRAY))
    ranking(s, 8, 47, [(name, net_color(live, key), count)
                       for (name, key), count in ranked], 16, ORANGE)

    # The live feed, below a line across the page. Repeats in a row (same device, same
    # place, same reason) share a line, with the count after the reason.
    s.put(14, 2, ("─" * (RIGHT - 2), TRACK))
    grouped = []
    for t, key, name, where, target_key, what in live.stopped_feed:
        if grouped and grouped[-1][2:6] == [name, where, target_key, what]:
            grouped[-1][6] += 1
        else:
            grouped.append([t, key, name, where, target_key, what, 1])
    if not grouped:
        s.put(15, 2, ("none yet today" if logged else "no logged block rules", GRAY))
    for i, (t, key, name, where, target_key, what, count) in enumerate(grouped[:8]):
        row = 15 + i
        s.put(row, 2, (time.strftime("%H:%M:%S ", time.localtime(t)), GRAY),
              (f"{fit(name, 15):<16}", net_color(live, key)), ("→ ", ORANGE),
              (f"{fit(where, 17):<18}", net_color(live, target_key)
               if target_key else WHITE), (what, GRAY),
              (f" (×{count})" if count > 1 else "", WHITE))
    footer(s, seconds_left, held)
    return s


# ---------------------------------------------------------------------------------------
# Page 4: the box itself, and the devices on each network

def page_box(live, now, seconds_left, held):
    s = Screen()
    header(s, now, 3)
    if live.temp is not None:
        temp_color = GREEN if live.temp < 70 else YELLOW if live.temp < 85 else RED
        big(s, 2, 2, f"{live.temp:.0f}°C", temp_color)
        s.put(5, 2, ("processor temperature", temp_color))
    else:
        s.put(3, 2, ("no temperature", GRAY))
    if live.boot_time:
        up = int(now - live.boot_time)
        days, rest = divmod(up, 86400)
        uptime = f"{days} day{'s' if days != 1 else ''} {rest // 3600:02d}:" \
                 f"{rest % 3600 // 60:02d}"
    else:
        uptime = "–"
    # The status lines in the right column, with gray labels as under MEMORY AND
    # STORAGE. The values have 24 columns, so the wording is short.
    def status(row, label, *parts):
        s.put(row, 47, (f"{label:<12}", GRAY), *parts)

    status(2, "running for", (uptime, WHITE))
    if live.firmware is not None:
        words, color = live.firmware
        status(3, "firmware", ("● ", color), (fit(f"{live.version}, {words}", 22), WHITE))
    else:
        status(3, "firmware", ("–", WHITE))
    if not live.settings_saved:
        saved = "–"
    elif time.localtime(live.settings_saved)[:3] == time.localtime(now)[:3]:
        saved = "saved today at " + when(live.settings_saved, now)
    else:
        saved = "saved " + when(live.settings_saved, now)
    status(4, "settings", (saved, WHITE))
    if live.last_login:
        at, user, address = live.last_login
        n = live.model.network_of(address)
        if n is not None:
            words = f"{user}, {when(at.timestamp(), now)}, {n.name}"
        else:
            # From outside the house's networks: the address matters more than the
            # time, and there is no room for both. A long user name is cut before the
            # address is.
            room = 24 - len(address) - 2
            words = f"{fit(user, room)}, {address}" if room >= 3 else address
        status(5, "last login", (fit(words, 24), WHITE))
    else:
        status(5, "last login", ("none in the last week", WHITE))

    s.put(7, 2, ("PROCESSOR, LAST HOUR", WHITE))
    # Each column in the color of its load, like the bars beside it.
    hour_chart(s, 8, 2, live.cpu_hour, now, 3, lambda load: load_color(load / 100),
               unit="%")
    s.put(7, 47, ("MEMORY AND STORAGE", WHITE))
    rows = []
    if live.memory:
        used, total = live.memory
        rows.append(("memory", used / total, f"{used / 2**30:.1f} of "
                     f"{total / 2**30:.0f} GB"))
    if live.disk:
        used, size = live.disk
        rows.append(("disk", used / size, f"{used / 1e9:.0f} of {size / 1e9:.0f} GB"))
    if live.drive and live.drive[1] is not None:
        temp, wear = live.drive
        rows.append(("drive wear", wear / 100, f"{wear}%" +
                     (f", {temp:.0f}°C" if temp is not None else "")))
    if live.state_count is not None:
        # The bar is the state table's fill; each connection through the firewall
        # takes two of its entries, one on the way in and one on the way out.
        # Above STATE_SAMPLE_LIMIT the entries aren't read one by one, so only their
        # number is known.
        limit = live.state_limit or 0
        words = (f"{live.connections:,} open" if live.connections is not None
                 else f"{live.state_count:,} entries")
        rows.append(("connections", live.state_count / limit if limit else 0, words))
    for i, (label, fraction, words) in enumerate(rows):
        row = 8 + i
        col = s.put(row, 47, (f"{label:<12}", GRAY))
        col = bar(s, row, col, fraction, 1, 9, thin=True)
        s.put(row, col, (f" {words}", WHITE))

    # The networks below a dark-gray line, a row clear of the chart; the line is level
    # with the right column's first heading, as on pages 1 and 2.
    s.put(13, 2, ("─" * 43, TRACK))
    s.put(14, 2, ("DEVICES ON EACH NETWORK", WHITE))
    for i, n in enumerate(live.model.shown):
        count = live.devices_on(n)
        s.put(15 + i, 2, (f"{fit(n.name, 16):<17}", n.color),
              ("●" * min(count, 23), n.color), (f" {count}", WHITE), end=46)

    s.put(13, 47, ("NEW ON THE NETWORK", WHITE))
    if not live.new_devices:
        s.put(14, 47, ("none since " + when(live.started, now), GRAY))
    for i, (t, name, key) in enumerate(live.new_devices):
        color = RED if name.startswith("unknown") else net_color(live, key)
        n = live.model.by_key(key)
        s.put(14 + i, 47, (f"{when(t, now):<10}", GRAY), (f"{fit(name, 14):<15}", color),
              (fit(n.name if n else "", 11), GRAY))
    # Gray labels in a column, as under MEMORY AND STORAGE, with the values beside them.
    per_second, share = live.dns if live.dns is not None else (None, None)
    s.put(18, 47, ("DNS", WHITE))
    s.put(19, 47, (f"{'lookups':<12}", GRAY),
          (f"{per_second:.0f} per second" if per_second is not None else "–", WHITE))
    s.put(20, 47, (f"{'from memory':<12}", GRAY),
          (f"{share * 100:.0f}%" if share is not None else "–", WHITE))
    s.put(21, 47, (f"{'DHCP':<12}", GRAY), (f"{len(live.leases)} addresses handed out", WHITE))
    # The networks fill the left column to the bottom, so the sources not working go at
    # the foot of the right one, cut short if they don't fit; the system log names each.
    failing = sorted(live.failing)
    if failing:
        s.put(22, 47, (f"{'not working':<12}", GRAY), (fit(", ".join(failing), RIGHT - 59), RED))
    footer(s, seconds_left, held)
    return s


# ---------------------------------------------------------------------------------------
# Page 5: how each network is set up. Only the arrow keys reach it.

def page_networks(live, now, seconds_left, selected):
    s = Screen()
    header(s, now, 4)
    nets = live.model.networks
    s.put(2, 2, ("NETWORKS", WHITE))
    if not nets:
        s.put(4, 2, ("no networks found yet", GRAY))
        footer(s, seconds_left, True, keys=" ← → pages  ↑ ↓ networks")
        return s
    selected = min(selected, len(nets) - 1)
    first = max(0, min(selected - MAX_NETWORKS + 1, len(nets) - MAX_NETWORKS))
    # The list is as wide as the longest name (up to 16), and the details start just
    # after it.
    width = min(16, max(len(n.name) for n in nets))
    for i, n in enumerate(nets[first:first + MAX_NETWORKS]):
        row = 4 + i
        if first + i == selected:
            s.put(row, 2, (f" {fit(n.name, width):<{width + 1}}", BG, n.color))
        else:
            s.put(row, 2, ("█ ", n.color), (fit(n.name, width), GRAY))
    s.put(13, 2, ("↑ ↓  choose", GRAY))

    n = nets[selected]
    left = max(width + 6, 15)
    room = RIGHT - left
    if n.vlan is not None:
        where = f"VLAN {n.vlan} on {n.parent}"
    else:
        where = f"{n.device}, untagged"
    name = fit(n.name.upper(), 30)
    s.put(2, left, (name, n.color), (f"   {fit(where, room - len(name) - 3)}", GRAY))
    s.put(3, left, (fit(n.note, room), WHITE))
    dhcp = "no DHCP" if n.dhcp == "off" else f"DHCP {n.dhcp}, {n.reserved} reserved"
    s.put(4, left, (str(n.address.network), WHITE), ("   " + dhcp, GRAY))

    # What it can reach and, beside it, what reaches it: lines from the settings file.
    # The first column is as wide as its longest line on any network and the second
    # starts a few spaces after it, so both stay put while the arrows move between
    # networks. When the page is too narrow for both, the first column's lines are cut.
    side_words = [words for m in nets for _, words in m.reached_from]
    if side_words:
        need = max([len("WHAT IT CAN REACH")]
                   + [len(words) + 2 for m in nets for _, words in m.can_reach])
        side = max([len("REACHED FROM")] + [len(w) + 2 for w in side_words])
        main = min(need, room - min(side, room // 2) - ACCESS_GAP)
        side = room - main - ACCESS_GAP
    else:
        main, side = room, 0
    s.put(6, left, ("WHAT IT CAN REACH", WHITE))
    used = access_list(s, 7, left, main, n.can_reach)
    if side:
        s.put(6, left + main + ACCESS_GAP, ("REACHED FROM", WHITE))
        used = max(used, access_list(s, 7, left + main + ACCESS_GAP, side, n.reached_from))

    # The devices on it, one blank row under the lists above, down to the footer.
    devices = live.devices_listed(n)
    top = 7 + used + 1
    count = f"{len(devices)} device{'' if len(devices) == 1 else 's'}"
    s.put(top, left, ("CONNECTED NOW", WHITE), (f"   {count}", GRAY))
    device_grid(s, top + 1, left, room, s.rows - 2 - top, DEVICE_COLUMNS, devices)
    footer(s, seconds_left, True, keys=" ← → pages  ↑ ↓ networks")
    return s


def access_list(s, row, col, width, lines):
    """Lines of (allowed, words) with a ✓ or ✗, at most ACCESS_LINES of them. Returns
    the rows used.
    """
    if not lines:
        s.put(row, col, (fit("not described", width), GRAY))
        return 1
    if len(lines) > ACCESS_LINES:
        more = len(lines) - ACCESS_LINES + 1
        lines = lines[:ACCESS_LINES - 1] + [(None, f"and {more} more")]
    for i, (allowed, words) in enumerate(lines):
        if allowed is None:
            s.put(row + i, col, (fit("  " + words, width), GRAY))
            continue
        mark = ("✓ ", GREEN) if allowed else ("✗ ", RED)
        s.put(row + i, col, mark, (fit(words, width - 2), WHITE if allowed else GRAY))
    return len(lines)


def device_grid(s, row, col, width, rows, columns, devices):
    """Devices in columns, filled down then across, in as few rows as they need. When
    they don't all fit, the last place says how many more there are. Names in white,
    devices without one by address in gray.
    """
    if not devices:
        s.put(row, col, ("none heard from in the last 20 minutes", GRAY))
        return
    if len(devices) > rows * columns:
        more = len(devices) - rows * columns + 1
        devices = devices[:rows * columns - 1] + [(f"and {more} more", None)]
    used = math.ceil(len(devices) / columns)
    cell = width // columns
    for i, (name, named) in enumerate(devices):
        color = WHITE if named else GRAY
        s.put(row + i % used, col + (i // used) * cell, (fit(name, cell - 2), color))


def draw_page(live, page, now, seconds_left, held, selected):
    with live.lock:
        if page == 0:
            return page_traffic(live, now, seconds_left, held)
        if page == 1:
            return page_inbound(live, now, seconds_left, held)
        if page == 2:
            return page_outbound(live, now, seconds_left, held)
        if page == 3:
            return page_box(live, now, seconds_left, held)
        return page_networks(live, now, seconds_left, selected)


# ---------------------------------------------------------------------------------------
# Which page shows

class Pager:
    """Pages 1 to 4 rotate on their own. The left and right arrows flip through all
    five and hold the page for a minute; then rotation resumes at page 1. On page 5,
    up and down choose the network and restart the minute. Its times are the monotonic
    clock's.
    """

    def __init__(self, now):
        self.rotation_start = now
        self.page = 0
        self.held_until = None
        self.selected = 0

    def update(self, now):
        if self.held_until is not None and now >= self.held_until:
            self.held_until = None
            self.rotation_start = now
        if self.held_until is None:
            elapsed = now - self.rotation_start
            self.page = int(elapsed // ROTATE_SECONDS) % ROTATING
            return False, ROTATE_SECONDS - int(elapsed % ROTATE_SECONDS)
        return True, max(1, math.ceil(self.held_until - now))

    def key(self, key, now, network_count):
        if key in ("left", "right"):
            self.update(now)
            self.page = (self.page + (1 if key == "right" else -1)) % len(PAGES)
        elif key in ("up", "down") and self.page == ROTATING and network_count:
            step = 1 if key == "down" else -1
            self.selected = (self.selected + step) % network_count
        else:
            return
        self.held_until = now + HOLD_SECONDS


ARROWS = dict([("A", "up"), ("B", "down"), ("C", "right"), ("D", "left")])


def parse_keys(data):
    """Arrow keys in what the console sends: ESC [ A, or ESC O A in application mode."""
    keys = []
    for m in re.finditer(rb"\x1b[\[O]([ABCD])", data):
        keys.append(ARROWS[m.group(1).decode()])
    return keys


# ---------------------------------------------------------------------------------------
# Modes

def crash_line(e):
    """Where an error happened, without its message (which could name an address)."""
    tb = traceback.extract_tb(e.__traceback__)
    mine = [f for f in tb if f.filename == __file__] or tb
    return f"{type(e).__name__} at line {mine[-1].lineno}" if mine else type(e).__name__


def vidcontrol(fd, *args):
    return subprocess.run(["vidcontrol"] + list(args), stdin=fd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=COMMAND_TIMEOUT,
                          env=dict(PATH=PATH))


def hide_pointer(fd):
    """Hide the console's mouse pointer, on every screen: vt(4) keeps one pointer for
    them all. FreeBSD shows it whenever devd finds a new input device, a keyboard
    included, since its moused start script runs "vidcontrol -m on" on every screen
    whether or not a mouse is there. The display hides it when it starts and every
    minute after (for a device plugged in later), and leaves it hidden when it stops.
    A box with a mouse at its console can drop the two calls in run_display.
    """
    done = vidcontrol(fd, "-m", "off")
    if done.returncode != 0:
        raise SourceError(f"vidcontrol -m off exited with {done.returncode}")


def run_display(args):
    syslog.openlog("console-display", syslog.LOG_PID, syslog.LOG_DAEMON)
    settings, problem = load_settings(args.settings)
    if problem is not None:
        # The message quotes only the settings file, which holds no device details.
        syslog.syslog(syslog.LOG_ERR, f"settings file not used: {problem}")
    fd = os.open(args.tty, os.O_RDWR | os.O_NOCTTY)
    saved_tty = termios.tcgetattr(fd)
    raw = termios.tcgetattr(fd)
    raw[0] &= ~(termios.IXON | termios.ICRNL)
    raw[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG | termios.IEXTEN)
    raw[6][termios.VMIN] = 0
    raw[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, raw)

    # vidcontrol reports a font it couldn't load as a warning, without an error status.
    loaded = vidcontrol(fd, "-f", FONT_FILE)
    if loaded.returncode != 0 or loaded.stderr:
        syslog.syslog(syslog.LOG_WARNING, "the console font did not load")
    term = Terminal(fd)
    # Switch the display to this screen only when the flag is missing: the start script
    # deletes it (at boot or install), but daemon(8)'s restart after a crash doesn't, so
    # that restart doesn't pull the screen away from someone using the console menu.
    if not os.path.exists(SWITCHED_FLAG):
        vidcontrol(fd, "-s", str(VT_NUMBER))
        open(SWITCHED_FLAG, "w").close()

    stop = threading.Event()        # tells the worker thread to finish
    stopping = [False]

    def on_signal(signum, frame):
        # Only a plain assignment: Event.set() takes a lock that the main thread may hold
        # at the moment the signal arrives, which would hang it.
        stopping[0] = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    live = Live(Box(), settings, writes_files=True, settings_error=problem)
    live.guard("mouse pointer", hide_pointer, fd)
    pointer_hidden = time.monotonic()
    worker = threading.Thread(target=live.worker, args=(stop,), daemon=True)
    worker.start()
    pager = Pager(time.monotonic())
    too_small = None
    size_logged = False
    try:
        while not stopping[0]:
            now, started = time.time(), time.monotonic()
            if started - pointer_hidden >= POINTER_SECONDS:
                live.guard("mouse pointer", hide_pointer, fd)
                pointer_hidden = started
            live.tick(now)
            size = os.get_terminal_size(fd)
            if size.columns < COLS or size.lines < ROWS:
                if too_small != tuple(size):
                    too_small = tuple(size)
                    syslog.syslog(syslog.LOG_WARNING, f"the screen is {size.columns} x "
                                  f"{size.lines} characters, too small")
                    term.message([f"This screen is {size.columns} x {size.lines} "
                                  f"characters; the display needs {COLS} x {ROWS}.",
                                  "The font may not have loaded: see the system log."])
                for _ in range(5):
                    if not stopping[0]:
                        time.sleep(1)
                continue
            too_small = None
            if (size.columns, size.lines) != (COLS, ROWS) and not size_logged:
                # A font that didn't load leaves the console's own 8x16 font, a larger
                # grid the pages fill only the corner of.
                syslog.syslog(syslog.LOG_WARNING, f"the screen is {size.columns} x "
                              f"{size.lines} characters, not {COLS} x {ROWS}")
                size_logged = True
            held, seconds_left = pager.update(time.monotonic())
            term.draw(draw_page(live, pager.page, now, seconds_left, held,
                                pager.selected))
            # Wait for the next second on the clock, timed on the monotonic clock so that
            # setting the box's clock back can't stretch the wait.
            next_second = started + (1 - now % 1)
            while not stopping[0]:
                wait = next_second - time.monotonic()
                if wait <= 0:
                    break
                try:
                    ready, _, _ = select.select([fd], [], [], wait)
                except InterruptedError:
                    continue
                if not ready:
                    continue
                for key in parse_keys(os.read(fd, 64)):
                    pager.key(key, time.monotonic(), len(live.model.networks))
                    if pager.page == ROTATING:
                        live.request_config()
                    held, seconds_left = pager.update(time.monotonic())
                    term.draw(draw_page(live, pager.page, time.time(), seconds_left,
                                        held, pager.selected))
    except Exception as e:
        syslog.syslog(syslog.LOG_ERR, f"stopped: {crash_line(e)}")
        if args.debug:
            traceback.print_exc()
        term.message(["The console display stopped; it restarts in 30 seconds.",
                      "Alt+F1 opens the console menu."])
        return 1
    finally:
        stop.set()
        termios.tcsetattr(fd, termios.TCSANOW, saved_tty)
    term.message(["The console display is stopped.", "Alt+F1 opens the console menu."])
    # Hand the screen to the console menu while the display is stopped. When it had the
    # screen, it takes it back when daemon(8) restarts it, so the flag goes.
    active = vidcontrol(fd, "-i", "active").stdout.decode().strip()
    if active == str(VT_NUMBER):
        vidcontrol(fd, "-s", "1")
        try:
            os.remove(SWITCHED_FLAG)
        except FileNotFoundError:
            pass
    return 0


def sample(live, seconds):
    """Run every source, then the fast ones for a few seconds, so rates have values."""
    live.run_due_jobs()
    for _ in range(seconds):
        live.tick(time.time())
        time.sleep(1)
        live.run_due_jobs()
    live.tick(time.time())


def run_print(args):
    settings, problem = load_settings(args.settings)
    if problem is not None:
        print(f"settings file not used: {problem}", file=sys.stderr)
    live = Live(Box(), settings, log_failures=False, settings_error=problem)
    sample(live, args.seconds)
    page = args.print - 1
    if page == ROTATING:
        screens = [draw_page(live, page, time.time(), HOLD_SECONDS, True, i)
                   for i in range(max(1, len(live.model.networks)))]
    else:
        screens = [draw_page(live, page, time.time(), ROTATE_SECONDS, False, 0)]
    for s in screens:
        print(s.ansi(color=not args.plain))
        print()
    return 0


def run_check(args):
    print(f"console-display check, {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    try:
        settings = Settings.load(args.settings)
        print(f"settings: {args.settings}: ok" if os.path.exists(args.settings)
              else f"settings: {args.settings} is missing; using defaults")
    except SettingsError as e:
        print(f"settings: FAIL: {e}")
        return 1
    live = Live(Box(), settings, log_failures=False)
    sample(live, args.seconds)
    model = live.model
    print("\nsources (time of the last run):")
    names = ["netstat", "sysctl", "firewall log"] + [name for name, _, _ in live.jobs]
    for name in names:
        e = live.errors.get(name)
        ms = live.timings.get(name, 0) * 1000
        status = "ok  " if e is None else "FAIL"
        detail = "" if e is None else f": {type(e).__name__}: {e}"
        print(f"  {status} {ms:7.1f} ms  {name}{detail}")
        if e is not None and args.debug:
            traceback.print_exception(type(e), e, e.__traceback__)

    print("\nwhat the display found:")
    gateway = live.gateway
    print(f"  internet: {model.wan_device}, gateway {model.wan_gateway or '(guessed)'}, "
          + (f"{gateway[0][2:]}, {gateway[2]:.1f} ms, {gateway[3]:.0f}% loss"
             if gateway else "no gateway monitor reply"))
    wan = live.counters.rate.get(model.wan_device)
    print(f"  internet now: " + (f"{wan[0]:.1f} Mb/s down, {wan[1]:.1f} Mb/s up"
                                 if wan else "no rate yet"))
    print(f"  networks ({len(model.networks)}, in display order):")
    for n in model.networks:
        where = f"VLAN {n.vlan} on {n.parent}" if n.vlan is not None else "untagged"
        print(f"    {n.name:<12} {n.key:<6} {n.device:<11} {str(n.address):<18} {where:<18}"
              f" color {n.color:>2}  devices {live.devices_on(n):>3}  DHCP {n.dhcp}, "
              f"{n.reserved} reserved")
        print(f"    {'':<12} internet: {n.internet[0]}; page 5 lines: "
              f"{len(n.can_reach)} can reach, {len(n.reached_from)} reached from")
    for t in model.tunnels:
        last = live.handshakes.get(t.device)
        age = f"{time.time() - last:.0f} s ago" if last else "never"
        print(f"  tunnel {t.device}: {t.name!r}, gateways {sorted(t.gateways) or 'none'},"
              f" last handshake {age}")
    probe = model.probe_rule
    print("  probe rule: " + ("not named in the settings" if settings.probe_rule is None
                              else "NOT FOUND" if probe is None else
                              f"found on {text(probe.get('interface'))}, logs: "
                              f"{'yes' if text(probe.get('log')) == '1' else 'NO'}"))
    print(f"  kill switches: {len(settings.kill_switches)} named, "
          f"{len(model.kill_switches)} found")
    print(f"  block rules on inside networks: {len(model.logged_blocks)} logged, "
          f"{len(model.counted_blocks)} counted from their counters")
    print(f"  connections: {live.connections} open, {live.state_count} table entries, "
          f"limit {live.state_limit}; {len(live.devices)} devices with traffic")
    # The connections' totals come from samples of the connection table, the networks'
    # from interface counters; the gap is traffic on connections that came and went
    # between samples. Both count traffic inside the house. The devices' traffic with
    # the internet, which page 1's split by network comes from, is set against the
    # internet port's counters instead; the firewall's own traffic and the tunnels'
    # overhead keep that share under 100%.
    net_down = sum(live.net_today(n)[0] for n in model.all_networks)
    net_up = sum(live.net_today(n)[1] for n in model.all_networks)
    con_down, con_up = live.sampled
    wan_down, wan_up = live.wan_today()
    dev_down = sum(t[0] for t in live.net_internet.values())
    dev_up = sum(t[1] for t in live.net_internet.values())
    if net_down or net_up:
        print(f"  traffic in the sample: networks {net_down / 1e6:.1f} MB down, "
              f"{net_up / 1e6:.1f} MB up; connections {con_down / 1e6:.1f} MB down "
              f"({con_down / max(net_down, 1) * 100:.0f}%), {con_up / 1e6:.1f} MB up "
              f"({con_up / max(net_up, 1) * 100:.0f}%)")
    if wan_down or wan_up:
        print(f"  internet in the sample: {wan_down / 1e6:.1f} MB down, "
              f"{wan_up / 1e6:.1f} MB up; devices {dev_down / 1e6:.1f} MB down "
              f"({dev_down / max(wan_down, 1) * 100:.0f}%), {dev_up / 1e6:.1f} MB up "
              f"({dev_up / max(wan_up, 1) * 100:.0f}%)")
    print(f"  leases: {len(live.leases)}; ARP entries: {len(live.arp)}; known devices: "
          f"{len(live.known_macs or ())} (not written in check mode)")
    print(f"  processor: {live.cpu if live.cpu is None else round(live.cpu, 1)}%, "
          f"temperature {live.temp}")
    print(f"  firmware: {live.version}, {live.firmware[0] if live.firmware else '?'}; "
          f"drive {live.drive}; disk {live.disk}")
    print(f"  DNS: {live.dns}; last login found: {bool(live.last_login)}")
    print(f"  firewall log lines read: probes {live.probes_today}, "
          f"devices stopped {live.stopped_today}")
    for warning in model.warnings:
        print(f"  WARNING: {warning}")
    if os.path.exists(args.tty):
        try:
            fd = os.open(args.tty, os.O_RDONLY | os.O_NOCTTY)
            size = os.get_terminal_size(fd)
            os.close(fd)
            print(f"  screen: {args.tty} is {size.columns} x {size.lines} characters "
                  f"(the display needs {COLS} x {ROWS})")
        except OSError as e:
            print(f"  screen: could not read {args.tty}: {e}")
    return 1 if live.errors else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--settings", default=SETTINGS_FILE)
    parser.add_argument("--tty", default=TTY)
    parser.add_argument("--check", action="store_true",
                        help="try every source once and report")
    parser.add_argument("--print", type=int, choices=range(1, len(PAGES) + 1),
                        help="draw one page on this terminal")
    parser.add_argument("--plain", action="store_true", help="with --print: no colors")
    parser.add_argument("--seconds", type=int, default=6,
                        help="with --check or --print: seconds to sample first")
    parser.add_argument("--check-settings", metavar="FILE",
                        help="check a settings file and exit")
    parser.add_argument("--debug", action="store_true", help="print full errors")
    args = parser.parse_args()
    os.environ["PATH"] = PATH

    if args.check_settings:
        try:
            s = Settings.load(args.check_settings)
        except SettingsError as e:
            print(f"{args.check_settings}: {e}", file=sys.stderr)
            return 1
        if not os.path.exists(args.check_settings):
            print(f"{args.check_settings}: no such file", file=sys.stderr)
            return 1
        print(f"{args.check_settings}: ok ({len(s.networks)} networks, "
              f"{len(s.tunnels)} tunnels, {len(s.kill_switches)} kill switches, "
              f"probe rule {'named' if s.probe_rule else 'not named'})")
        return 0
    if args.check:
        return run_check(args)
    if args.print:
        return run_print(args)
    return run_display(args)


if __name__ == "__main__":
    sys.exit(main())
