"""Checks for the parts of console_display.py that the preview's household doesn't
reach: the firewall's rule order and what decides a network's internet route, gateway
and DHCP edge cases, the parsers' odd lines, and timing when the clock is set back.

    python3 dev/checks.py

Prints one line per check and exits 1 if any fail.
"""
import importlib.util
import ipaddress
import os
import pathlib
import sys
import tempfile
import time

sys.dont_write_bytecode = True
PATH = pathlib.Path(__file__).resolve().parent.parent / "console_display.py"
spec = importlib.util.spec_from_file_location("cd", PATH)
cd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cd)

failures = []


def check(name, got, want):
    ok = got == want
    detail = "" if ok else f": got {got!r}, want {want!r}"
    print(("ok   " if ok else "FAIL ") + name + detail)
    if not ok:
        failures.append(name)


def iface(third):
    return dict(inet=[ipaddress.IPv4Interface(f"10.0.{third}.1/24")], vlan=None,
                parent=None, active=True, description="")


IFCONFIG = {"igc0": dict(inet=[ipaddress.IPv4Interface("203.0.113.5/24")], vlan=None,
                         parent=None, active=True, description=""),
            "vlan0.10": iface(10), "vlan0.20": iface(20), "vlan0.30": iface(30),
            "wg0": dict(inet=[ipaddress.IPv4Interface("10.64.0.2/32")], vlan=None,
                        parent=None, active=True, description="")}
INTERFACES = {"wan": {"if": "igc0", "descr": "WAN", "enable": "1"},
              "opt1": {"if": "vlan0.10", "descr": "HOME", "enable": "1"},
              "opt2": {"if": "vlan0.20", "descr": "IOT", "enable": "1"},
              "opt3": {"if": "vlan0.30", "descr": "GUEST", "enable": "1"},
              "opt4": {"if": "wg0", "descr": "WG_US", "enable": "1"},
              "HOUSE": {"if": "HOUSE", "descr": "HOUSE", "enable": "1", "type": "group",
                        "virtual": "1"}}
GATEWAYS = [{"name": "WAN_GW6", "interface": "wan", "ipprotocol": "inet6"},
            {"name": "WAN_GW", "interface": "wan", "ipprotocol": "inet"},
            {"name": "WG_GW", "interface": "opt4", "ipprotocol": "inet"}]
n = [0]


def rule(interface, seq, action="pass", **kw):
    n[0] += 1
    r = {"@attributes": {"uuid": f"00000000-0000-4000-8000-{n[0]:012d}"}, "enabled": "1",
         "sequence": str(seq), "action": action, "interface": interface, "quick": "1",
         "ipprotocol": "inet", "protocol": "any", "source_net": "any",
         "destination_net": "any", "destination_not": "0", "gateway": "",
         "description": f"rule {n[0]}"}
    r.update(kw)
    return r


def model(rules, groups=(), gateways=GATEWAYS, dnsmasq=None):
    config = dict(interfaces=INTERFACES, rules=cd.config_items(rules),
                  gateways=cd.config_items(list(gateways)),
                  groups=cd.config_items(list(groups)), dnsmasq=dnsmasq or {})
    return cd.build_model(cd.Settings(), config, IFCONFIG)


def route(m, key):
    return m.by_key(key).internet[0]


# 1. A port-limited direct rule before the VPN rule doesn't decide the route.
m = model([rule("opt1", 1, destination_port="853"),
           rule("opt1", 2, gateway="WG_GW")])
check("port-limited rule skipped", route(m, "opt1"), "through WG_US")

# 2. IPv6-only and ICMP-only rules don't decide it either; TCP/UDP does.
m = model([rule("opt1", 1, ipprotocol="inet6"), rule("opt1", 2, protocol="ICMP"),
           rule("opt1", 3, gateway="WG_GW")])
check("IPv6 and ICMP rules skipped", route(m, "opt1"), "through WG_US")
m = model([rule("opt1", 1, protocol="TCP/UDP"), rule("opt1", 2, gateway="WG_GW")])
check("TCP/UDP rule decides", route(m, "opt1"), "direct, not through a VPN")

# 3. A rule for some devices only, or not quick, doesn't decide it.
m = model([rule("opt1", 1, source_net="kids_tablets"), rule("opt1", 2, quick="0"),
           rule("opt1", 3, gateway="WG_GW")])
check("device-limited and non-quick rules skipped", route(m, "opt1"), "through WG_US")
m = model([rule("opt1", 1, source_net="opt1", gateway="WG_GW")])
check("source = the network's own net", route(m, "opt1"), "through WG_US")

# 4. "To everything but the private ranges" through the VPN is the internet route.
m = model([rule("opt1", 1, destination_net="private_ranges", destination_not="1",
                gateway="WG_GW")])
check("negated destination counts", route(m, "opt1"), "through WG_US")
m = model([rule("opt1", 1, destination_net="private_ranges"),
           rule("opt1", 2, gateway="WG_GW")])
check("plain destination alias skipped", route(m, "opt1"), "through WG_US")

# 5. A covering block before a pass means no internet.
m = model([rule("opt2", 1, action="block"), rule("opt2", 2)])
check("block first means none", route(m, "opt2"), "none")

# 6. Floating rules (several interfaces) come before interface rules whatever their
# sequence; groups come between, by the group's sequence.
m = model([rule("opt1", 1, gateway="WG_GW"), rule("opt1,opt2", 50)])
check("floating rule first", route(m, "opt1"), "direct, not through a VPN")
check("floating rule reaches opt2", route(m, "opt2"), "direct, not through a VPN")
groups = [{"ifname": "HOUSE", "members": "opt1,opt3", "sequence": "5"}]
m = model([rule("opt1", 1), rule("HOUSE", 90, gateway="WG_GW")], groups=groups)
check("group rule before interface rule", route(m, "opt1"), "through WG_US")
check("group rule reaches member opt3", route(m, "opt3"), "through WG_US")
check("group rule skips non-member opt2", route(m, "opt2"), "none")
order = sorted([rule("opt1", 1), rule("HOUSE", 2), rule("opt1,opt2", 3)],
               key=lambda r: (cd._rule_priority(r, INTERFACES,
                                                {"HOUSE": (["opt1"], 5)}),
                              cd._number(r["sequence"])))
check("priority order", [r["interface"] for r in order], ["opt1,opt2", "HOUSE", "opt1"])

# 7. An inverted rule applies to the networks it doesn't name.
m = model([rule("opt1", 1, interfacenot="1", gateway="WG_GW")])
check("inverted rule: named network untouched", route(m, "opt1"), "none")
check("inverted rule: other network", route(m, "opt2"), "through WG_US")

# 8. The WAN gateway: IPv6 skipped; the default one preferred.
m = model([])
check("IPv6 WAN gateway skipped", m.wan_gateway, "WAN_GW")
m = model([], gateways=[{"name": "A", "interface": "wan", "priority": "100"},
                        {"name": "B", "interface": "wan", "priority": "50"},
                        {"name": "C", "interface": "wan", "defaultgw": "1",
                         "priority": "200"}])
check("default WAN gateway preferred", m.wan_gateway, "C")
m = model([], gateways=[{"name": "A", "interface": "wan", "priority": "100"},
                        {"name": "B", "interface": "wan", "priority": "50"}])
check("lowest priority number next", m.wan_gateway, "B")

# 9. Dnsmasq: a range with no interface; a reservation with two addresses.
dnsmasq = {"dhcp_ranges": [{"interface": "", "start_addr": "10.0.20.50",
                            "end_addr": "10.0.20.99"}],
           "hosts": [{"host": "nas", "ip": "10.0.10.5,10.0.20.5"}]}
m = model([], dnsmasq=dnsmasq)
check("blank-interface range", m.by_key("opt2").dhcp, ".50 to .99")
check("blank-interface range elsewhere", m.by_key("opt1").dhcp, "off")
check("two-address reservation, first net", m.by_key("opt1").reserved, 1)
check("two-address reservation, second net", m.by_key("opt2").reserved, 1)
check("two-address names", sorted(m.dnsmasq_hosts.items()),
      [("10.0.10.5", "nas"), ("10.0.20.5", "nas")])

# 10. Point-to-point address lines.
found = cd.parse_ifconfig("tun0: flags=8051<UP> mtu 1500\n"
                          "\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00\n"
                          "ovpn: flags=1\n\tinet 10.9.0.1 netmask 255.255.255.0\n")
check("point-to-point inet", [str(i) for i in found["tun0"]["inet"]], ["10.8.0.2/24"])
check("dotted netmask", [str(i) for i in found["ovpn"]["inet"]], ["10.9.0.1/24"])

# 11. Link speed below 1 Mb/s refused.
with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
    f.write("[display]\nlink_down = 0.1\n")
try:
    cd.Settings.load(f.name)
    check("link speed 0.1 refused", "accepted", "SettingsError")
except cd.SettingsError:
    check("link speed 0.1 refused", "SettingsError", "SettingsError")
os.unlink(f.name)

# 11b. Page 5's access lines: + and - marks, and a line without one refused.
with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
    f.write("[network home]\ncan_reach =\n    + the internet\n    - the other networks\n"
            "reached_from =\n    + main\n")
settings = cd.Settings.load(f.name)
check("access lines parsed", (settings.networks[0].can_reach,
                              settings.networks[0].reached_from),
      ([(True, "the internet"), (False, "the other networks")],
       [(True, "main")]))
with open(f.name, "w") as g:
    g.write("[network home]\ncan_reach =\n    the internet\n")
try:
    cd.Settings.load(f.name)
    check("access line without a mark refused", "accepted", "SettingsError")
except cd.SettingsError:
    check("access line without a mark refused", "SettingsError", "SettingsError")
os.unlink(f.name)

# 12. A failed open is retried.
tail = cd.LogTail("/nonexistent/latest.log")
for _ in range(2):
    try:
        tail.read_lines()
    except FileNotFoundError:
        pass
check("LogTail retries after a failed open", tail.f, None)
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "latest.log")
    tail = cd.LogTail(path)
    try:
        tail.read_lines()
    except FileNotFoundError:
        pass
    open(path, "w").write("old\n")
    check("LogTail opens once the file exists", tail.read_lines(), [])
    open(path, "a").write("new line\n")
    check("LogTail reads new lines", tail.read_lines(), ["new line"])

# 13. Control characters never reach the screen.
s = cd.Screen()
s.put(0, 0, "a\x1b[2Jb\x9bc\x7f")
check("control characters replaced", "".join(c[0] for c in s.cells[0][:9]), "a?[2Jb?c?")

# 14. Logging: once an hour while flapping; recovery only after a logged failure.
logged = []
cd.syslog.syslog = lambda prio, msg: logged.append(msg)
clock = [1000.0]
real_monotonic = time.monotonic
time.monotonic = lambda: clock[0]
live = cd.Live(object(), cd.Settings())


def boom():
    raise OSError("x")


for i in range(5):
    live.guard("src", boom)
    clock[0] += 60
    live.guard("src", lambda: 1)
    clock[0] += 60
check("flapping source logs one failure and one recovery", logged,
      ["src failed (OSError)", "src works again"])
clock[0] += 3600
live.guard("src", boom)
check("logs again after an hour", logged[-1], "src failed (OSError)")

# 15. A clock set back doesn't stop the jobs: due times are monotonic.
ran = []
live.jobs = [["job", 5, lambda: ran.append(1)]]
live.due = {"job": 0}
real_time = time.time
time.time = lambda: 100.0       # the wall clock jumped back
live.run_due_jobs()
clock[0] += 5
live.run_due_jobs()
check("jobs run on the monotonic clock", len(ran), 2)
time.time, time.monotonic = real_time, real_monotonic

# 16. HourChart drops periods ahead of a clock set back.
chart = cd.HourChart()
chart.add(5.0, 90 * 1000)
chart.add(6.0, 90 * 1001)
chart.add(7.0, 90 * 990)        # set back eleven periods
values, starts = chart.columns(90 * 990)
check("chart keeps no future periods", [s for s, _ in chart.done if s > 90 * 990], [])


# The checks below follow the security review: what a device on an inside network, an
# internet host, or another account on the box could feed the script.

def log_line(label, iface, src, dst, port="443"):
    """A firewall log line as OPNsense writes it (the preview's layout)."""
    if ":" in src:
        csv = (f"85,,,{label},{iface},match,block,in,6,0x00,0x00000,64,tcp,6,40,"
               f"{src},{dst},50000,{port},0,S")
    else:
        csv = (f"85,,,{label},{iface},match,block,in,4,0x0,,64,12345,0,DF,6,tcp,60,"
               f"{src},{dst},50000,{port},0,S")
    return f'<134>1 2026-12-03T14:00:00-06:00 fw filterlog 1 - [meta sequenceId="1"] {csv}'


# 17. Log lines the parser can't use are dropped, not fatal.
parsed = cd.parse_filter_line(log_line("x", "igc0", "192.0.2.1", "203.0.113.5", "²"))
check("port in digits int() refuses", parsed[6], None)
parsed = cd.parse_filter_line(log_line("x", "igc0", "192.0.2.1", "203.0.113.5", "9" * 5000))
check("port too long", parsed[6], None)
check("source that isn't an address",
      cd.parse_filter_line(log_line("x", "igc0", "not-an-address", "203.0.113.5")), None)

# 18. Devices stopped: only lines from the rule's own inside networks count; addresses
# that aren't the network's own fold into one "other devices"; the ranking is capped.
floating = rule("", 1, action="block", log="1")     # no interface: WAN too, in pf
iot_only = rule("opt2", 2, action="block", log="1")
live = cd.Live(object(), cd.Settings(), log_failures=False)
live.model = model([floating, iot_only])
floating_id = floating["@attributes"]["uuid"]
iot_id = iot_only["@attributes"]["uuid"]
live.take_log_line(log_line(floating_id, "igc0", "198.51.100.7", "203.0.113.5"), 0)
check("internet line on a no-interface rule not counted",
      (live.stopped_today, len(live.stopped_by_device)), (0, 0))
live.take_log_line(log_line(floating_id, "vlan0.20", "10.0.20.7", "93.184.216.34"), 0)
check("inside device counted by address", list(live.stopped_by_device), [("10.0.20.7", "opt2")])
live.take_log_line(log_line(iot_id, "vlan0.10", "10.0.10.7", "93.184.216.34"), 0)
check("line from a network the rule isn't on not counted", live.stopped_today, 1)
live.take_log_line(log_line(iot_id, "vlan0.20", "2001:db8::7", "2001:db8::1"), 0)
live.take_log_line(log_line(iot_id, "vlan0.20", "10.0.10.9", "93.184.216.34"), 0)
check("IPv6 and stray addresses fold together",
      live.stopped_by_device[(cd.OTHER_DEVICES, "opt2")], 2)
saved = cd.MAX_STOPPED
cd.MAX_STOPPED = 3
for host in range(100, 110):
    live.take_log_line(log_line(iot_id, "vlan0.20", f"10.0.20.{host}", "93.184.216.34"), 0)
check("ranking capped, the rest as other devices",
      (len(live.stopped_by_device), live.stopped_by_device[(cd.OTHER_DEVICES, "opt2")]),
      (3, 11))
cd.MAX_STOPPED = saved

# 19. Last login: a failed login's typed name can't pass for a login.
header = '<38>1 2026-12-03T14:0{}:00-06:00 fw {} 1 - [meta sequenceId="{}"] '
web = (header.format(5, "audit", 9) + "/index.php: Successful login for user 'root' "
       "from: 10.0.10.20 (using /index.php)")
forged_web = (header.format(6, "audit", 10) + "/index.php: Web GUI authentication "
              "error for 'x' Successful login for user 'root' from: 10.0.20.5 ' from "
              "10.0.20.5")
forged_ssh = (header.format(7, "sshd-session", 11) + "Invalid user Accepted publickey for "
              "root from 10.0.20.5 port from 10.0.20.5 port 50000")
ssh = (header.format(8, "sshd-session", 12) + "Accepted publickey for admin from "
       "10.0.10.21 port 50000 ssh2: ED25519 SHA256:x")
check("web login found", cd.parse_last_login(web)[1:], ("root", "10.0.10.20"))
check("forged logins ignored",
      cd.parse_last_login("\n".join((web, forged_web, forged_ssh)))[1:],
      ("root", "10.0.10.20"))
check("SSH login from sshd-session", cd.parse_last_login("\n".join((web, ssh)))[1:],
      ("admin", "10.0.10.21"))

# 20. Box.read: regular files only, not through a link, bounded; root_only.
box = cd.Box()


def read_or_refuse(*args, **kw):
    try:
        return box.read(*args, **kw)
    except (OSError, cd.SourceError):
        return "refused"


with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "lines")
    with open(path, "w") as f:
        f.write("aaaa\nbbbb\ncccc\n")
    os.symlink(path, os.path.join(d, "link"))
    os.mkfifo(os.path.join(d, "pipe"))
    with open(os.path.join(d, "big"), "wb") as f:
        f.write(b"x" * (cd.READ_LIMIT + 1))
    check("read refuses a link", read_or_refuse(os.path.join(d, "link")), "refused")
    check("read refuses a pipe, without waiting", read_or_refuse(os.path.join(d, "pipe")),
          "refused")
    check("read refuses a file over the limit", read_or_refuse(os.path.join(d, "big")),
          "refused")
    check("root_only refuses another account's file",
          read_or_refuse(path, root_only=True), "aaaa\nbbbb\ncccc\n" if os.getuid() == 0
          else "refused")
    check("tail drops a cut first line", box.read(path, tail=7), "cccc\n")
    check("tail keeps a whole first line", box.read(path, tail=5), "cccc\n")
    check("tail of a small file", box.read(path, tail=100), "aaaa\nbbbb\ncccc\n")
    check("head", box.read(path, head=4), "aaaa")

# 21. The known-device list is capped, keeping current leases.
saved = cd.MAX_KNOWN_DEVICES
cd.MAX_KNOWN_DEVICES = 10
live = cd.Live(object(), cd.Settings(), log_failures=False)
live.known_macs = dict()        # as if loaded from an empty list
first = dict(ip="10.0.20.200", mac="02:00:00:00:00:ff", name="", expire=0)
for i in range(30):
    lease = dict(ip=f"10.0.20.{i}", mac=f"02:00:00:00:00:{i:02x}", name="", expire=0)
    live.spot_new_devices([first, lease], 0)
check("known-device list capped", len(live.known_macs) <= cd.MAX_KNOWN_DEVICES, True)
check("a current lease kept through trimming", first["mac"] in live.known_macs, True)
check("oldest dropped first", "02:00:00:00:00:00" in live.known_macs, False)
cd.MAX_KNOWN_DEVICES = saved

# 22. The device table keeps the busiest past its limit, and starts over each day.
saved = cd.MAX_DEVICES
cd.MAX_DEVICES = 3
live = cd.Live(object(), cd.Settings(), log_failures=False)
live.model = model([])
states = [(f"k{i}", "93.184.216.34", "<-", f"10.0.20.{i}", 0, 0) for i in range(10)]
live.count_devices(states, 0.0)
live.count_devices([s[:4] + (1000 * (i + 1), 0) for i, s in enumerate(states)], 5.0)
check("device table capped to the busiest", sorted(live.devices),
      ["10.0.20.7", "10.0.20.8", "10.0.20.9"])
live.day = (2000, 1, 1)
live.roll_day(time.time())
check("device table empty after midnight", live.devices, dict())
cd.MAX_DEVICES = saved


# 23. A connection table past STATE_SAMPLE_LIMIT is counted, not read.
class StatesBox:
    def __init__(self, entries):
        self.entries = entries
        self.ran = []

    def run(self, argv, ok_codes=(0,), stdin=None):
        self.ran.append(" ".join(argv))
        if argv[1] == "-si":
            return ("State Table                          Total             Rate\n"
                    f"  current entries                  {self.entries:>9}\n")
        return ""


live = cd.Live(StatesBox(cd.STATE_SAMPLE_LIMIT + 1), cd.Settings(), log_failures=False)
live.job_states()
check("full table: count only", (live.state_count, live.connections, live.box.ran),
      (cd.STATE_SAMPLE_LIMIT + 1, None, ["pfctl -si"]))
live.state_limit = 800000
screen = cd.page_box(live, time.time(), 10, False)
check("the box page shows the count", "50,001 entries" in screen.ansi(color=False), True)
live = cd.Live(StatesBox(10), cd.Settings(), log_failures=False)
live.job_states()
check("normal table read whole", live.box.ran, ["pfctl -si", "pfctl -vss"])

# 24. Probe sources: the internet can send from any number of addresses, made up or not,
# so the ranking keeps MAX_SOURCES of them and counts the rest together.
probe = rule("wan", 1, action="block", log="1")
probe_id = probe["@attributes"]["uuid"]
live = cd.Live(object(), cd.Settings(), log_failures=False)
live.model = model([probe, iot_only])
live.model.probe_label = probe_id
saved = cd.MAX_SOURCES
cd.MAX_SOURCES = 3
for host in range(10):
    live.take_log_line(log_line(probe_id, "igc0", f"198.51.100.{host}", "203.0.113.5",
                                "22"), 0)
check("probe sources capped, the rest as others",
      (len([s for s in live.probe_sources if s != cd.OTHER_SOURCES]),
       live.probe_sources[cd.OTHER_SOURCES]), (3, 7))
cd.MAX_SOURCES = saved

# 25. What page 3 says a stopped device was after: the same port reads differently
# aimed at the firewall, a ping has no port, a device in the house is named if it can
# be, and a broadcast or group address is everyone nearby.
live.leases = [dict(ip="10.0.10.20", mac="02:00:00:00:00:20", name="desktop", expire=0)]
for dst, port in (("10.0.20.1", "443"), ("93.184.216.34", "443"), ("10.0.10.20", "8009"),
                  ("93.184.216.34", "4444"), ("239.255.255.250", "1900"),
                  ("10.0.20.255", "9"), ("255.255.255.255", "67")):
    live.take_log_line(log_line(iot_id, "vlan0.20", "10.0.20.7", dst, port), 0)
csv = (f"85,,,{iot_id},vlan0.20,match,block,in,4,0x0,,64,12345,0,DF,1,icmp,84,"
       "10.0.20.7,10.0.10.21,request,4321,1")
live.take_log_line(f'<134>1 2026-12-03T14:00:00-06:00 fw filterlog 1 - '
                   f'[meta sequenceId="1"] {csv}', 0)
check("where and what, for each kind of try",
      [entry[3:] for entry in reversed(live.stopped_feed)],
      [("the firewall", None, "admin pages"), ("93.184.216.34", None, "web"),
       ("desktop", "opt1", "casting"), ("93.184.216.34", None, "port 4444"),
       (cd.EVERYONE, None, "device discovery"), (cd.EVERYONE, None, "port 9"),
       (cd.EVERYONE, None, "port 67"), ("10.0.10.21", "opt1", "ping")])

# 26. An unlogged block rule's counter reaches page 3's number and both its charts.
class RulesBox:
    def __init__(self):
        self.packets = 0

    def run(self, argv, ok_codes=(0,), stdin=None):
        return (f'@5 block drop in quick on vlan0.20 all label "{quiet_id}"\n'
                f"  [ Evaluations: 9  Packets: {self.packets}  Bytes: 0  States: 0 ]\n")


quiet = rule("opt2", 3, action="block")
quiet_id = quiet["@attributes"]["uuid"]
counted = cd.Live(RulesBox(), cd.Settings(), log_failures=False)
counted.model = model([quiet])
counted.job_rules()
counted.box.packets = 7
counted.job_rules()
counted.tick(time.time())
check("unlogged block counted in the number, the hour, and the minute chart",
      (counted.stopped_today, sum(counted.stopped_hours), counted.stopped_counted,
       counted.stopped_hour.current), (7, 7, 0, [420]))

# 27. Pages 2 and 3 start over at midnight.
live.day = (2000, 1, 1)
live.roll_day(time.time())
check("probes and stopped devices empty after midnight",
      (live.probes_today, sum(live.probe_hours), len(live.probe_sources),
       live.stopped_today, sum(live.stopped_hours), len(live.stopped_by_device)),
      (0, 0, 0, 0, 0, 0))

# 28. Page 4's processor chart colors each column by its load: green under half, yellow
# to 85%, red above.
live = cd.Live(object(), cd.Settings(), log_failures=False)
start = 90 * 1000
for i, load in enumerate((20, 60, 95)):
    live.cpu_hour.add(load, start + 90 * i)
screen = cd.page_box(live, start + 180, 10, False)
check("processor chart colored by load",
      [screen.cells[10][col][1] for col in range(6 + 36, 6 + 39)],
      [cd.GREEN, cd.YELLOW, cd.RED])

# 29. A login from outside the house's networks shows its whole address; a long user
# name is cut first.
for user, want in (("claude", "claude, 198.51.100.157"),
                   ("administrator", "adminis…, 198.51.100.157")):
    live.last_login = (cd.datetime.datetime.fromtimestamp(start), user, "198.51.100.157")
    screen = cd.page_box(live, start + 180, 10, False)
    check(f"last login from outside, as {user}",
          "".join(screen.cells[5][col][0] for col in range(59, 59 + 24)).rstrip(), want)

# 30. A device's totals count only its traffic with the internet. A stream between two of
# the house's devices, a lookup at the firewall, and a discovery broadcast to a group
# address credit no device, though the sampled total that --check compares with the
# networks' counters still takes them in. A connection started from the internet credits
# the device it reached.
live = cd.Live(object(), cd.Settings(), log_failures=False)
live.model = model([])
states = [("web", "93.184.216.34", "<-", "10.0.10.5", 100, 1000),
          ("stream", "10.0.20.5", "<-", "10.0.10.6", 50, 8000),
          ("lookup", "10.0.20.1", "<-", "10.0.20.5", 60, 120),
          ("discovery", "224.0.0.251", "<-", "10.0.20.5", 300, 0),
          ("from outside", "10.0.30.5", "<-", "198.51.100.7", 200, 3000)]
live.count_devices([s[:4] + (0, 0) for s in states], 0.0)
live.count_devices(states, 5.0)
check("only traffic with the internet credited to devices",
      dict((key, (d.down, d.up)) for key, d in live.devices.items()),
      dict([("10.0.10.5", (1000, 100)), ("10.0.30.5", (200, 3000))]))
check("sampled total takes in traffic inside the house", live.sampled, [9370, 11510])
check("networks' traffic with the internet", live.net_internet,
      dict([("opt1", [1000, 100]), ("opt3", [200, 3000])]))

# 31. Page 1's totals for the day are the internet's, from its port's counters, split by
# network in the shares from check 30. The IoT network's own port, busy with traffic
# inside the house, adds nothing to either.
live.counters.today["igc0"] = [5e9, 1e9]
live.counters.today["vlan0.20"] = [9e9, 9e9]
for key, color in (("opt1", cd.BLUE), ("opt2", cd.YELLOW), ("opt3", cd.PINK)):
    live.model.by_key(key).color = color
screen = cd.page_traffic(live, start, 10, False)
colors = [cd.BLUE, cd.PINK]
for row, arrow, want in ((21, "↓", "5.0"), (22, "↑", "1.0")):
    check(f"today's {arrow} total is the internet port's",
          "".join(screen.cells[row][col][0] for col in range(47, 57)),
          f"{arrow}   {want} GB")
    check(f"today's {arrow} split only among networks with internet traffic",
          sorted(set(screen.cells[row][col][1] for col in range(58, cd.RIGHT))),
          sorted(colors))
live.day = (2000, 1, 1)
live.roll_day(time.time())
check("sampled totals empty after midnight", (live.sampled, live.net_internet),
      ([0, 0], dict()))

print()
print("FAILED: " + ", ".join(failures) if failures else "all passed")
sys.exit(1 if failures else 0)
