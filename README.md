# OPNsense console display

A live dashboard for an OPNsense firewall's HDMI console. A small screen on the firewall
is handy for recovering from a lockout, and the console only uses a screen that is
connected at boot, so the screen may as well stay connected. This project makes it worth a
glance the rest of the time: traffic, what the firewall turned away coming in and going
out, the box's health, and how each network is set up.

![Four of the pages: traffic, inbound, outbound, and the box](mockups/overview.png)

It is built for a 7-inch 1024x600 HDMI screen (the mockups assume an Elecrow RC070). It
reads what the box already records and draws on a spare console screen, so OPNsense itself
works as before.

## Status

- **Tested on OPNsense 26.7** (26.7.10), installed with install.sh. Every source it
  reads was checked against FreeBSD's and OPNsense's source for 26.7 and then read on a
  running box, and [dev/checks.py](dev/checks.py) covers cases a box rarely shows.
  [on-box-checks.md](on-box-checks.md) lists what to check on a new box.
- The networks, devices, addresses, and numbers in the mockups and examples are a
  made-up example household.

## Install

**What it needs:**
- OPNsense 26.7, the version it was written and checked against. OPNsense already ships
  the Python it runs on.
- A framebuffer console: `grep -i 'VT(' /var/run/dmesg.boot` on the box shows
  `VT(efifb)` or `VT(vbefb)`. In text mode (`VT(vga)`) the console takes neither the
  font nor the palette.
- A 1024x600 screen. The text grid, 85 x 25 characters of 12 x 24 pixels, needs at least
  1020x600.
- Dnsmasq as the DHCP server, for page 5's ranges and reservations (see
  [Limitations](#limitations)).
- SSH to the box as root, or as a user whose sudo asks for no password, from a Linux or
  macOS machine with python3. The first install there downloads the Terminus font's
  source from Debian.

**Steps:**
1. On the box, make the changes listed under
   [Changes it needs on the box](#changes-it-needs-on-the-box): the 16 palette
   tunables, the thermal sensor, "Keep counters", and, for pages 2 and 3, a probe rule
   and logging on the block rules whose devices should be named.
2. Copy [console-display.conf.example](console-display.conf.example) and fill it in for
   the box: a section for each network, matched by its description in OPNsense; the
   probe rule's UUID and any kill switches'; and the internet link's speed.
   `python3 console_display.py --check-settings FILE` checks it.
3. Run `./install.sh DESTINATION SETTINGS_FILE`, where DESTINATION is `user@host` or a
   Host from `~/.ssh/config`. It checks the settings, builds the font, installs, and
   starts the display on Alt+F9. `./install.sh --remove DESTINATION` takes it off again.
4. Reboot once, so the palette takes effect, then work through
   [on-box-checks.md](on-box-checks.md).

**Between installs:** the installer needs root's SSH login, or sudo without a password,
only while it runs, and the display needs neither. Under System > Settings >
Administration, turn them off again afterwards: uncheck "Permit root user login" and set
Sudo to "Ask password" or "Disallow". On the same page, unchecking "Permit password
login" lets only SSH keys in. SSH is best reachable only from the network you manage the
box from, through "Listen Interfaces" or the firewall rules.

## Limitations

- **More than eight networks:** page 5 scrolls through them all, but the other pages
  show only the first eight, in the settings file's order. `hide = yes` leaves a network
  off.
- **Legacy firewall rules:** a box upgraded from before OPNsense's current Rules page may
  keep rules in the legacy section, which the display doesn't read. The probe,
  kill-switch, and logged block rules must be current rules, and so must the rule that
  sends a network through its tunnel, for a fired kill switch to show that tunnel down.
  OPNsense 26.7 offers a page to migrate them.
- **DHCP:** ranges and reservations come from Dnsmasq only; leases from Dnsmasq or Kea.
  ISC DHCP isn't read.
- **Screen size:** built for 1024x600. Other sizes, such as 800x480, need a different font
  size to keep a similar text grid; not worked out yet.

## Files

| File | What |
|---|---|
| [console_display.py](console_display.py) | The display. Also `--check` (try every source and report), `--print N` (draw a page in a terminal), and `--check-settings FILE` |
| [install.sh](install.sh) | Installs on a box over SSH, or takes it off with `--remove`; rerun it after a rebuild |
| [box/](box/) | The start script, and the half of the installer that runs on the box |
| [tools/make_font.py](tools/make_font.py) | Builds the console font from the Terminus source; install.sh runs it |
| [console-display.conf.example](console-display.conf.example) | The settings file's format, with comments |
| [on-box-checks.md](on-box-checks.md) | What to check on a box, with commands and what a pass looks like |
| [dev/preview.py](dev/preview.py) | Runs the script against a pretend box and renders its pages |
| [dev/checks.py](dev/checks.py) | Checks the cases the pretend box doesn't reach, such as rule order |
| [mockups/](mockups/) | The GIFs and the overview image, and the script that renders them: the display's own pages, run against dev/preview.py's pretend box |
| [docs/knowledge/](docs/knowledge/) | What the console and the firewall do that the code relies on |

## The pages

Each GIF plays 15 seconds of its page redrawing once a second. The text size and colors
match the real screen, but the real screen is about 15 cm wide, so on a desktop monitor
everything looks larger than it will on the box (roughly 60% of what a typical monitor
shows).

### 1. Traffic

![Page 1, traffic](mockups/page-1-traffic.gif)

The internet's download and upload rates in large digits, with the connection and the two
VPN tunnels (one exiting in the US, one abroad) beside them. Below: the internet over the
last hour, download standing above the middle and upload hanging below it, each on its own
scale, with the hour's average and peak; and each network's rates, with a thin bar for
its download (on a log scale, so quiet networks still show). On the right: the five
devices that uploaded the most to the internet today and the five that downloaded the
most from it, each with its rate right now in small gray numbers, and below a line, the
internet's totals for the day as thin stacked bars, split by network. Traffic inside the
house stays off the lists and the totals: in the mockup, the cameras streaming to the
recorder in lab aren't on them. The day's totals catch heavy use that builds up over the
day, such as a device uploading all night, which a list of the busiest devices right now
would miss. In the mockup, the kitchen speaker is that device.

### 2. Inbound

![Page 2, inbound](mockups/page-2-inbound.gif)

Probes from the internet today (scanners trying ports on the firewall) in large digits,
and beside them, today hour by hour. Below: probes per minute over the last hour, with a
scale and the current, average, and peak rates; which ports they try, in plain names; a
live feed; and the addresses that sent the most today, so one busy scanner stands out.
Only the count is in bright red: every probe was refused, so the charts and bars are a
darker red and the lists white, and the page doesn't read as a page of errors.

### 3. Outbound

![Page 3, outbound](mockups/page-3-outbound.gif)

Times the house's own devices were stopped today, in large digits, and today hour by
hour. Below: tries stopped per minute over the last hour; the five devices stopped most
often today; and a live feed below a line. Each line of the feed names the device, in its
network's color; where it tried to go: a device on another network (by name, in that
network's color), an address on the internet, the firewall itself, or everyone nearby (a
broadcast); and what for, from the port (DNS, the web, casting, file sharing, and so on).
Repeats in a row share a line, with a count after the reason. The mockup shows the usual
kinds: cameras on a local-only network reaching for the internet, a TV using a DNS server
on the internet instead of the firewall's, a guest's phone trying the firewall's admin
pages and pinging a phone at home, and a work laptop trying remote desktop on the home
desktop.

### 4. The box

![Page 4, the box](mockups/page-4-the-box.gif)

Processor temperature in large digits; uptime, firmware, last settings change, and last
login; processor load over the last hour, drawn like the other hour charts; memory, disk,
drive wear, and open connections; one dot per device on each network; new devices; DNS and
DHCP. The colors show how the box is doing: the temperature turns yellow at 70°C and red
at 85°C; each column of the processor chart, and each memory and storage bar, turns yellow
at 50% and red at 85%; and the firmware dot is green when up to date, yellow when updates
are waiting or the last check failed, and gray before the first check. This GIF shows the
page held after an arrow key press.

The same page in four states: healthy, busy, critical (including a login from an address
outside the house's networks, which shows the address in place of the time), and just
after boot, before the first update check and with no login yet:

![Page 4 in four states: healthy, busy, critical, and just booted](mockups/page-4-states.png)

### 5. Networks

![Page 5, networks](mockups/page-5-networks.gif)

A reminder of how each network is set up and what is on it: what it is for, its VLAN
and port, its addresses with the DHCP range and reservations, what it may and may not
reach, which networks may reach it, and the devices on it now. The two access lists
describe the network's design in general (the internet, the other networks, and the
firewall's services) and are written in the settings file, not worked out from the
rules. Exceptions for a single device or port, and device names, stay in the rules. The
up and down arrow keys choose the network; the GIF presses the down arrow every three
seconds.

### How the pages behave

- Pages 1 to 4 rotate on their own, 20 seconds each; the footer counts down the seconds.
- The left and right arrow keys flip through all five pages. After a key press the page
  holds for a minute (the footer says so), then rotation resumes at page 1.
- Page 5 is outside the rotation: only the arrow keys reach it. On page 5, the up and down
  arrow keys choose the network, and each press restarts the minute.
- Alt+F1 still opens OPNsense's console menu, and Alt+F9 comes back to the dashboard.

**The hour charts** (the internet on page 1, probes on page 2, devices stopped on page 3,
processor load on page 4) each have 39 columns of 90 seconds, 58.5 minutes in all, so they
end where the text and lines under them end. The rightmost column is the 90 seconds in
progress: it shows the average so far and changes each second. When the 90 seconds are up,
it locks in and the chart moves left one column (at 14:06:00 in each of those GIFs). Pages
2 and 3 also chart today by the hour, one column each, with the busiest hour so far.

**Margins:** every page keeps two blank columns at the right edge, as at the left, since
text against the screen's edge looks cramped on the real screen.

**Wording:** the pages are meant to make sense to someone new to firewalls without
explanations on screen. A scanner trying a port is a "probe", the usual term.

To render the GIFs, the overview image at the top, and page 4's states again: `python3
mockups/render_mockups.py` (needs Pillow). It runs the display's own pages against
[dev/preview.py](dev/preview.py)'s pretend box, so the images always match what the box
draws. It takes the font from the Terminus source that install.sh downloads (into
`.cache/`, checked against the same pinned SHA-256).

## The look

- **Font: Terminus Bold 12x24,** an 85 x 25 text grid. FreeBSD ships Terminus only at 8x16
  (the console's built-in font) and 16x32, so this size goes to the box as a font file,
  converted from the Terminus source, and the dashboard loads it with `vidcontrol -f`.
  Start from the source (BDF): Debian's packaged Terminus console fonts (PSF) lack the
  eighth-block characters the bars and charts are drawn with. FreeBSD's converter,
  vtfontcvt, only builds on FreeBSD, so [tools/make_font.py](tools/make_font.py) does the
  same conversion in Python, from Debian's copy of the source (checked against a pinned
  SHA-256). Terminus is under the SIL Open Font License, whose text goes to the box
  beside the font.
- **Long names** (DHCP host names, network and tunnel names) are cut to fit their column
  and end in "…", as the kitchen speaker's name is on page 1.
- **Colors: a custom 16-color palette,** the "neon" set. Two alternatives, "vivid" and
  "deep", are kept in the mockup script's `PALETTE_ALTERNATIVES`; `python3
  mockups/render_mockups.py --compare` renders the traffic page in all three. The palette
  is set at boot with `kern.vt.color.N.rgb` settings (the `#rrggbb` form is checked in
  FreeBSD's source). OPNsense writes the settings on its System > Settings > Tunables
  page into the boot loader's settings, so that page should be the place to set them.
  Each slot keeps roughly its usual meaning (slot 1 is still a red), so OPNsense's
  console menu on the other screens still looks normal. The console stores each channel
  as a whole percent, so a color comes out slightly rounded; the mockups apply the same
  rounding.

The network names in the table are the mockups' example; on a real box each network's
color is a setting.

| Slot | Color | Used for |
|---|---|---|
| 0 | `#0b0e14` | Background |
| 1 | `#8f1d21` | Dark red: the inbound page's charts and bars |
| 2 | `#2e7d32` | Dark green (spare) |
| 3 | `#ff8c00` | Orange: devices stopped |
| 4 | `#1c3f6e` | Dark blue: the header band |
| 5 | `#b026ff` | Purple: guest |
| 6 | `#00c9a7` | Teal: lab |
| 7 | `#a9b1bd` | Gray: labels and ordinary text, mgmt |
| 8 | `#262d38` | Dark gray: empty bar tracks, grid lines, the footer band |
| 9 | `#ff2d2d` | Red: probes from the internet, warnings |
| 10 | `#00ff66` | Green: up and healthy, iot |
| 11 | `#ffe600` | Yellow: busy, local-only |
| 12 | `#1e7bff` | Blue: home |
| 13 | `#ff1fa9` | Pink: media |
| 14 | `#00e5ff` | Cyan: work |
| 15 | `#f4f6fa` | White: values and headings |

## How it runs on the box

- A Python script (OPNsense already ships Python; standard library only, 3.8 or later)
  draws on the console's ninth screen (Alt+F9). OPNsense puts its console menu on the
  first eight screens and leaves the rest alone (checked in its source).
- A start script in `/usr/local/etc/rc.syshook.d/start/`, OPNsense's place for custom
  boot scripts (it runs each file there in order at boot; checked in its source),
  launches it under daemon(8), which starts it again 30 seconds after it stops, and
  nice(1) at the lowest priority, so the firewall always comes first. `top` on the box
  then shows its real cost, and so does page 4's processor chart.
- The script loads its font on its own screen only (vt(4) keeps a font per screen), then
  switches the display to that screen when the start script runs it (at boot or
  install). When it stops, it leaves a note on its screen and, if it had the display,
  hands it to the console menu, then takes it back when it restarts. A restart after a
  crash, or after someone moved to the console menu, doesn't switch, so it never pulls
  the screen away from someone using the menu.
- It reads the arrow keys from its own screen. Nothing else listens there, so stray key
  presses can't reach the console menu.
- **Settings:** almost everything comes from the box itself. What the box can't tell the
  script goes in a small settings file:
  [console-display.conf.example](console-display.conf.example) is its format, with
  comments. Each network's color and display name (OPNsense keeps only letters, digits,
  and underscores in a network's description), the one-line note about what it is for,
  and page 5's two access lists; the internet link's speed (for the scale); and the
  probe rule and the kill-switch rules, both by UUID. Tunnels can be given a display name
  too.
- **What it keeps:** the screen can show live detail, down to device names, but nothing
  the script stores records what a device did. On disk it keeps only the hardware (MAC)
  addresses of devices already seen, with no times, so it can spot new ones; that file
  changes only when a new device appears. It keeps no log of its own: if a source fails,
  it writes one line to the system log naming the source, with no device, address, or
  destination, and page 4 lists the sources not working.
- **What it takes in:** it runs as root, since the firewall's tables and the console need
  it, but it opens no network connection, listens on no port, runs its commands without
  a shell, and only reads OPNsense's files. Devices on the house's networks can put text
  into what it reads (DHCP names, firewall log lines), so that text is only ever shown:
  control characters never reach the screen, and every list that such text can grow has
  a limit (see the data sections below). Every file it reads must be a plain file, not
  reached through a link; a file over 4 MB is refused, except the audit log, Kea's lease
  file, and the known-device list, of which it reads only the end.
- **"Today" means since local midnight** on the box's own clock and time zone. The script
  keeps the daily totals itself, per network and per device, since the counters it reads
  only reset when the box restarts. The totals, the hour charts, and the feeds live in
  memory only, so after a restart they start over from zero, and nothing per device
  reaches the drive.
- **Updates:** each second, the interface counters, processor, and new firewall log
  lines; every 5 seconds the connection table, rule counters, gateway monitor, and
  tunnels; every 10 seconds the ARP table, DHCP leases, and DNS; slower things every
  one to five minutes. OPNsense's own settings are read every five minutes and when page
  5 opens. A second thread runs the slower sources, so the clock and keys never wait on
  them. The script redraws only the characters that changed, so it doesn't flicker.
- **Load:** 21 seconds of processor time over 30 minutes (about 1.2% of one core) and
  31 MB of memory, measured on a box with little traffic through it (check 13 in
  [on-box-checks.md](on-box-checks.md)). Each second it runs two short commands and
  reads only the new lines of the firewall log. The heaviest read, the connection list,
  runs every 5 seconds and grows with the number of open connections.
- **Resolution:** the text grid assumes the box's firmware sets the screen to 1024x600 at
  boot. `grep -i 'VT(' /var/run/dmesg.boot` on the box shows what it actually picked. If
  the screen is smaller than 85 x 25 characters, the script says so on the screen and in
  the system log.

### Files on the box

| Path | What | Size |
|---|---|---|
| `/usr/local/share/console-display/` | The script, the font, and the font's license | about 170 KB |
| `/usr/local/etc/console-display.conf` | Settings: network colors, names, notes, and access lists, link speed, probe and kill-switch rules | a few KB |
| `/usr/local/etc/rc.syshook.d/start/90-console-display` | The start script | under 1 KB |
| `/var/db/console-display/known-devices.txt` | MAC addresses seen, with no times | 18 bytes per device, at most about 180 KB |
| `/var/run/console-display.pid`, `/var/run/console-display.switched` | The running copy's process, and that it has switched the screen since it was started | a few bytes |

Rebuilding a box from its OPNsense settings brings back the palette but none of these
files, so [install.sh](install.sh) puts them back, and it can be rerun any time. It
needs SSH to the box as root, or as a user whose sudo asks for no password. The
known-device list starts fresh then: on its first run the script takes every current
lease as known, so the page doesn't fill with old devices. Restarts and reboots keep it.
OPNsense's "/var/log RAM disk" option (System > Settings > Miscellaneous) puts only
`/var/log` in memory, so it leaves the list alone; on such a box, page 4's "last login"
knows only the logins since the last boot.

### Changes it needs on the box

It only reads from OPNsense, apart from these:
- The files above, put in place by install.sh.
- The 16 palette settings (`kern.vt.color.0.rgb` to `kern.vt.color.15.rgb`) on System >
  Settings > Tunables.
- The thermal sensor turned on in System > Settings > Miscellaneous, for the processor
  temperature.
- For page 2, if the box doesn't log its default block rule: a block rule on WAN that logs
  only new TCP connection attempts (TCP flags S, out of S and A), named in the settings.
- "Keep counters" ticked in Firewall > Settings > Advanced, so the counts taken from rule
  counters don't start over each time the rules change (see Firewall below).
- For page 3's feed of devices stopped: logging turned on for the block rules of each
  network whose devices should be named (see Firewall below).
- The console's mouse pointer, hidden on every screen (the console keeps one pointer for
  them all). FreeBSD turns it on at boot for every input device it finds, a USB keyboard
  included, so on a box with no mouse it sits in the middle of every screen. The display
  hides it when it starts and every minute after, for a device plugged in later, and
  leaves it hidden when it stops; a boot without the display brings FreeBSD's behavior
  back. A box with a mouse at its console can drop the two `hide_pointer` calls in
  `run_display`. See
  [docs/knowledge/vt-console-drawing.md](docs/knowledge/vt-console-drawing.md).

## Data the script reads on the box

Every source below was read on a running OPNsense 26.7 box (check 5 in
[on-box-checks.md](on-box-checks.md)), apart from two that box doesn't use: Kea's lease
file and `df` (for a box without ZFS). "Checked" marks where the format was also
confirmed in OPNsense's or FreeBSD's code (26.7), or a detail tried on the box.

### Internet
- Up or down, gateway delay, and packet loss: OPNsense's gateway monitor, dpinger, which
  answers on `/var/run/dpinger_<gateway>.sock` with one line: the name, the average and
  spread of the delay in microseconds, and the loss in percent. The script reads it as
  OPNsense does and uses OPNsense's default limits (200 and 500 ms, 10 and 20% loss)
  (checked). Without a monitor, page 1 shows the WAN link's state from `ifconfig`.
- Download and upload rate, and totals for the day: the WAN port's byte counters, from
  `netstat -ibn --libxo json` (field names checked), sampled each second. The script
  keeps the daily totals itself, and page 1 splits them by network in the shares of the
  devices' traffic with the internet (see "Each device's totals" below).

### VPN tunnels
- Each WireGuard tunnel up or down, and how long ago it last checked in with its server:
  `wg show all latest-handshakes`, which gives each peer's last handshake and nothing
  secret. The script never reads the WireGuard settings, which hold private keys. A
  handshake in the last 3 minutes counts as up.
- Names: the settings file, or the tunnel's interface description in OPNsense.
- Rate through each tunnel: its interface's byte counters.
- Which networks use which tunnel: the firewall rules that send a network's traffic to a
  tunnel's gateway (`pluginctl -g OPNsense.Gateways.gateway_item` maps gateways to
  interfaces).
- A tunnel-down warning: the packet counter on each kill-switch rule (the block that stops
  a network's traffic leaving outside its tunnel). Kill-switch rules shouldn't log: a
  logging one records every destination while a tunnel is down. The settings file names
  them, since nothing else marks a block rule as a kill switch. When one stopped anything
  in the last minute, page 1 shows its tunnel down, in red.

### Per network
- Rate each way: the same counters on each network's interface (what the interface sends
  is the network's download). Unlike the rest of page 1, these rates include traffic
  inside the house, so they show how busy each network is.
- Devices present: the ARP table (`arp -an`), which keeps an address for about 20 minutes
  after a device was last heard. Names come from the DHCP leases and reservations.
- Each device's totals for the day: the firewall's connection table carries byte counts
  (`pfctl -vss`). The script samples it every 5 seconds and adds each connection's growth
  to the house's device at either end, when the other end is on the internet: not on one
  of the house's networks, not the firewall, and not a broadcast or group address. So a
  camera streaming to a recorder on another network counts toward neither, and a
  device's upload is what leaves the house. The same sums, per network, split page 1's
  totals for the day. pf tracks a connection through the firewall twice, once as it
  comes in from the device's network and again as it leaves, so only the inbound entries
  count (checked in pf's source; see
  [docs/knowledge/pf-connection-byte-counts.md](docs/knowledge/pf-connection-byte-counts.md)).
  A connection that closes stays in the table for pf's closed timeout, so its last bytes
  are still sampled; how much slips through anyway is check 14 in
  [on-box-checks.md](on-box-checks.md). The list starts over at midnight and keeps the
  2,000 devices that moved the most, so a device that keeps changing its MAC address
  can't grow it. Above 50,000 table entries, far past what a house makes, the script
  reads only their number (`pfctl -si`), so a flood can't make it parse the whole table
  every 5 seconds; the devices' totals pause until the table shrinks.
- New devices: a lease for a MAC address not on the known-device list. The list keeps
  the 10,000 most recent addresses, so a device taking lease after lease under made-up
  addresses can't grow it for good.

### Firewall
- Probes: a block rule on WAN that logs only new TCP connection attempts, so the firewall
  log, `/var/log/filter/latest.log` (checked), holds one line per attempt with its source,
  port, and time, and the default block rule's logging can stay off. This feeds the probe
  count, the two charts, which ports they try, the live feed, and the busiest addresses.
  UDP probes aren't logged, so the ports list is TCP only. The settings file names the
  rule by UUID. The internet can send from any number of addresses, made up or not, so
  the ranking keeps 1,000 of them and counts any more together as "others".
- Each log line names its rule in its fourth comma-separated field: a rule someone made
  carries its UUID, and a built-in rule a 32-character hex label (checked). `pfctl -vsr`
  shows the same labels. The fields after that follow OPNsense's own log reader
  (checked).
- `latest.log` points to the day's own file and moves to the next one just after
  midnight, so the script reopens it when the link moves.
- Devices stopped: block logging can be set rule by rule, so a box can log the block
  rules on its appliance networks (smart-home gear, cameras, and the like) and leave the
  networks people use unlogged. Lines from logged block rules on the inside networks
  feed page 3's live feed: the script finds those rules among OPNsense's rules, and looks
  up each line's source address in the DHCP leases when the line arrives, for the
  device's name. The destination says where the device tried to go: the firewall itself
  (one of its own addresses); a device on another of the house's networks, named the
  same way, or its address if it has no name; everyone nearby, for a broadcast or a
  group address (device discovery uses those); or otherwise an address on the internet.
  The log holds addresses, not domain names, and the script looks nothing up. The port
  says what for, in plain names; port 443 is "web", or "admin pages" when aimed at the
  firewall. Only lines that came in on one of the rule's own inside networks count,
  since a rule with no interface also stops internet traffic on WAN; the log names the
  interface by device, as `ifconfig` does (checked). A source address outside its
  network (IPv6, or one a device made up) counts under "other devices", one per
  network, and so does any new device once the ranking holds 1,000, so a device sending
  from address after address can't grow it. The feed, and the ranking of the noisiest
  devices, live in memory only; the firewall log itself is the record. A network whose
  block rules don't log adds only to the count and the charts, from the rules' packet
  counters (`pfctl -vsr`), which count packets rather than attempts (one blocked attempt
  can be several packets). Default block and kill-switch rules never feed it.
- Rule counters go back to zero every time OPNsense reloads its rules (an Apply, which
  runs `configctl filter reload skip_alias`, among other events) unless "Keep counters"
  is ticked in Firewall > Settings > Advanced (checked on 26.7.10). Even then OPNsense
  only tries to match counters to the rules that still exist, so the script treats a
  counter that goes down as a restart.
- Open connections and the table's limit: the connection table above, and `pfctl -sm`.

### Network setup (page 5)
- The script reads only the settings it needs, with `pluginctl -g <path>`: for example,
  `pluginctl -g OPNsense.Firewall.Alias.aliases.alias` returns the aliases as JSON
  (checked). It never reads `/conf/config.xml` itself, since that file also holds the web
  UI's private key, password hashes, and one-time-password seeds. It reads `interfaces`,
  the firewall rules, the gateways, the interface groups (`ifgroups.ifgroupentry`), and
  `dnsmasq` (DHCP ranges and reservations).
- VLAN, port, and addresses: `ifconfig`. DHCP range and reservations: Dnsmasq's
  settings. All read every five minutes, and again when the page opens if older than a
  minute.
- What each network may reach, and which networks may reach it: the `can_reach` and
  `reached_from` lines in the settings file, shown as written. Working them out from the
  rules is hard (first match wins, and aliases, ports, and floating rules all change the
  answer), and a wrong answer on a security display is worse than none, so they are
  documentation of each network's design: the internet, the other networks, and the
  firewall's services, with `reached_from` naming only networks. Exceptions for a single
  device or port, and device names, stay off the page. Whoever changes the design
  changes these lines in the same edit.
- The firewall rules, read for the internet route below and for the probe and
  kill-switch rules: `pluginctl -g OPNsense.Firewall.Filter.rules.rule` (checked), which
  returns the rules made on the Firewall > Rules page and through the API alike (both
  are stored in the same place). Built-in rules (anti-lockout, DHCP, default deny) are
  generated rather than stored, so they aren't there. Disabled rules are skipped.
- How each network reaches the internet, so that a fired kill switch shows the right
  tunnel down on page 1, and for `--check` (page 5 leaves it to the reach list): the
  `gateway` field of the first rule that decides where its internet traffic goes (a VPN
  tunnel's, or direct when empty), or none if that rule blocks or there is no such rule.
  The rules go in the firewall's own order: floating rules, then interface groups', then
  the network's own, each set by sequence, as OPNsense's `FilterRuleField` orders them
  (checked); a group's rules count for each member network. A rule decides only if it
  covers all of the network's IPv4 traffic to the internet: any protocol (or TCP/UDP), no
  ports, from any source or the network's own, to any destination or to everything but
  some addresses (such as "not the private ranges"), and not marked to let later rules
  match.
- The line saying what each network is for: the settings file.
- The devices on each network now: the ARP table, as for "Devices present" above, named
  from the DHCP leases and reservations; a device without a name shows by address. The
  list lives in memory only.

### DNS and DHCP
- DNS lookups per second and the share answered from memory, over the last minute:
  Unbound's running totals, `unbound-control -c /var/unbound/unbound.conf
  stats_noreset` (`total.num.queries` and `total.num.cachehits`; checked, and works with
  OPNsense's Unbound statistics turned off). Leave those statistics (Reporting > Unbound
  DNS) off: they store every lookup with the device that made it.
- DHCP addresses handed out: the current leases, from `/var/db/dnsmasq.leases` (the
  format OPNsense's own lease page reads; checked), or Kea's lease file. Kea adds a row
  for every renewal until its hourly cleanup, so the script reads only the file's header
  and its last 1 MB, which hold each lease's newest row.

### The box itself
- Processor load: `sysctl kern.cp_times`, each second.
- Processor temperature: `sysctl dev.cpu.0.temperature`, after turning on the thermal
  sensor in System > Settings > Miscellaneous (checked).
- Memory: `sysctl`, counting active, wired, and laundry pages, less ZFS's cache (which
  sits in wired memory and is given back when needed). Disk: `zpool list`, or `df` on a
  box without ZFS. Uptime: `sysctl kern.boottime`.
- NVMe drive temperature and wear: `nvmecontrol logpage -p 2 nvme0`.
- When the settings were last saved: the newest file in `/conf/backup`.
- Firmware: the version from `/usr/local/opnsense/version/core`, and updates waiting
  from `/tmp/pkg_upgrade.json`, which OPNsense's update check writes (checked). Until a
  check runs after boot, page 4 says so. Any account can make a file in `/tmp`, so the
  script reads this one only if it belongs to root.
- The last login: the newest web login ("Successful login for user ...") or SSH login
  ("Accepted ... for ...") in the audit log, `/var/log/audit/`, where OPNsense sends web
  logins and the system's login messages (checked). The script looks back a week. A
  failed login writes the user name as typed, which could be made to look like a
  login, so only a message that starts as one counts, and only from the program that
  writes it: `audit` for the web GUI, sshd for SSH.

## License

MIT; see [LICENSE](LICENSE). The Terminus font, which install.sh downloads and converts,
is under the SIL Open Font License 1.1, and its license text goes to the box with it.
