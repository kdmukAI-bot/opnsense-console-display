# Checks on the box

What to try on a box once the display is installed, with the command for each and what a
pass looks like. What the display reads was checked against FreeBSD's and OPNsense's
source for 26.7; these checks confirm it on a real box, whose version and settings may
differ.

Commands run on the box over SSH, as an admin user with sudo. A few checks need someone
at the screen; they say so. `<probe-uuid>` and `<kill-switch-uuid>` stand for the UUIDs
in the box's settings file.

To report a problem, give each check's number and pass or fail, and the output of any
that failed. Check 5's output is the most useful single thing to send, but it names the
box's networks and addresses: leave out what you'd rather not share before posting it
anywhere public.

## Before installing

1. **Python is there.**

   ```sh
   /usr/local/bin/python3 -V
   ```

   Pass: Python 3.8 or later.

2. **Nothing else uses the ninth console screen.**

   ```sh
   grep '^ttyv8' /etc/ttys
   ```

   Pass: no line, or a line whose fourth field is `off`. (install.sh refuses to install
   if it says `on`.)

3. **The palette is set.** The 16 tunables on System > Settings > Tunables, values in
   README.md under "The look" (`kern.vt.color.0.rgb` = `#0b0e14` through
   `kern.vt.color.15.rgb` = `#f4f6fa`). They take effect at the next boot.

   ```sh
   kenv | grep -c '^kern.vt.color.'
   ```

   Pass, after a reboot: `16`.

4. **The settings the display relies on.**

   ```sh
   sysctl dev.cpu.0.temperature
   ls -l /var/db/dnsmasq.leases
   sudo pluginctl -g OPNsense.Firewall.Filter.rules.rule | head -c 400
   ```

   Pass: a temperature in C (the thermal sensor is on); the lease file exists (Dnsmasq
   is the DHCP server); rules print as JSON, each with a uuid under `@attributes`.

## Install

From the machine the box is managed from, in this folder:

```sh
./install.sh DESTINATION SETTINGS_FILE
```

Pass: it ends with `console display installed and running on Alt+F9`. To take it off
again: `./install.sh --remove DESTINATION`.

## After installing

5. **Every source works, and the display understood the box.**

   ```sh
   sudo /usr/local/bin/python3 /usr/local/share/console-display/console_display.py --check --seconds 10
   ```

   Pass: every source line says `ok`; the networks, VLANs, colors, and tunnels match the
   box and its settings file; each network's `internet:` line names the route its rules
   give it (the tunnel, direct, or none); `probe rule: found on wan, logs: yes`;
   `kill switches: N named, N found` with the same N; no `WARNING` lines; and
   `screen: /dev/ttyv8 is 85 x 25 characters`. For a source that fails, run it again
   with `--debug` for the full error. The times beside each source go into check 13.

6. **The resolution the firmware picks.**

   ```sh
   grep -i 'VT(' /var/run/dmesg.boot
   ```

   Pass: `resolution 1024x600`. Anything else, report it: the text grid needs at least
   1020x600 (85 columns of 12 pixels, 25 rows of 24). A line like `VT(vga): text 80x25`
   means the console is in text mode, where vt(4) can't load a font or take the palette
   (it refuses fonts in text mode, checked in its source).

7. **The font loaded on the display's screen only.** Check 5's `screen:` line shows 85
   x 25, and:

   ```sh
   grep console-display /var/log/system/latest.log
   ```

   Pass: no `the console font did not load` and no `too small`. At the screen: the text
   is sharp, bars and charts have no gaps or `?` boxes, and the ✓, ✗, ●, and arrows show.

8. **The palette, at the screen.** Pass: the colors match the mockups in README.md (a
   near-black background, a dark blue header band, a gray footer band).

9. **The other console screens are unchanged, at the screen.** Press Alt+F1, then
   Alt+F9. Pass: Alt+F1 shows OPNsense's console menu in its usual small font with
   readable colors, the keyboard works there, and Alt+F9 brings the display back.

10. **The pages with the box's own data.**

    ```sh
    for n in 1 2 3 4 5; do sudo /usr/local/bin/python3 /usr/local/share/console-display/console_display.py --print $n --plain; done
    ```

    Pass: plausible values everywhere, device names from DHCP, and a dash only where a
    source has nothing yet. Page 4's DNS lines always show a dash here: `--print`
    samples for 6 seconds, and DNS is read every 10. Page 3's noisiest devices, once a
    logged block rule has stopped something, are the house's devices (or "other devices"),
    never an internet address, and each line of its feed says where the device tried to go
    and what for. Page 5 prints once per network.

11. **The keys, at the screen.** Pass: left and right flip through all five pages and
    the footer says it is holding; up and down on page 5 choose the network; after a
    minute without keys it goes back to page 1 and rotates through pages 1 to 4.

12. **What it writes.**

    ```sh
    sudo ls -la /var/db/console-display/
    sudo head -3 /var/db/console-display/known-devices.txt
    ```

    Pass: only `known-devices.txt`, one MAC address per line and nothing else. Check
    7's log lines name only a source or the screen, never a device or address.

## Measurements

13. **Processor and memory cost, at the lowest priority.** After the display has run 15
    minutes:

    ```sh
    sudo ps -o pid,nice,etime,time,rss,command -p "$(sudo pgrep -f 'python3 .*console_display.py' | head -1)"
    sudo top -b -o cpu 15 | head -25
    ```

    Both use sudo because a box with `security.bsd.see_other_uids` at 0 hides root's
    processes from other users. Pass: `NI` is 20; processor time (TIME) under 2% of the
    elapsed time (ELAPSED), so under 18 seconds after 15 minutes; RSS under 60 MB (in KB
    in that column). For comparison, the README's "Load" figures came from a box with
    little traffic through it.

14. **How long closed connections stay in the connection table.** The display samples
    the table every 5 seconds and adds each connection's growth to its device; a
    connection that closes stays in the table for its closed timeout, so the next sample
    still sees its last bytes.

    ```sh
    sudo pfctl -st
    sudo /usr/local/bin/python3 /usr/local/share/console-display/console_display.py --check --seconds 300 | grep 'in the sample'
    ```

    Pass: `tcp.closing`, `tcp.finwait`, `tcp.closed`, `udp.single`, `udp.multiple`, and
    `other.single` are each 10 s or more; and in the 5-minute sample (the "traffic in
    the sample" line) the connections' share of the networks' traffic is 80% or more
    each way. Report the timeouts, the `adaptive.start` and `adaptive.end` lines (above
    `adaptive.start` connections, pf shortens every timeout), and both percentages.
    Also report the "internet in the sample" line's two percentages, the devices'
    traffic with the internet against the internet port's counters. They have no pass
    mark, since the firewall's own traffic and the tunnels' overhead keep them under
    100%, but page 1 splits the day's internet totals by network in those shares.

15. **Rule counters across an Apply, with "Keep counters" ticked** (Firewall > Settings >
    Advanced). Apply on the Rules page runs `configctl filter reload skip_alias`; this
    does the same:

    ```sh
    sudo pfctl -vsr | grep -A1 '<probe-uuid>'
    sudo configctl filter reload skip_alias
    sleep 5; sudo pfctl -vsr | grep -A1 '<probe-uuid>'
    ```

    Pass: `Packets` after the reload is not lower than before. Repeat with a
    `<kill-switch-uuid>`. If they drop to zero, the display still works (it treats a
    drop as a restart), but report it.

16. **The probe count follows the log.**

    ```sh
    sudo grep -c '<probe-uuid>' /var/log/filter/latest.log
    ```

    Note this and page 2's probe count, wait 5 minutes, and note both again. Pass: both
    grew by the same amount, give or take a few. (The log counts since midnight, the
    display since it started, so only the growth compares.)

## Over the next day

17. **Restarts.**

    ```sh
    sudo pkill -f console_display.py; sleep 40; sudo pgrep -f 'python3 .*console_display.py'
    ```

    Pass: with the display showing, the screen moves to the console menu, then a process
    is back within 40 seconds and the screen moves back to the display. Run it again with
    the screen on Alt+F1: it stays there throughout.

18. **A reboot**, after the rest pass. Pass: at the end of boot the screen switches to
    the display on its own, and Alt+F1 gives the console menu. No mouse pointer sits in
    the middle of the screen, on the display or on Alt+F1 (within a minute of the
    display starting).

19. **Midnight.** The next morning. Pass: page 2's probe count started over at midnight
    and still grows (the firewall log moved to a new file at midnight); page 2's and page
    3's hour-by-hour charts and rankings started over; and page 1's "today" totals did
    too.

20. **Page 4's lines against their sources.**

    ```sh
    date
    ls -lt /conf/backup | head -2
    sudo grep -E 'Accepted|Successful login' /var/log/audit/latest.log | tail -1
    ls -l /tmp/pkg_upgrade.json
    mount | grep ' on /var/log '
    ```

    Pass: the header's clock matches `date`; "settings saved" matches the newest backup;
    "last login" matches the newest login line (try one if there is none); after System >
    Firmware > Status > Check for updates, the firmware line says up to date or how many
    updates wait (before any check since boot it says "not checked"), and `ls -l` shows
    the status file belongs to root (the display ignores it otherwise). If `/var/log` is
    a memory disk (`tmpfs`, OPNsense's "/var/log RAM disk" option), "last login" knows
    only logins since the last boot and says "none in the last week" before the first
    one; that is expected.
