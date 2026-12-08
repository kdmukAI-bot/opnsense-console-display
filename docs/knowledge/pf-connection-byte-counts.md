# Per-device byte counts from pf's connection table

The display totals each device's traffic from `pfctl -vss`, the firewall's table of
connections ("states"). Three things about that table decide how the counting has to
work. All three are from pf's source (FreeBSD's `sys/netpfil/pf/pf.c` and
`sbin/pfctl/pf_print_state.c`, as OPNsense 26.7 builds them).

## A connection through the firewall is in the table twice

A connection from a device to the internet makes one state as it comes in on the
device's network and another as it goes out on WAN (where the address translation
shows). pf looks states up by a key whose address order depends on the direction, so
the outgoing packets don't find the incoming state, and each state counts the
connection's bytes in both directions on its own interface. Adding up every state
counts every forwarded connection twice.

The display counts only the inbound states. Each forwarded connection has exactly one,
on the interface it arrived on. A connection between two of the house's networks also
has one inbound state, on the starting device's network. The display's device totals
leave such connections out, since a device's upload there means what leaves the house,
but its house-wide sampled total (what `--check` compares with the interfaces' counters)
credits both ends from that one state: one device's upload is the other's download, as
each interface's counters see it.

## How to read a state's line

```
all tcp 93.184.216.34:443 <- 10.0.100.20:51000       ESTABLISHED:ESTABLISHED
   age 00:10:00, expires in 23:59:59, 812:977 pkts, 98234:1203344 bytes, rule 12
```

- An inbound state prints as `destination <- source`, with the side that started the
  connection on the right. An outbound one prints as `source -> destination`.
- An address in parentheses after one of them is the other side of an address
  translation. For an inbound state the address before the parentheses is the inside
  one.
- `bytes` is `A:B`, where A counts packets travelling the way the connection started
  (from the starter) and B the replies. So for the line above the device at
  10.0.100.20 uploaded 98,234 bytes and downloaded 1,203,344.
- The first word is the interface, or `all` for a state not bound to one.

## Closed connections linger

A connection that closes stays in the table until its closed timeout runs out
(`pfctl -st` lists them; pf's defaults in `sys/netpfil/pf/pf.h` run from 30 seconds, for
one-way UDP, to 15 minutes, for half-closed TCP; OPNsense's optimization setting can
change them). Sampling the table more often than that sees each connection's final byte
counts. A connection that both opens and closes between two samples still shows up in
the next one, as a new state whose whole count is new.

Two cases do slip through: a state that expires before the next sample (only if the
timeouts are shorter than the sampling interval, which pf's adaptive timeouts can cause
when the table is nearly full), and traffic that never makes a state, such as blocked
packets and broadcasts. That is why per-device totals add up to a little less than the
interfaces' own counters.
