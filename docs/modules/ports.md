# ports module (screen 4)

Every open port of this machine, in and out, by program. `modules/ports/`, accepted list
`core/ports.py`. Like `ss -tnulp`, plus: whose it is, expected or NEW, and the outgoing
side with the flows that closed before ss ran.

## Sources

- `ss -tunaeH --cgroup`, every 5 s, as user sectop, no privilege. Also at once when a log
  line comes whose socket is not known yet (`peek`, at most 4 a second). Program = the
  systemd unit of the socket (docs/modules/firewall.md, Program name; GNOME Shell's shared
  cgroup the same way). User = the socket's uid (ss leaves uid 0 out).
- hostfw's log lines of allowed new flows (`HFW-OUT-NEW`, `HFW-OUT-ROUTER-ADMIN`,
  `HFW-OUT-LAN-ALLOW`, `HFW-OUT-LAN-SCAN`, `HFW-FWD-VM-NEW`) from core's journal follower.
  Blocked lines are not here (firewall screen).
- The kernel part (optional, docs/flows.md): every connect, first datagram, bind and listen
  with its program. It names what ss came too late for, says which program it was in a
  terminal or a login session (`vte-spawn/curl`, `session/dnf5`), and shows ports that were
  open between two reads. Names of program files: the OS image, else the audit log's records
  of program starts. A line or a socket that has no event yet waits up to 4 s for it.
- `/proc/sys/net/ipv4/ip_local_port_range`: from which port the kernel picks by itself.

## in box

TCP listeners and unconnected UDP sockets. One row per protocol + port + open to + program
+ user.

| column | value |
|---|---|
| open to | `ANY` every interface, `ANY on <iface>`, `addr` one address of this machine, `loopback` programs on this machine only. What the socket allows: hostfw and firewalld still decide |
| owner | `system` a system account, `mine` a person's account (uid 1000-60513), `vm` a VM's process (machine.slice) |
| state | `expected`, `NEW`, `NEW closed` (kept an hour), `not set` (no list yet) |
| seen | since when sectop sees it (its start at most) |

- A port the kernel picked (UDP; TCP only on loopback) is one line `random`: another number
  at every start (VPN tunnel, dnsmasq queries). A UDP client waiting for one answer looks
  the same as a server, so it shows after 10 s, and is never red. TCP open to the network
  keeps its number: that is a server.
- Opened and closed again between two reads: `NEW closed` too (with the kernel part; not for
  ports the kernel picked).
- Detail: sockets, connections accepted now, program file, unit, first / last seen, what to
  run.

## out box

One row per program + user + remote port. Remote UDP ports from 1024 up are one line
(`udp/1024+`; the detail lists the last 10): calls and VPN relays use a new one each time.

| column | value |
|---|---|
| via | interface, `tunnel` = the VPN; learned from log lines, `-` not known yet |
| open | sockets now |
| flows | allowed new flows logged since sectop started |

- Detail: the last 100 servers, newest first, and the program file.
- Left out: sockets to loopback, connections accepted by a listener (in box, `connected`),
  packets with no socket owner (the kernel's own).
- Name of a line without a socket: the socket up to 30 s before, else the kernel part's event
  (same protocol, server, port and user, the last one before the line), else the only program
  running as its uid (detail: guess), else `?`.
- Without the kernel part, `?` = the flow was over before ss could read its socket. journald tells its readers about
  new lines at most every 250 ms (v259, journald-manager.c POST_CHANGE_TIMER_INTERVAL_USEC),
  so `peek` comes up to about 0.3 s after the packet. Host 2026-12-23, flows named of 5: UDP
  open 1 s 5, 0.3 s 1, 0.1 s 0; TCP open 0.1 s after the connect 5, closed at once 0. In
  normal use before `peek`: 1 of 311 without a name. The detail lists the programs that run
  as that user now. No program is guessed from the address: a
  wrong name would hide a new program behind an accepted line.

## Colours, alerts

| what | severity |
|---|---|
| NEW port open to the network (`ANY`, `addr`) | crit |
| NEW port on loopback, NEW `random` | warn |
| program on a NEW remote port | warn |
| list not usable, ss failed | warn, nothing judged from it |
| kernel part silent, a hook dead, events lost, somebody touched it | crit (docs/flows.md, Alerts) |

Alerts are held 10 min. Basis: CIS Controls v8.1 4.8 (unneeded services) and 13.6
(network flow collection), ATT&CK T1571 (non-standard port), T1205. The colours are my own
choice, not from a standard.

posture `listeners` (docs/modules/posture.md) stays: its own allow list in posture.toml, no
loopback, every 5 min. A new port open to the network shows in both.

Colours of a calm row (`_roles`): cyan = numbers, `expected`, `tunnel`; pink = `mine`, `ANY` /
`addr`, an interface that is not the tunnel; lavender = names, `vm`; grey = `system`,
`loopback`, `not set`. No list yet: `new -` in the titles and an info check `no_list`.

VM rows (`browsevm`, `vm:<name>`; docs/modules/firewall.md, VMs): the user is the account the
VM's process runs as on this host; the programs and users inside are not visible. `c` = the VM's
card. `vm`: the name is not known, no user and no card. On the accepted list a line with the
program `vm` covers every named VM (the detail says so), not `browsevm`; for a stricter list
accept the named rows and delete the `vm` lines.

## Accepted list

`/etc/sectop/ports-known.txt`, root:sectop 0640, written by `sudo ./install.sh
--ports-accept` only (docs/install.md, Ports). Never learned by itself: a program that is
there on the first day would be expected for ever.

    in tcp 53 loopback systemd-resolved systemd-resolve
    out tcp 443 - brave-browser alice

The user is part of a line: any user can name a unit of its own `systemd-resolved`.

## Limits

- Allowed by hostfw without a log line: DNS to the tunnel's resolver, the tunnel itself, the
  VPN app's API. They show only while ss sees their socket.
- The host's network namespace only. Sockets inside other ones (sandboxes, containers with
  their own network, VMs) are not in ss; a VM's allowed flows show from the log.
- tcp and udp only: no ICMP, no raw or packet sockets.
- Without the kernel part: a command in a terminal shows as `vte-spawn` (ss -p would need
  CAP_SYS_PTRACE), and a listener that opened and closed between two reads (5 s) is not seen.
- One program name covers everything in its unit: an accepted browser line is quiet for
  whatever runs inside that unit.
- Outgoing rows start empty at every start of sectop (max 400 lines, the expected idle
  ones go first; rows on the screen 200, alerts 50, the title says how many more).
