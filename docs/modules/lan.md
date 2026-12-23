# Module lan (screen 1, firewall)

The network this laptop is on: is the router still the one I trust, does a second device
answer for it, does a second DHCP server hand out addresses. Two of the four red alerts
of the network detection design (2026-11-24: tunnel leak, rogue DHCP, router MAC change, scan of this
laptop; the other two are Suricata rules, docs/modules/ids.md).
Code: modules/lan/__init__.py (collector), core/lan.py (reading, ids, accept),
core/idsd.py + core/eve.py (DHCP answers counted by sectop-ids.service),
core/lanwatch.py + core/lanparse.py (devices: sectop-lanwatch.service, below),
core/lanrules.py (attack rules, below).
Tests: tests/test_lan.py, tests/test_landev.py, tests/test_lanrules.py.

## What it can see (and cannot)

- On Wi-Fi the laptop sees its own traffic, broadcasts and the ARP / DHCP traffic that
  reaches it: not other devices' private traffic. An attacker on the same network who
  poisons this laptop's ARP cache changes the MAC this laptop has for the router: that
  is what this box watches.
- First visit of a network: nothing to compare with. The first MAC seen is trusted for
  this run only (trust on first use) until the network is accepted.
- Answers to other devices are seen only when they are broadcast (DHCP answers sent to
  a client's own MAC on Wi-Fi are not).

## Sources

All read only, every 5 s, in the collector (user sectop, no capability, no network):

| what | source |
|---|---|
| uplink + router | `/proc/net/route`: the IPv4 default route with the lowest metric, not on a tunnel (`wg*`, `tun*`) or a bridge (`virbr*`, `br-*` ...); subnet = the connected route on that device holding the router's address. Main table only: Mullvad's routes are in its own table |
| router MAC | `/proc/net/arp`: complete entries (ATF_COM), router address on the uplink device |
| own addresses | `/proc/net/fib_trie`: `/32 host LOCAL` |
| Wi-Fi name | nl80211 over generic netlink (`NL80211_CMD_GET_INTERFACE` dump, the question `iw dev` asks; no privilege needed; `AF_NETLINK` is allowed in sectop.service) |
| port scan results | `/var/lib/lan-scan/summary.json` (root:sectop 0640, no MAC), written by `tools/lan-scan.py --ports` of the hardening repo (remembered networks only, docs/lan-scan.md there): the last scan per network and device. This network's entry = same router address and same router tag (SHA-256 of `lan-scan-router1:` + the router's MAC from the ARP table, first 16 hex digits; both repos test the same value). Read again when the file changes; a bad file (owner, mode, JSON) = a note row |
| the router's own list | `/var/lib/lan-scan/router-devices.json` (root:sectop 0640), written by `tools/lan-scan.py --router-tool` of the hardening repo after a successful run of a local router tool (docs/lan-scan.md there): per network the devices the router listed as connected (address in this subnet, MAC, the name set on the router, link `2.4GHz 5GHz 6GHz wifi lan -`, a letter per Wi-Fi network, never its name), the count of devices it remembers but that were not connected, the time. Same network match as the port scan results. Every field checked again (core/landev.py check_router); a bad file = a note row |
| DHCP answers | `/run/sectop-ids/summary.json`, part `dhcp`: sectop-ids counts Suricata's DHCP records per interface + server (src_ip of the answer: Suricata writes DHCP records in packet direction), hour buckets, last 24 h. Suricata's DHCP logging (not `extended`) writes ACKs only: one per lease and renewal |

## Privacy

- A Wi-Fi name never leaves the collector process, and the router check keeps no MAC:
  both go into HMAC-SHA256 with a local key, only the result is kept.
  - network id = HMAC(key, `net1` kind Wi-Fi-name subnet router-address); kind wifi /
    cable (no Wi-Fi name: cable).
  - router id = HMAC(key, `mac1` MAC)
- The box and the alerts show the first 8 hex digits of the network id, the router's
  address (a private address) and the device name. Never a Wi-Fi name. A MAC only in the
  devices box: its detail (the devices on my own LAN, local, my decision 2026-11-29)
  and its MAC column (2026-12-02); never in another box, an alert
  or the lan box.
- `/etc/sectop/lan.key`: 32 random bytes (hex), root:sectop 0640, made by the first
  accept. Without it the ids are made with a random key of this run (not kept).
- `/etc/sectop/lan-known.txt`: `<network id> <router id> <date>` lines, root:sectop
  0640. Both read with the config's file checks (root-owned, not group / other writable,
  no symlink), read again when they change.
- DHCP: the client's MAC, address, name and id in Suricata's record are never read
  (core/eve.py `parse_dhcp`).

## Rules

| what | sev | alert |
|---|---|---|
| router MAC not one accepted for this network | crit | `gw_changed:<id8>`, held 1 h after the last time it was seen |
| network not accepted: router MAC not the first one seen for it since sectop started | crit | same |
| the router's MAC also in the ARP table for another address on the uplink (one device answering for two) | crit | `mac_dup:<address>`, held 1 h |
| DHCP server on the uplink that is not the router | crit | `dhcp_rogue:<iface>:<server>`, event check (`at` = its newest answer), count = new answers, held 1 h |

Alert detail (2026-11-28): box = its row (`lan|router MAC`, `lan|same MAC`,
`dhcp|<iface>|<server>`), why = what it can mean, check = what to look at (the router's
label / page, `ip neigh`, `dhcp_ok`, the accept command).
| DHCP server on a VM bridge (`virbr*`) that is not this host | crit | same |
| VM bridge DHCP answer from before sectop started, bridge down now | info (row) | none |
| network not accepted yet | info (row) | none |
| a Wi-Fi name / file / summary that cannot be read | warn (row, header) | none |

- VM bridge DHCP (2026-12-03): a bridge and its address exist only while its VMs run,
  so a new answer (at most 5 min old) is judged against this host's addresses at that
  moment and the verdict is kept: the bridge's own dnsmasq stays `this host (its VM
  bridge, checked when it answered)` after the bridge is gone; a foreign answer stays
  red. An answer sectop never saw new: red while the bridge is up and the server is not
  this host's address, `not checked` (info) while the bridge is down.
- Uplink DHCP: only answers since this network came up count (minus 60 s: the answer
  that brings a network up comes before its route). An answer from before (another
  network on the same device) is shown as `before this network (not checked)`.
- Fine besides the router (a Pi-hole, a second router): `[modules.lan] dhcp_ok =
  ["<address>"]` in `/etc/sectop/config.toml` (max 20).
- Router MACs seen per network are kept for this run of the collector (max 20 networks):
  the `MACs seen` row stays red for the run once an untrusted one was seen.

## Accept

On a network I trust (my own, or the owner agrees), when no attack is suspected:

    sudo ./install.sh --lan-accept

Root-owned code (`/usr/local/lib/sectop/bin/sectop-lan --accept`, core/lan.py accept())
reads the same sources, shows the network id, the router's address and whether this
router is already accepted, then asks `1 accept / 0 stop` (numbered, asked again on a
wrong answer, 3 tries). 1 = the pair (network id, router id) is added to the list; the
first accept makes the key. More than one router per network is fine (a replaced
router: accept the new one; the old one stays accepted). The collector reads the list
at its next collect.

## My devices

The devices box lists what sectop-lanwatch sees on this network (section below). To mark
the devices I know as mine on a network I trust, when they were all seen:

    sudo ./install.sh --lan-devices-accept

Root-owned code (`sectop-lan --devices-accept`, core/landev.py accept_devices()) needs
the key (the router's accept first), reads the listener's file (owner sectop-lanwatch,
the same network as now, at most 90 s old), shows every device (number, mine / NEW,
address, MAC, name (the router's name first), protocols, router), then the devices only
the router's own list has (`router list only`), then asks `1 accept the NEW ones / 0 stop`.
`/etc/sectop/lan-devices.txt` (root:sectop 0640): `<network id> <device id> <date>`,
device id = HMAC(key, `mac1` MAC), no MAC / name / address. A device I do not know: not
accepted; the router's client list shows and blocks it.

| devices box | rule |
|---|---|
| a device not in my list, on a network that has a list | yellow row `NEW`, lan row `N NEW` yellow, header `N NEW`; one yellow alert per network `new_device:<id8>` (count = devices new since the last collect) |
| no list for this network | `seen`, info hint with the accept command |
| a device with the router's address that is not the router's MAC | `claims router` (never `router`); the accept lists it as `CLAIMS the router's address: not the router, do not accept` |
| a device only the router's own list has (quiet, or on another Wi-Fi of the router) | its own row: how `router`, last = the time of that list; `NEW` on a network with a list, like any other device (2026-12-02) |
| a device whose IPv4 is outside this subnet | `other net`: another network (a guest Wi-Fi) whose broadcasts reach this one; no scan from here |

## Boxes

| box | rows |
|---|---|
| lan | network (kind + id8), router (address, device, subnet), this laptop (its own address(es) in that subnet from fib_trie + the device; none found: info row), router MAC (accepted + date / not accepted yet / CHANGED), MACs seen this session (how many not trusted), same MAC (another address with the router's MAC), accept hint, port scan (last scan of this network: date, devices, open ports, high / medium risks; none: the command; yellow when a high risk is open), scan due (accepted network, last port scan 30 days ago or more: yellow row + alert `scan_due`, a reminder; nothing scans by itself, 2026-12-23), router list
(only once lan-scan's router file exists: time, devices connected then, remembered but not
connected (a number only); none for this network: the list is from another network,
the command for home), devices (`N seen since`,
`(K from the router list only)`), attack rules (N red, M yellow / none hit / not watched; enter: every rule, its state, why, what to check), DHCP 24 h (servers, rogue), notes |
| rules | only when a rule hits (attack rules, below): last, rule, ATT&CK, what (the device as `device <id8> (<address>)`, never a MAC). Worst first. Enter: rule, what, its counters, colour, why, check, source, alert yes / row only |
| ports | only when this network has a scan: one row per device: scanned, address, device (router / maker), open, risky; yellow = a high risk, white-ish info = medium. Enter: device, OS guess, scan date + plan, open ports (service, product; 16 shown, the rest in the report on the host), UDP open\|filtered count, change since the scan before (new open ports yellow), each risk with "what to do". No alert: a scan is a snapshot the owner runs, not a live event |
| devices | from the lan listener, newest first, then the devices only the router's own list has (by address): last seen, address (this subnet first), MAC, name (the name set on the router, then mDNS friendly / instance name, DHCP host name, NetBIOS, mDNS host, then the model), maker (OUI list; random MAC), how (protocols; `router` = in the router's list), is (router / mine / NEW / seen, other net, claims router), signs (rules that hit this device: arp, dhcp, names, ipv6, name, ids; the row takes the worst colour). Enter: status (mine since / NEW + what to do), signs (each rule hit, Suricata alerts from its addresses with the 3 worst rules), device id (8 hex), MAC, maker, router list (name, link, net letter, time; only there: why), addresses, other net, IPv6, names with how, model, server, web page (SSDP / WSD host:port), DHCP vendor / options, workgroup, announces (service types), asks for, seen (per protocol), first / last, its port scan (open, risks), the scan commands for its address (`sudo tools/lan-scan.py --ports <ip>`, `--thorough <ip>`, hardening repo, tty3) |
| dhcp | servers that answered in the last 24 h: last, 24 h, hour, where (interface), server, is (the router / this host / fine (config) / NOT the router / NOT this host / before this network / another network) |

Header: `Wi-Fi <id8>: router accepted | DHCP <n> server(s)`; `CHANGED` / `ROGUE` when red.

## Devices: the lan listener (sectop-lanwatch.service)

Who is on the network, from what devices say to everyone (passive discovery, NIST SP
800-115 s.4; the arpwatch precedent). Listen only: never a frame sent.
Code: core/lanwatch.py (socket, filter, device list, file), core/lanparse.py (parsers).
Tests: tests/test_lanwatch.py (filter in an interpreter and, as root, in the kernel on
`lo`), tests/test_lanparse.py (every protocol, odd frames, 4000 mutated frames).
Shown in the lan box (row `devices`) and the devices box (My devices, above).

- Socket: AF_PACKET on the uplink only (same choice as above: never a tunnel or a
  bridge), protocol 0 until the filter is attached and locked, then bound. A new socket
  and a new device list when the uplink device, router, subnet or Wi-Fi name changes
  (checked every 5 s; the Wi-Fi name only as a hash, in memory).
- Kernel filter (classic BPF, core/lanwatch.py `_program`): this host's own frames
  dropped (packet type OUTGOING, and PACKET_IGNORE_OUTGOING); kept: ARP, any frame sent
  to a group address (broadcast / multicast: what every device on the LAN receives),
  IPv4 UDP 67 / 68 sent to this host (DHCP). Everything else sent to this host stays in
  the kernel: this host's own traffic (the tunnel, the browser) never reaches the
  process. 2026-11-30: the first filter kept 7 group ports only; a TV that sent none of
  them (in hostfw's in_noise, not in the list) was missed.
- At most 2000 frames parsed per second (a broadcast storm), `CPUQuota=20%`,
  `MemoryMax=64M`.

| protocol | what it gives |
|---|---|
| ARP | address <-> MAC of every device that asks for an address (most ask for the router); gratuitous ARP; ARP sender != frame sender |
| DHCP (67 / 68) | client (chaddr, not the frame sender): host name (option 12), FQDN (81), vendor class (60, e.g. `android-dhcp-14`), parameter list (55, an OS fingerprint), requested address; server: who answers (frame MAC + address, option 54), the address given (ACK) |
| mDNS (5353) | host name (A / AAAA for its own address), instance names (`Living Room TV`), model (TXT `md` / `model` / `am` / `ty`), service types (`_googlecast._tcp`), what it asks for, names it answers for |
| SSDP (1900) | SERVER header (OS / UPnP stack), LOCATION host:port (an open HTTP port), device / service types (`InternetGatewayDevice` = UPnP on the router) |
| NetBIOS-NS (137) | names a device registers (host, workgroup), names asked, positive answers |
| LLMNR (5355) | names asked (`wpad`), names answered |
| WS-Discovery (3702) | Hello / Probe: device types (`NetworkVideoTransmitter` = an IP camera, printers, computers), XAddrs host:port. Regular expressions on 4 KiB, never an XML parser |
| ICMPv6 | router advertisements (sender, lifetime, prefixes, DNS servers), NS / NA / DAD addresses |
| anything else to a group address | the sender (MAC, address) + a tag: `igmp` / `mld` with the groups it joins, `udp` with `udp/<port> to <group>` (a vendor's discovery port), `ip` (`ip proto ...`, fragments), `l2` (LLDP, IEEE 1905 mesh, STP / LLC, other ethertypes). No payload |

File: `/run/sectop-lanwatch/devices.json` (0640 sectop-lanwatch:sectop-feed, dir 0750;
replaced whole, every 2 s when something changed, else every 30 s):
- `up` (dev, gw, subnet) or null + `note`; `since` = this network's list started
- `stats`: frames, parsed, bad, skipped (rate), kernel packets / drops, per protocol
- `devices` (max 256, newest first; the oldest goes): mac, random (locally administered
  bit), first, last, n, how (per protocol), ips (max 8, also other subnets: a guest
  network whose broadcasts reach this one), ip6, names [name, how], info (model, server,
  location, vendor, prl, workgroup, wsd), tags, asks
- `rules` (counters for the attack rules): flips (an address with 2+ MACs), claims (a MAC
  with 2+ addresses, last hour), garp (per MAC: last hour, most in 60 s), mismatch (ARP
  sender != frame sender, max 256 senders), dhcp_servers,
  dhcp_discover (per minute: count, distinct MACs; now and max of the last hour),
  answers (per device + protocol: names answered, with the address), ra (router
  advertisements per sender)

Names from the network are hostile: control / format characters (bidi, zero width)
removed, max 64 characters, max 16 per device. The UI sanitizes again.

Limits:
- Only what reaches this laptop: broadcasts, multicasts, ARP. A quiet device (asleep, no
  broadcast) is not seen; a device behind client isolation is seen only through what the
  router passes on (some routers pass a guest Wi-Fi's mDNS / SSDP to the main one, but
  not its ARP replies). The router's client list stays the full list.
- A phone with a random MAC per network shows as a new device when it changes its MAC.
- Kept since the network came up (or the unit started): /run, gone at reboot. The
  accepted device list (My devices) is the lasting part.

## Attack rules

What a device on the LAN can do to this network and its devices, from what reaches this
laptop (the plan of 2026-11-29: the techniques security vendors see most, MITRE ATT&CK).
Code: core/lanrules.py (pure: counters + devices -> findings; every field of the
listener's `rules` part checked again, bad parts dropped), modules/lan (alerts, rules
box, device signs). The help (`?`) lists every rule with its colour. Enter on the lan row
`attack rules` (2026-12-01, like hostfw's `rules` item) lists every rule with its state now
(quiet / HIT n (rules box) / not watched), its colour, why it exists and what to check.

Red = act now (an attack technique plainly at work), yellow = look at it (unusual, can
be harmless). Each hit: state check `<rule>:<device id8 | address | network id8>`, held
10 min (the counters look back one hour), `box` = its rules box row. A device is named
`device <id8> (<address>)`: no MAC in an alert or the rules box (the devices box has a MAC
column, 2026-12-02). The router's MAC
for the rules = the router MAC row's trusted one (accepted, else the first seen this
run); not known yet: the rules that need it wait (lan row says so).

| rule | ATT&CK | what | colour |
|---|---|---|---|
| arp_router | T1557.002 | another MAC claims the router's address while the router does (both within 5 min) | red |
| arp_flip | T1557.002 | an address claimed by two MACs at the same time (a later device with an address the first left: fine, DHCP reuse) | yellow; red when one is the router's MAC |
| arp_claims | T1557.002 | one MAC claims 3+ addresses of this subnet in the last hour | yellow; red: the router's MAC with 2+ |
| garp_burst | T1557.002 | 10+ gratuitous ARPs in 60 s from one MAC (RFC 5227: a host announces twice; spoofing tools every 1-2 s) | yellow |
| arp_forged | T1557.002 | ARP sender MAC != frame sender (a Wi-Fi extender / mesh node that translates MACs does this too) | yellow |
| dhcp_server | T1557.003 | a DHCP OFFER / ACK / NAK from a MAC that is not the router's: address in this subnet or the router's address | red |
| dhcp_server | T1557.003 | the same, server address of another network (a guest Wi-Fi's own server whose answers the router passes on?) | yellow |
| dhcp_starve | T1557.003 | DISCOVERs from 20+ distinct MACs in one minute (last hour) | yellow; red at 60 |
| name_poison | T1557.001 | a device answers (mDNS / LLMNR / NBNS, sent to everyone) for wpad, or for a name another active device owns, pointing it to itself (Responder) | red |
| name_poison | T1557.001 | a device answers for many names: mDNS 10, LLMNR / NBNS 3 | yellow |
| ra_rogue | T1557 | IPv6 router advertisement with a router lifetime from a MAC that is not the router's | red; yellow when the MAC is next to the router's (same first 5 bytes: its other interface?) |
| ra_rogue | T1557 | lifetime 0 but a DNS server (RDNSS) from a non-router | yellow (lifetime 0 without DNS: a smart-home hub, not counted) |
| new_device | inventory | devices not in my list on a network that has one | yellow, one alert per network |
| name_change | inventory | a device of mine announces a second name of one kind (DHCP host name, mDNS host, NetBIOS) | yellow row, no alert |
| mac_flood | T1557 | 20+ new MACs within 10 min (list older than that), or the listener's list full (devices pushed out) | yellow |
| ids_signs | T1046 T1190 T1210 T1110 | Suricata alerts (ids box) whose source is the device's address: scans, exploits, brute force, malware traffic toward this laptop | the alert's own colour, on the device; no second alert (the ids box has it) |
| risky_ports | T1190 surface | a high-risk open service in the last port scan | yellow row, no alert (a snapshot) |
| evil_twin | T1557.004 | fake access point with my Wi-Fi name | not watched yet (needs a Wi-Fi scan) |

- Not twice: a DHCP server the Suricata rule (`dhcp_rogue`) already flags is skipped by
  `dhcp_server`; `dhcp_ok` in the config counts for both.
- Thresholds are sectop's own design unless a source is named; they are constants at the
  top of core/lanrules.py.
- Limits: only what reaches this laptop (broadcasts, multicasts, ARP, DHCP to this host).
  LLMNR and most NBNS answers are sent to the asker only: not seen. DHCPv6 (mitm6's main
  way) is not parsed. A spoofer that copies the router's MAC exactly is caught by the
  router MAC rows, not here. Names and MACs are what devices claim, not proof.

## Limits

- Trust on first use: an attack already running at the first visit of a network is
  learned as normal for that run (and accepted, if I accept then).
- Same Wi-Fi name, same subnet, same router address on two networks: one network id.
  Each router accepted for it is fine there.
- No Wi-Fi name readable (nl80211 error, shown as a note): ids from subnet + router
  address only, so two networks with the same router address look the same.
- IPv4 only (IPv6 is off on Wi-Fi / cable in silverblue-privacy-hardening).
- Rogue DHCP that answers only clients' own MACs on Wi-Fi: not seen. Suricata
  `extended` DHCP logging would add offers (seen at this laptop's own connect even when
  the rogue server loses the race), with more data about other devices: not on.
