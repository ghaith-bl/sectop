# sectop

Terminal security dashboard for my Fedora Silverblue workstation: firewall and VPN
traffic per program, root commands, logins, kernel events, logs, and whether my
hardening baseline still holds. Like btop, but for security. Python 3 stdlib only
(curses, tomllib), no third-party packages, nothing runs as root.

> **Status: built for one machine, not production ready.** It reads what
> [silverblue-privacy-hardening](https://github.com/ghaith-bl/silverblue-privacy-hardening) sets
> up on my laptop: its audit rule keys, its nftables table `hostfw`, its posture
> baseline, Mullvad VPN. On another host many boxes stay empty and many posture checks
> fail. Other distros, no VPN, no hostfw: not supported (maybe later). Read-only: it changes nothing
> on the host. A local monitor: root can stop it ([Known limits](#known-limits)). No
> warranty (GPL-3.0, sections 15-16). Security issues: [SECURITY.md](SECURITY.md).

## Screenshots

The text console (tty3, 2026-12-04) as SVG: its screen memory (characters and colours),
nothing drawn by hand. Public IPs masked by sectop (key m). Masked before writing: the
tunnel's inside address, MACs, network names, the devices box's MAC, name and maker
columns, the admin's login name.

| | |
|---|---|
| 1 firewall | ![firewall screen](docs/img/screen-1-firewall.svg) |
| 2 security | ![security screen](docs/img/screen-2-security.svg) |
| 3 processes | ![processes screen](docs/img/screen-3-processes.svg) |
| 4 ports | ![ports screen](docs/img/screen-4-ports.svg) |
| alerts (`!`) | ![alerts view](docs/img/screen-4-alerts.svg) |

The ports picture is newer (2026-12-26) and not from my machine: the same program with
made-up data (documentation addresses, user alice), one new port in and one out, the rest
on the accepted list ([docs/modules/ports.md](docs/modules/ports.md)).

## Requirements

- Linux with systemd + journald, `systemd-journald-audit.socket` enabled (audit records
  are read from the journal only)
- Python >= 3.11 (tomllib); CI tests 3.11 - 3.14
- auditd + the audit rules of silverblue-privacy-hardening (`audit-rules` section: keys
  root_cmds, user_emulation, kernel_modules, logins, identity, ...). Without them the
  security screen is mostly empty
- firewall screen: nftables (`nft`), iproute2 (`ss`, `ip`), hostfw from
  silverblue-privacy-hardening (firewall/), WireGuard tunnel (`wg`, kernel or userspace)
- posture checks call, if present: `firewall-cmd`, `nmcli`, `resolvectl`, `hostnamectl`,
  `rpm-ostree`, `systemctl`, `journalctl`; the policy (deploy/posture.toml) is my baseline
- install: git, sudo, systemd-sysusers; `restorecon` if SELinux is on
- a 256-color terminal (8 basic colors work)
- optional: the IEEE OUI list for MAC makers in the counter cards (package `hwdata` on
  Fedora / RHEL / Arch, `ieee-data` on Debian / Ubuntu); read offline, never online

## Security model

- Eight services (seven without Suricata, one more with the network watch), none as root: `sectop-net` (CAP_NET_ADMIN only, no network: `nft`,
  `wg`), `sectop` collector (group systemd-journal; no capabilities, no network),
  `sectop-ids` (only with Suricata: user sectop-ids, group suricata, reads eve.json read
  only, counts the alerts and DHCP answers for the collector; no capabilities, no network),
  `sectop-lanwatch` (user sectop-lanwatch, CAP_NET_RAW only: listens on the uplink for what
  LAN devices broadcast, through a kernel filter; receive only, no IP socket, writes to
  /run only),
  `sectop-system` (user sectop-system, CAP_DAC_READ_SEARCH only, no network: type, mode,
  owner and sha256 of the files outside the homes that make a program run by itself,
  never content; writes to /run only; optional Rust version in `watch/`, docs/install.md),
  `sectop-flows` (optional, docs/flows.md: reads what a small program in the kernel saw of
  every connection; user sectop-flows, no capability; its loader has three for a second per
  boot),
  `sectop-starts` (optional, docs/starts.md: sums up which programs and libraries start from
  places a user can write to; user sectop-starts, no capability, no network; its loader has
  two for a second per boot),
  `sectop-whois@` (dynamic user, network only, one RDAP lookup per connection),
  `sectop-user@<desktop user>` (no capabilities, no network, group sectop-feed only:
  names the processes in GNOME Shell's shared cgroup, display only),
  `sectop-home@<desktop user>` (user sectop-home, no capabilities, no network: names +
  metadata of the start places in the desktop home, never content; the desktop user
  cannot write its report)
- Two accounts supported (`--desktop-user`): the UI runs as the admin (text console),
  no sudo, reads only /run/sectop (group sectop) and validates every field before
  drawing it. The daily GNOME user holds no sectop group
- Posture: only the admin in wheel, sectop and mullvad (the install user, `"@admin"` in
  deploy/posture.toml)
- Code installed root-owned from git HEAD into /usr/local/lib/sectop; tests and
  fixtures stay in the repo
- Read-only: no blocking, no killing, no unit stops (planned last, behind polkit)
- Secrets in command lines masked; public IPs masked until key m
- Details: docs/architecture.md (Privilege split), docs/install.md

## Known limits

- Root beats it: sectop watches this machine from this machine. Root can stop its
  services, change its code in /usr/local/lib/sectop (AIDE of silverblue-privacy-hardening
  shows the change, if root leaves AIDE alone) or feed it false data. A stopped or stuck
  collector shows as "no update" in the UI
- Logs stay on this disk: no sealed journal, no log server off the host
- A flood of audit records (for example many setuid runs in a loop) can fill the
  kernel's audit backlog: records past it are lost, the kernel's `audit_lost` lines show
  in the kernel box. More journal lines between two collects than sectop's buffer holds
  (5000 kernel / audit + 5000 others): a warn row, never silent
- whois (key w) sends the address to a public RDAP server through the tunnel, only when
  asked
- Right after a boot the tunnel is often up before sectop starts: late replies from the
  VPN's own service inside the tunnel can then show as one warn alert (in_vpn) for a few
  minutes (0.2.2; at a connect while sectop runs they are info)
- Tested on one machine with silverblue-privacy-hardening; not tested end to end in a VM
  yet (0.2.2)

## Design

- core: config, module registry, safe subprocess runner, sanitizer, alert engine + noise list,
  collector (service), state file, screens, curses renderer (UI)
- screens: 1 firewall, 2 security, 3 processes, 4 ports. Each uses the whole terminal
  (docs/architecture.md)
- modules: collectors, return a JSON-serializable Snapshot
  (see docs/module-interface.md)
- collector = non-root service, UI = the admin user, no sudo. Neither runs as root
  (docs/architecture.md, Privilege split)
- alert bar on every screen (alert engine, warn / crit), key a acks what it shows
  (acked: out of the bar, counted on the right, dim in the alerts view)
- alerts box on screen 1: the open and held alerts of all screens, worst first; enter =
  what happened, why red / yellow, what to check, and the box line it came from
- !: alerts view, one box per severity (crit, warn, info) with every alert and every
  colored line of all screens, each line naming the box it came from
- public IPs masked by default, toggle with key m. The detail view (enter) shows them
- w: whois (RDAP) of the selected IP, by a socket service with its own dynamic user
- c: program card, every row of every screen that belongs to the selected row's program
  (firewall flows, root commands, logins, SELinux denials, logs)
- enter on a hostfw counter: its log card, every line it logged this boot as flows, then
  the packets of a flow, then every field of a packet (counted vs logged in the head)

## Modules

- firewall: hostfw mode + counters, kernel log (HFW-*), programs, peers (remote IPs),
  WireGuard (docs/modules/firewall.md)
- lan (screen 1): the router's MAC per network against the routers I accepted (ARP
  spoofing, a fake router), the router's MAC on a second address, DHCP servers that are
  not the router (rogue DHCP, from Suricata); devices box: the devices on this network
  (what they broadcast, plus the router's own list when the hardening repo's
  `tools/lan-scan.py --router-tool` ran) with MAC and name; a MAC only in the devices
  box, never a Wi-Fi name (docs/modules/lan.md)
- ids (screen 1): Suricata alerts counted per rule + source (docs/modules/ids.md)
- security: commands run as root after a login (sudo, pkexec, su, setuid programs), from
  the audit records in the journal, rated by `/etc/sectop/watch.toml` (crit / warn /
  info); auth box: sudo / su / unlock / polkit passwords, faillock locks, sudo refusals
  (docs/modules/security.md); kernel box: new taint bits, module loads / removals /
  blocked loads, SELinux denials, kernel log errors / warnings, new USB devices; logs
  box: journal errors / warnings and audit file watches grouped, noise rows dim
- posture: is my hardening baseline still true, checked every 5 min against
  `/etc/sectop/posture.toml` (SELinux, audit, firewalld, accounts, sysctls, LUKS,
  system image, listeners, kernel args, ...): pass / fail / accepted / unknown
  (docs/modules/posture.md)
- system (screen 3): cpu, load, memory, swap, pressure, disk io, /var + /boot space,
  temperatures; programs box (one row per program: cpu, memory, peaks), zombies and
  processes stuck in D state (docs/architecture.md, Processes screen)
- ports (screen 4): every open port, in (who listens, open to whom) and out (which program
  uses which remote port), system or mine, expected or NEW against the list I accepted
  (docs/modules/ports.md)

## Screen legend

Severity column (first column of every table, kv box and the events box):

| glyph | severity |
|---|---|
| `!!` | crit |
| `!` | warn |
| `i` | info |
| (empty) | ok |

The glyph says the severity without color (WCAG 2.2, 1.4.1 Use of Color). Colors are the
same on every screen:

| color | meaning |
|---|---|
| red, bold | crit |
| yellow | warn |
| blue | info |
| magenta | unknown (no data, module not loaded) |
| cyan | safe: ok values, allowed (firewall verdict), healthy state (table loaded, tunnel up, ...) |
| orange | a value at 75 %+ of its limit, before any warn |
| soft red | only blocked lines (a program or peer the firewall stopped) |
| soft yellow | blocked by hostfw (enforce) |
| dim | sudo / pkexec / su without a root command (sudo -k, sudo -l, denied sudo) |

Other colors only make a table easy to read: white frames, purple titles and headers,
lavender names, pink peaks, grey limits and notes (docs/architecture.md, Look). A warn /
crit row is one color; its detail (enter) shows the row and its problem lines in that
color. Tones carry a meaning, not a severity: crit stays red, warn adds bold. 256-color
terminal, else the 8 basic colors.

- Time in a row: age (`12s` `4m` `2h` `3d`); the detail (enter) shows the full local
  time. Paused: ages stay as they were at the pause.
- Table header: bold + underlined. Numbers and ages right-aligned.
- `[title]` in reverse: the focused box. Reverse line: the selected line. Dim: acked or
  held alerts, keys, hints, launch rows (above).
- Secrets in a command line (`--password` / `--token` / ... values, `user:pass@` in URLs,
  `*_PASSWORD=` / `*_TOKEN=` / `*_SECRET=`): `***` in rows always, in the detail while
  mask is on (key m shows them there).
- Top border right: `/ <filter>  <shown> of <all>`, detail search, `first-last/total`
  when the box is cut.
- `z`: the focused box alone on the screen (all rows, wide columns); `z` / `Esc` back.
- `?` (help): the keys, then what the ids colours, counts and rule groups mean.

## Verify a release

From v0.2.1 on, release tags are signed with an SSH key (ed25519) that only my admin
account holds (made and used on the text console, never in the desktop session). Take
the public key from GitHub, not only from this repository: a changed copy of the
repository could carry a changed key.

    curl -s https://api.github.com/users/ghaith-bl/ssh_signing_keys
    # its "key" value = the key in docs/allowed_signers (from v0.2.1 on)

Then, in the clone's top folder:

    git fetch --tags
    git -c gpg.ssh.allowedSignersFile=docs/allowed_signers verify-tag v0.2.1
    git checkout v0.2.1

`Good "git" signature for <...@users.noreply.github.com> with ED25519 key SHA256:...` =
this is the tag I signed, and what you check out is the tree I released. Commits are not
signed, the release tags are. GitHub shows the tag as Verified. How the tags are made:
`tools/release-tag.sh` in silverblue-privacy-hardening.

## Install

    git clone https://github.com/ghaith-bl/sectop.git && cd sectop
    sudo ./install.sh --check    # requirements only, changes nothing
    sudo ./install.sh --verify   # installed code = its git commit, nothing changed
    sudo ./install.sh            # git HEAD -> /usr/local/lib/sectop, users, units
    sudo ./install.sh --desktop-user <daily user>   # admin + daily account
    sudo ./install.sh --remove
    sudo ./install.sh --setuid-accept   # new setuid / setgid programs seen: on my list
    sudo ./install.sh --home-accept     # start places in the desktop home as now: accepted
    sudo ./install.sh --lan-accept      # this network's router: trusted (lan box)
    sudo ./install.sh --lan-devices-accept   # the devices seen now on this network: mine
    sudo ./install.sh --system-accept   # units, cron, PAM, ... as they are now: accepted
    sudo ./install.sh --sysctl-accept   # kernel settings as they are now: accepted
    sudo ./install.sh --ports-accept    # ports seen in and out: the ones I name are expected

First install: log out and in once (the sudo user joins group sectop).

Parts: sectop-net.service (nft / wg, CAP_NET_ADMIN only), sectop.service (collector),
sectop-whois.socket (RDAP), sectop-user@ (desktop user helper), sectop-home@ (home
watch), sectop-ids.service (Suricata's alerts, only with Suricata), sectop-lanwatch.service
(LAN broadcasts, CAP_NET_RAW only), sectop-system.service (start places outside the homes,
CAP_DAC_READ_SEARCH only), UI as the sudo user. Optional: sectop-flows.service (every
connection with its program, from the kernel: docs/flows.md), sectop-starts.service (programs
started from writable places: docs/starts.md).
See docs/install.md.

## Run

    sectop [SCREEN]     # firewall | security | processes | ports | 1-4

No sudo: collector, net unit and UI refuse to run as root.

## Tests

    python3 -I -m unittest discover -s tests -t .

CI (.github/workflows/check.yml), every push: tests on Python 3.11 - 3.14 as a user and
as root, ASCII-only source, `bash -n` + ShellCheck (warnings) on install.sh, private-info
check of the working tree (generic patterns, script from silverblue-privacy-hardening).

## Notes

- Test fixtures come from my own host, made with tests/journal_fixture.py (journalctl
  -o json -> fields kept, cursors renumbered, public IPs, MACs, names, ids, USB serials,
  wifi names, NetworkManager profile uuids, LUKS uuids masked). Usage in the file.
  Check the result before commit.
- Hand-written test lines use fake or documentation values only (MACs 02:00:00:...,
  IPs 192.0.2.x / 198.51.100.x / 203.0.113.x), never values copied from my host.

## Credits

- btop: ideas for the layout (boxes, screens, process view). No code taken; sectop has
  its own keys
- silverblue-privacy-hardening: the baseline sectop watches (same author)
- Design, code drafting, tests and documentation done with help from Claude. Every
  change was reviewed, run and verified on my own machine.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).
