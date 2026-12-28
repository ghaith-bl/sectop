# Install

sectop runs as separate parts (docs/architecture.md, Privilege split):

| part | user | rights | writes |
|---|---|---|---|
| sectop-net.service | sectop-net | CAP_NET_ADMIN only, no network | /run/sectop-net/*.json |
| sectop.service (collector) | sectop | groups systemd-journal + sectop-feed, no capabilities, no network | /run/sectop/state.json |
| sectop-whois.socket + sectop-whois@.service | dynamic, per lookup | network only | the answer, on the socket |
| sectop-user@<desktop user>.service | desktop user, group sectop-feed (unit `Group=`) | no capabilities, no network; reads its own processes' fds in GNOME Shell's cgroup | /run/sectop-user/<desktop user>/socks.json |
| sectop-home@<desktop user>.service | sectop-home, group sectop-feed | no capabilities, no network; lstat + list of the desktop home's start places (ACL entries the desktop user sets), never file content | /run/sectop-home/<desktop user>/report.json |
| sectop-ids.service (only when Suricata's group suricata exists) | sectop-ids, group sectop-feed + suricata | no capabilities, no network; reads Suricata's eve.json, read only, counts alerts per rule + source | /run/sectop-ids/summary.json |
| sectop-lanwatch.service | sectop-lanwatch, group sectop-feed | CAP_NET_RAW only; one receive-only packet socket on the uplink with a kernel filter (ARP, DHCP, mDNS, SSDP, NetBIOS-NS, LLMNR, WS-Discovery, ICMPv6 RA / NS / NA); no IP socket (`IPAddressDeny=any`, `RestrictAddressFamilies=AF_PACKET AF_NETLINK`), nothing written to disk | /run/sectop-lanwatch/devices.json |
| sectop-system.service | sectop-system, group sectop-feed | CAP_DAC_READ_SEARCH only, no network; reads the start places outside the homes (core/sysd.py, or the Rust program: below), reports type, mode, owner and sha256, never content; homes, /run/user and /run/sectop are hidden from it | /run/sectop-system/report.json |
| sectop-flows-load.service (optional) | sectop-flows, group sectop-feed | CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON for about a second per boot: loads the network watch into the kernel, then ends | pins in /sys/fs/bpf/sectop |
| sectop-flows.service (optional) | sectop-flows, group sectop-feed | no capabilities, its own empty network; reads the kernel part's buffer | /run/sectop-flows/flows.json |
| sectop-starts-load.service (optional) | sectop-starts | CAP_BPF, CAP_PERFMON for about a second per boot: loads the start watch into the kernel, then ends | pins in /sys/fs/bpf/sectop-starts |
| sectop-starts.service (optional) | sectop-starts | no capabilities, no network; reads the kernel part's buffer | /var/lib/sectop-starts/report.json (root only) |
| sectop (UI) | admin (the sudo user), no sudo | group sectop: reads /run/sectop, connects to the whois socket | nothing |

Two accounts (admin on the text console, daily user in GNOME, no sudo):
`sudo ./install.sh --desktop-user <daily>` from the admin. One account: `sudo ./install.sh`,
admin and desktop user are the same.

## Check first

    sudo ./install.sh --check

Changes nothing. Must-haves (missing = install stops before writing anything): systemd
as init, /usr/bin/python3 >= 3.11, git, journalctl, systemctl, systemd-sysusers.
Extras (missing = warning, the install goes on, boxes stay empty): journald audit
socket, auditd + rule key root_cmds, nft / ss / ip, table inet hostfw, wg, restorecon.
`sudo ./install.sh` runs the same check first.

## Install / update

    cd ~/my-project/sectop                   # the admin's own clone
    sudo ./install.sh --desktop-user null    # two accounts: run by the admin, daily user null
    sudo ./install.sh                        # one account

- Installs git HEAD: commit first. Uncommitted changes -> warning, not installed.
- `git archive HEAD` (as the sudo user) -> `/usr/local/lib/sectop`, without tests/. Root-owned,
  dirs 0755, files 0644, bin/* 0755, byte-compiled. Swapped in by rename: the version
  before stays in `/usr/local/lib/sectop.old` until the units run the new one (below).
  Silverblue: `/usr/local` -> `/var/usrlocal`, kept across rpm-ostree updates.
- `/usr/local/bin/sectop` -> `/usr/local/lib/sectop/bin/sectop` (symlink).
- `/etc/sysusers.d/sectop.conf` = deploy/sectop.sysusers + `m <admin> sectop`, then
  `systemd-sysusers`: groups sectop + sectop-feed (no members), system users sectop and
  sectop-net (no login, home /). sysusers adds, never removes: a desktop user still in
  group sectop (older install) -> warning, `sudo gpasswd -d <daily> sectop`, then it logs
  out and in.
  `/etc/sysusers.d` is created first: Silverblue does not have it (first install
  2026-10-20 stopped there: "No such file or directory").
- `/etc/sectop`: 0755, `*.toml` 0644 root:root (read by the sectop users; no secrets).
- `/etc/sectop/watch.toml` (security screen, rating of root commands): copied from
  deploy/watch.toml when missing, never over mine. Mine differs from the shipped one:
  `kept` in the log (`diff` it to see new defaults).
- `/etc/sectop/posture.toml` (security screen, posture checks): same as watch.toml,
  from deploy/posture.toml when missing, never over mine. `"@admin"` in its want lists
  (wheel, sectop, mullvad members) -> the sudo user, in the installed copy
  (`/usr/local/lib/sectop/deploy/posture.toml`), before the compare.
- Units from deploy/ -> `/etc/systemd/system`, daemon-reload, enable, restart:
  sectop-net.service, sectop.service, sectop-whois.socket, sectop-user@<desktop>.service
  (user helper; optional: without it sockets from GNOME Shell's shared cgroup stay
  `org.gnome.Shell/?`), sectop-home@<desktop>.service (home watch),
  sectop-lanwatch.service (LAN listener), sectop-system.service (system watch),
  sectop-ids.service (only when group suricata exists). A helper instance of another user is stopped and disabled.
- `INSTALLED-COMMIT` in /usr/local/lib/sectop: the commit the tree came from.
- Check, 8 s after the restart (longer than RestartSec=5s): every unit it started must be
  active with no automatic restart meanwhile (NRestarts). All fine -> `sectop.old` removed.
  Not fine -> rollback: units stopped, `sectop.old` back, unit files from its `deploy/`
  (a unit it did not have: disabled + removed), the same units started and checked
  again, exit 1 with the unit lines. Any error once the new code is in (a failed step,
  Ctrl-C) rolls back the same way. First install (no version before): units stay
  stopped, exit 1. Config, lists, users, the sysusers file: not rolled back (defaults
  are only written where no file was).
- `--desktop-user NAME`: login account (uid >= 1000), not root. Warnings when NAME is in
  wheel or sectop. Not given while one other user's helper is enabled (two accounts,
  installed before): that user stays the desktop user (an update from the admin's account
  does not move the helper and the home watch to the admin).
- `sudo ./install.sh --verify` (read only, any time; run by the admin who installed):
  /usr/local/lib/sectop = the tree of `INSTALLED-COMMIT`, nothing more, nothing changed:
  every file byte for byte, every .pyc = its .py as Python compiles it (code objects
  compared: a .pyc changed with its .py left alone is found), root-owned, modes as
  installed, no link; the unit files = that commit's deploy/; the launcher link. The
  checking code comes from the clone, never from the installed tree. Installed commit !=
  the clone's HEAD: said, checked against the installed one. Run it after an install,
  before `sudo harden-check --accept`: AIDE then watches the same files from there on.
- SELinux labels: restorecon on everything it wrote.
- First install: the admin is new in group sectop -> log out and in once.

## Run

    sectop [SCREEN]          # firewall | security | processes | 1-3

Collector, net unit and UI refuse to run as root (rc 2). No more
`sudo python3 -m core.app`: that ran code from my home as root.

## Check

    systemctl status sectop-net.service sectop.service sectop-whois.socket
    systemctl status sectop-user@null.service          # the desktop user
    ls -l /run/sectop /run/sectop-net /run/sectop-whois.sock /run/sectop-user/null
    # want: /run/sectop-user/null null:sectop-feed 0750, socks.json 0640
    # helper "activating (auto-restart)", status=226/NAMESPACE: systemd could not set up
    # its mount namespace. journalctl -u sectop-user@null names the path, and
    # ausearch -m AVC -ts recent shows an SELinux denial if that was the cause
    id null                                            # want: no sectop, no sectop-feed
    journalctl -b -u sectop-net -u sectop -u 'sectop-whois@*'
    systemd-analyze security sectop.service sectop-net.service sectop-whois@x.service
    # sectop's own commands are no longer root_cmds (expect 0 after the install time):
    journalctl --since "<install time>" _TRANSPORT=audit -g 'key="root_cmds"' -o cat \
      | grep -cE 'exe="/usr/(s)?bin/(nft|wg|ss|ip|journalctl)"'

Offline rating 2026-10-20 (`systemd-analyze security --offline=yes`, systemd 255):
sectop 1.1, sectop-net 1.3, sectop-whois 1.2 (OK). Stricter syscall filters for the
collector and the net unit after the live test (nft, ss, journalctl: EPERM in the journal).

## New setuid / setgid programs

    sudo ./install.sh --setuid-accept

`/etc/sectop/setuid-known.txt` (root:root 0644): the setuid / setgid programs under /usr I
have seen. The first install writes it from /usr (`find /usr -xdev -type f -perm /6000`);
after that only this option changes it. It lists every new program with its package
(`rpm -qf`), owner and mode, and every one that left, then asks; y = the list is /usr now.
Posture `setuid-known` is yellow while a program is not on the list.

## Home watch

Posture `home-watch`: the places in the desktop user's home a program can set itself to
run again from (core/homed.py `SPOTS`: autostart, user units and manager config,
environment.d, shell start files, ~/bin and ~/.local/bin, D-Bus services, GNOME Shell
extensions, Files scripts, completions, desktop files, podman, git config, ~/.ssh, ...).
Type, mode, owner, size, mtime, ctime, inode, link target; never content. Changed /
new / gone / unreadable: yellow until the admin accepts it.

Read access: user sectop-home needs `x` on each folder on the way and `r-x` on the
watched folders, given by the desktop user's own account (root never reads the home).
silverblue-privacy-hardening's `homelock` section sets it; by hand, as the desktop user:

    setfacl -m u:sectop-home:x ~ ~/.config ~/.local ~/.local/share
    setfacl -m u:sectop-home:rx ~/.config/autostart ~/.local/bin   # each watched folder

Without it every place shows `unreadable` (the row still works: an ACL taken away later
shows as a change). The home's mode shows 710 then (ACL mask), group still gets nothing.

First list and every change seen:

    sudo ./install.sh --home-accept

Lists what differs from `/etc/sectop/home-known.txt` (root:sectop 0640), then asks; y =
the list is what a look at the home that began after the command found (up to 30 s wait).
Root reads the report in /run, not the home.
Limit: a program running as the desktop user can change a place (shown) or take the
access away (shown), not the report; one running as root can do anything (silverblue-
privacy-hardening AIDE watches `/etc/sectop`).

## System watch and kernel settings

Posture `system-watch` (red) and `system-watch-other` (yellow): the places outside the homes
where a file makes a program run, or decides who may (core/sysd.py `ROOT`, `OTHER`: units,
cron, PAM, polkit, sudoers, udev, modprobe, the dynamic linker, profile files, /usr/local,
root's shell files; the session's autostart and the runtime units under /run). A file in
/etc that is the same as in the booted OS image (/usr/etc) needs no accept, so an update
changes nothing here; everything else is on the list once.

Posture `sysctl-protect` (red) and `sysctl-other` (yellow): every kernel setting any user
may read, against its accepted values (core/sysctls.py). A setting may have several.

First lists, and every change seen and wanted (each shows what differs, then asks; the
system list waits up to 10 s for a new look, so a change made just before is in it):

    sudo ./install.sh --system-accept
    sudo ./install.sh --sysctl-accept

Files: `/etc/sectop/system-known.txt`, `/etc/sectop/sysctl-known.txt` (root:sectop 0640).
Looked at every 10 and 15 seconds. Limits: a file or value that is back before that is
not seen here (the audit rules and SELinux records of silverblue-privacy-hardening say who
wrote it); a program that already is root can change the lists.

## System watch in Rust (optional)

The same watch as one small static program instead of Python: 1.4 instead of 20 MB of
memory, a tighter unit. Built from `watch/` on the machine itself. Needs rootless podman.
As the admin, from the admin's clone, not as root:

```bash
watch/build.sh --image                 # once: Fedora's compiler, about 400 MB to download
watch/build.sh ~/sectop-system.new     # tests + program, in a container without network
sudo ./install.sh --watch-rust ~/sectop-system.new
sudo ./install.sh --system-accept      # new: the program, the drop-in and its folder
```

- `--watch-rust` runs it beside the present one first. Both reports must be the same, else
  nothing changes (exit 1, the differing lines on screen). It then takes the place; when it
  does not stay up, the one before is started again.
- Installed: `/usr/local/sbin/sectop-system` and the drop-in
  `/etc/systemd/system/sectop-system.service.d/rust.conf`. An update of sectop keeps both;
  `--verify` checks the drop-in and prints the program's sha256.
- A home whose top is locked (`chattr +i`, the admin home of the hardening repo): write the
  program to a folder that exists already, and podman needs its own `~/.local/share/containers`
  made once (lock off, `mkdir`, lock on) before `--image`.
- Same commit, same compiler image = same sha256: build a second time to compare.
- New compiler: `watch/build.sh --image` again, then build and `--watch-rust` again.
- Back to Python: `sudo ./install.sh --watch-python`.

## Network watch in the kernel (optional)

Every connection with its program, also the ones that are over in a moment: docs/flows.md
(what it does, install, guard, limits).

## Start watch in the kernel (optional)

Programs and libraries that start from places a user can write to, noted and never refused:
docs/starts.md.

## LAN: trusted routers

The lan box (screen 1, docs/modules/lan.md) compares the router's MAC with the routers
accepted for the network. On a network I trust (my own, or the owner agrees), once:

    sudo ./install.sh --lan-accept

Shows the network id (8 hex digits, no Wi-Fi name), the router's address and whether it
is already accepted, then asks `1 accept / 0 stop`. The first accept makes
`/etc/sectop/lan.key` (32 random bytes); the list is `/etc/sectop/lan-known.txt`; both
root:sectop 0640, ids only (HMAC-SHA256, no MAC, no Wi-Fi name). A replaced router:
accept again on that network. silverblue-privacy-hardening's AIDE watches `/etc/sectop`:
both files show up once after the first accept.

## Ports: expected ones

The ports screen (4, docs/modules/ports.md) compares every port it sees with the list I
accepted. Until there is a list nothing is judged. After a day of normal use (browser,
updates, VMs started once):

    sudo ./install.sh --ports-accept

Shows the ports seen and not on the list, numbered; `a` = all, `1 3` = those, Enter = none.
Read each line first: an accepted one is quiet from then on. `/etc/sectop/ports-known.txt`
(root:sectop 0640), one line per port; not expected any more: delete its line. The outgoing
side only knows what was used since sectop started.

## LAN: my devices

The devices box (docs/modules/lan.md, My devices) lists what sectop-lanwatch.service
sees. Once my devices were all seen on a network I trust:

    sudo ./install.sh --lan-devices-accept

Needs the router's accept first (the key). Shows every device seen (mine / NEW), asks
`1 accept the NEW ones / 0 stop`; `/etc/sectop/lan-devices.txt` (root:sectop 0640, ids
only). A device seen later that is not in it: a yellow `NEW` row. AIDE shows the file
after each accept.

A DHCP server that is fine besides the router (a Pi-hole):
`[modules.lan] dhcp_ok = ["<address>"]` in `/etc/sectop/config.toml`.

## Remove

    sudo ./install.sh --remove

Stops and removes the units (every sectop-user@ / sectop-home@ instance too), `/usr/local/lib/sectop`,
the launcher and the sysusers file.
Kept: `/etc/sectop` (config, lists, lan.key), users sectop / sectop-net / sectop-home /
sectop-ids / sectop-lanwatch / sectop-system / sectop-flows / sectop-starts and groups sectop / sectop-feed (`userdel sectop; userdel
sectop-net; userdel sectop-home; userdel sectop-ids; userdel sectop-lanwatch; userdel
sectop-system; userdel sectop-flows; userdel sectop-starts; groupdel sectop; groupdel sectop-feed` by hand; the desktop user: `setfacl -R -x u:sectop-home ~`), and the start watch's
report (`/var/lib/sectop-starts`).
