# Network watch in the kernel (optional)

A small program in the kernel (eBPF, written in Rust) that sees every connection at the
moment it is made, with the program behind it. `flows/`, reader `core/flowd.py`, shown on the
ports screen (docs/modules/ports.md). It only watches: it never blocks a connection.

Why: `ss` shows the sockets that are open when it runs. A program that asks one thing and
closes the socket is over by then, and hostfw's log line knows only its user. Here the kernel
says it, before the first packet leaves.

## Parts

| part | user, rights | does |
|---|---|---|
| kernel part (`flows/kernel`) | in the kernel, checked by its verifier | writes one event per connection into a buffer |
| `sectop-flows-load.service` | sectop-flows; CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON for about a second per boot, then it ends | loads the kernel part, attaches and pins it in `/sys/fs/bpf/sectop` |
| `sectop-flows.service` | sectop-flows; no capability, its own empty network | reads the buffer, writes `/run/sectop-flows/flows.json` for the collector |

## What it sees

| hook (cgroup v2 root) | event |
|---|---|
| connect4, connect6 | `connect()` of a TCP or UDP socket |
| sendmsg4, sendmsg6 | a datagram without `connect()`: the first one per socket and destination, again after 20 s |
| post_bind4, post_bind6 | a port was taken |
| sock_ops, listen | a TCP port was opened for others |

- The hooks sit where the kernel handles the connection, not at the system call: io_uring,
  32-bit calls and any later way in pass here too (tested with an io_uring connect).
- An event: time, protocol, address and port, user, pid, cgroup (= systemd unit), the
  socket's number (`sk:` in `ss -e`), the program file's device and inode, and whether it was
  in the host's network namespace.
- Never content: no packet data, no names looked up, no command line.

## Which program

By its file, not by what the process calls itself: any program can call itself `chronyd`.

1. The device and inode of the running file, read in the kernel.
2. A file of the OS image (`/usr/bin`, `/usr/libexec`, ...): its name, `curl`.
3. Another file: its path from the audit log's records of program starts, `~/bin/curl`. Needs
   an audit rule for every program start (silverblue-privacy-hardening has one).
4. Two paths for one file number (btrfs subvolumes, hard links): both are said, none is picked.

The name on the ports screen stays the systemd unit, as before. Where the unit only says
"started in a terminal" or "in a login session", the program is added: `vte-spawn/curl`.

## Nothing is lost without a word

- Every event has a number. A number that never comes is counted and shown in red with how many
  are missing. Two processors can deliver theirs in the other order, so a number is called lost
  only after it was missing for at least 5 s.
- The buffer holds about 70000 events. While the reader is started again they wait there, and
  the new reader goes on with the report of the one before.
- Self test: every 5 s the reader makes a bind, a listen, a connect and a datagram itself, over
  IPv4 and IPv6, in its own empty network, and expects an event from every hook.

## Guard

Root could take the hooks out again and nothing would be seen any more. Four more small
programs (BPF LSM) look after them: taking a link off (`BPF_LINK_DETACH`), replacing its
program (`BPF_LINK_UPDATE`), and deleting, renaming or unmounting the pins (their folder and the mounts below it too).

| guard | does |
|---|---|
| `log` (after the first install) | lets it happen, notes it: red on the ports screen |
| `on` | refuses, for everybody, root and the admin too, until the next boot; notes it |

    sudo ./install.sh --flows-guard on
    sudo ./install.sh --flows-guard log     # from the next boot, when it is on now

A few days in `log` first: an entry there is something on this machine that would be refused.
The settings are closed (`BPF_MAP_FREEZE`): not even the loader can change them afterwards.

What it does not stop: a root that loads a kernel module or writes the kernel's memory
(module signatures and lockdown are there for that), and a changed file on the disk before
the next boot (AIDE, `--verify`, the system watch). Stopping the reader is possible and turns
the ports screen red.

## Alerts (ports screen)

| alert | severity | means |
|---|---|---|
| the kernel's network watch does not report | crit | reader stopped, or its report is over 20 s old |
| ... misses events | crit | the self test got no answer from a hook |
| network events lost | crit | more came than the buffer held; how many is in the detail |
| the network watch was touched / somebody tried to switch it off | crit | the guard saw it; by which program and user |
| more network events than sectop could read | warn | over 5000 events between two reads of the collector |

## Privacy

Addresses are only in memory: `/run/sectop-flows/flows.json` (0640, sectop-flows:sectop-feed)
holds the last minute, and is gone at the next boot. Nothing goes over the network. To the disk
go only problems of the watch itself, never an address: the guard's notes, lost events, a watch
that is silent. They are in the journal, so a reboot does not take them away:

    sudo journalctl -u sectop.service -g "network watch:"

## Install

On the machine itself, as the admin, from the admin's clone. Needs rootless podman and a
kernel with BTF and the BPF LSM (Fedora has both).

```bash
flows/build.sh --image                 # once: Fedora's compilers, about 600 MB to download
flows/build.sh ~/sectop-flows.new      # tests + programs, in a container without network
sudo ./install.sh --flows ~/sectop-flows.new
sudo ./install.sh --system-accept      # new: the programs, the units, the guard's setting
```

- `--flows` starts it and waits for a complete self test; if there is none, the version
  before comes back (or it is taken out again).
- An update of sectop keeps the programs. A new `flows/` needs a new build and `--flows`. While
  the guard is on, its kernel part comes with the next boot.
- Out: `sudo ./install.sh --flows-off` (guard on: the kernel part stays until the next boot).
- Same commit, same compiler image = same sha256: build a second time to compare.
- A locked home (`chattr +i`): docs/install.md, System watch in Rust.

## How it is built

- Kernel part: Rust without the standard library, no crates (`flows/kernel`). Fedora's own
  compiler: rustc makes BPF assembler, clang the object file. Rust calls the BPF target
  tier 3 (no promise from the project), so every new compiler goes through the tests and the
  kernel's verifier again. Structure offsets come from the running kernel's BTF at load time,
  so a new kernel needs no new build.
- Loader: Aya (`aya`, version and sha256 fixed, sources in `flows/vendor`), without its
  default features. `unsafe` only in `flows/src/sys.rs`.
- CI: rustfmt, clippy (pedantic, no panics, checked arithmetic), unit tests, cargo-deny
  (RustSec, licenses, a fixed list of crates).

## Limits

- TCP and UDP. No ICMP, raw or packet sockets.
- Containers and sandboxes with a network of their own make events marked as such; the ports
  screen shows the host's network only.
- A connection made before the kernel part was loaded has no event (it is loaded before the
  network is up).
- `listen()` without a `bind()`: the port is seen, not the program.
- A script is its interpreter: `python3.14`, not the script's name.
- A program that hands its open socket to another one: the event names the one that connected.

Basis: Linux kernel documentation (bpf: cgroup hooks, ring buffer, LSM programs), systemd.exec(5),
NIST SP 800-53 AU-2, AU-5 (what to log, and an alert when logging fails), SI-4 (monitoring),
AU-9 (protect the audit tools), CIS Controls v8.1 13.6 (network flow collection), ATT&CK T1562.001
(switching the tools off).
