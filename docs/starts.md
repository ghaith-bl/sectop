# Start watch in the kernel (optional)

A second small program in the kernel (eBPF, Rust, `flows/kernel/src/starts.rs`) that notes every
program and library started from a place somebody else than root can write to. **It refuses
nothing**: every hook returns 0. It answers one question before anything is blocked: what on this
machine would stop working?

Why: what an attacker brings has to be written somewhere first, and then started from there. If
only root's own places can start programs, a hole in the browser is not yet a program of the
attacker's (ATT&CK T1204.002, T1059, M1038; NIST SP 800-53 CM-7(5); NSA / CISA: application
control). `noexec` on a mount does this for one folder; this looks at every file, wherever it is.

## Parts

| part | user, rights | does |
|---|---|---|
| kernel part | in the kernel, checked by its verifier | looks at every start, writes a note for the ones below |
| `sectop-starts-load.service` | sectop-starts; CAP_BPF, CAP_PERFMON for about a second per boot, then it ends | loads the kernel part, attaches and pins it in `/sys/fs/bpf/sectop-starts` |
| `sectop-starts.service` | sectop-starts; no capability, no network | reads the notes, writes `/var/lib/sectop-starts/report.json` |

## When it looks

| hook (BPF LSM) | what |
|---|---|
| `bprm_check_security` | a program starts; for a script: the script, then its interpreter |
| `mmap_file`, with execute | a library or any other file is mapped as code |
| `file_mprotect`, with execute | a file that is mapped already becomes code |

All accounts, root too, containers too. Files of the OS image are not looked at: it is read only.

## What it notes

A file is noted when at least one of these is true (`why`, added up):

| number | the file |
|---|---|
| 1 | does not belong to root |
| 2 | can be written by others, or by a group that is not root's |
| 4 | is in a folder, at any height, that is not root's or that others can write to (`/tmp` too) |
| 8 | is only in memory (`memfd_create`) |
| 16 | was deleted |
| 32 | is on a FUSE mount (AppImages) |
| 64 | is on a mount a user made (user namespace) |
| 128 | is more than 32 folders deep: the rest was not looked at |

## The report

`report.json`, 0600 in a 0700 folder: only root reads it. Equal starts are one line with a number:

    [n, first, last, kind, why, uid, owner, "path", "started by", "cgroup of the last one"]

kind: 0 program, 1 library, 2 changed to code. `programs`, `libraries`, `changed`: how many were
looked at in all. `lost`: notes that never came (a full buffer), `more`: lines that found no room
(5000 different ones). Both should be 0.

    sudo cat /var/lib/sectop-starts/report.json

- It is kept over reboots and written at most every 30 s. The last seconds before a shutdown can
  be missing.
- While the reader is started again the notes wait in the kernel's buffer (about 4800).

## Privacy

Paths of programs and libraries, never arguments and never content. It stays on this machine:
no network, and no part of it is in sectop's own state or on its screens. The posture screen only
says whether the watch runs. Gone with `sudo rm -r /var/lib/sectop-starts` after `--starts-off`.

## Install

On the machine itself, as the admin, from the admin's clone. Same compiler image as the network
watch (docs/flows.md, Install).

```bash
flows/build.sh --image                 # only if there is none yet
flows/build.sh ~/sectop-starts.new     # tests + programs, in a container without network
sudo ./install.sh --starts ~/sectop-starts.new
sudo ./install.sh --system-accept      # new: the programs, the units
```

- `--starts` starts it and waits for its report; if there is none, the version before comes back
  (or it is taken out again).
- An update of sectop keeps the programs. A new `flows/` needs a new build and `--starts`.
- Out: `sudo ./install.sh --starts-off`. The report stays.

## Limits

- Code that a program writes into its own memory (a JIT, shellcode) is no file: not seen.
- A script given to an interpreter as an argument (`bash x.sh`, `python3 x.py`) is read, not
  started: only the interpreter is.
- A file that was opened before the kernel part was loaded, and mapped then: not seen.
- `ld.so FILE`: noted as a library.
- Which file stands behind a path is judged at the start, not later.

Basis: Linux kernel documentation (bpf: LSM programs, ring buffer), DISA STIG RHEL 10
(RHEL-10-700140, RHEL-10-700155: `noexec`), NIST SP 800-167 (application allowlisting: first
watch, then enforce), systemd.exec(5).
