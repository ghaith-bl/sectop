"""Names of sockets from GNOME Shell's shared cgroup (docs/modules/firewall.md, Shared
cgroup). Used by the firewall and the ports module (moved out of __init__.py 2026-12-23).

st needs: users (core/userd.py Reader), helper + helper_notes + shared (this tick's cache:
None, [], {} at its start), cgroup_root, proc_root.
"""

import dataclasses

from core import proc as procmod


def helper(st) -> dict:
    """User helpers (core/userd.py), once per tick: socket inode -> Owner."""
    if st.helper is None:
        try:
            st.helper, st.helper_notes = st.users()
        except (OSError, ValueError) as e:
            st.helper, st.helper_notes = {}, [f"{type(e).__name__}: {e}"]
    return st.helper


def name_shared(st, cs: list) -> list:
    """Sockets from GNOME Shell's shared cgroup (core/proc.py shared()): the cgroup's
    program is not theirs. Owner from the user helper (inode): GNOME's own process ->
    org.gnome.Shell, another -> org.gnome.Shell/<comm>. No owner: org.gnome.Shell/?
    while the cgroup holds other processes (strays), else org.gnome.Shell."""
    out = []
    for c in cs:
        if c.procs and c.procs != (procmod.program(c.cgroup),) or not procmod.shared(c.cgroup):
            out.append(c)                     # ss -p name, or not a shared cgroup
            continue
        base = procmod.program(c.cgroup) or "?"
        o = helper(st).get(c.ino) if c.ino else None
        if o is not None and o.cgroup == c.cgroup:
            name = base if procmod.own(o.comm) else f"{base}/{o.comm}"
        else:
            if c.cgroup not in st.shared:
                st.shared[c.cgroup] = procmod.strays(c.cgroup, st.cgroup_root, st.proc_root)
            strays = st.shared[c.cgroup]
            name = base if strays is not None and not strays else f"{base}/?"
        out.append(dataclasses.replace(c, procs=(name,)))
    return out
