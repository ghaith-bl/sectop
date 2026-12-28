#!/usr/bin/env bash
#
# install.sh - install sectop from this repo's git HEAD as root-owned code + services.
#
#   sudo ./install.sh                       install or update (HEAD, not uncommitted changes)
#   sudo ./install.sh --desktop-user NAME   same, user helper for NAME (two accounts)
#   sudo ./install.sh --check               requirements only, changes nothing
#   sudo ./install.sh --setuid-accept       new setuid / setgid programs seen: on my list
#   sudo ./install.sh --home-accept         start places in the desktop home as now: accepted
#   sudo ./install.sh --system-accept       start places outside the homes as now: accepted
#   sudo ./install.sh --sysctl-accept       kernel settings as now: accepted
#   sudo ./install.sh --lan-accept          this network's router: trusted (lan box)
#   sudo ./install.sh --lan-devices-accept  the devices seen now on this network: mine
#   sudo ./install.sh --ports-accept        ports seen in and out: the ones I name are expected
#   sudo ./install.sh --watch-rust FILE     system watch: the Rust program watch/build.sh made,
#                                           once both reported the same on this machine
#   sudo ./install.sh --watch-python        system watch: back to the Python one
#   sudo ./install.sh --flows DIR           network watch: the programs flows/build.sh made
#   sudo ./install.sh --flows-guard on      its guard refuses to take it out, until the next boot
#   sudo ./install.sh --flows-guard log     its guard only notes (from the next boot if it is on)
#   sudo ./install.sh --flows-off           network watch out
#   sudo ./install.sh --starts DIR          start watch: programs from writable places, noted only
#   sudo ./install.sh --starts-off          start watch out (its sums stay: docs/starts.md)
#   sudo ./install.sh --verify              installed = the commit it came from, nothing changed
#   sudo ./install.sh --remove              stop + remove units, code, launcher, sysusers file
#
# Users: the one running sudo is the admin: member of group sectop (reads the UI state,
# whois), its name in the posture default (wheel, sectop, mullvad: "@admin"). The desktop
# user (GNOME session) gets the user helper sectop-user@NAME.service and no sectop group;
# its home's start places are watched by sectop-home@NAME.service (user sectop-home).
# One account: no --desktop-user, both are the sudo user. No --desktop-user while another
# user's helper is enabled (two accounts, installed before): that desktop user is kept.
#
# Why: code a service runs must not be writable by my user (docs/architecture.md,
# Privilege split). git archive HEAD -> /usr/local/lib/sectop, root-owned.
# Silverblue: /usr/local -> /var/usrlocal (writable, kept across rpm-ostree updates).
# Details: docs/install.md
set -euo pipefail

DEST=/usr/local/lib/sectop
BIN=/usr/local/bin/sectop
UNIT_DIR=/etc/systemd/system
UNITS=(sectop-net.service sectop.service sectop-whois.socket sectop-whois@.service sectop-user@.service sectop-home@.service sectop-system.service sectop-ids.service sectop-lanwatch.service)
SYSUSERS=/etc/sysusers.d/sectop.conf
CONF=/etc/sectop
SETUID_LIST=$CONF/setuid-known.txt
WATCH=sectop-system.service                      # --watch-rust: one program + one drop-in
WATCH_BIN=/usr/local/sbin/sectop-system
WATCH_DROP=$UNIT_DIR/$WATCH.d/rust.conf
WATCH_CONF=deploy/sectop-system-rust.conf
WATCH_NEW=/usr/local/sbin/.sectop-system.new     # the candidate, while it is tried
WATCH_TRY=sectop-system-try.service
FLOWS_UNITS=(sectop-flows-load.service sectop-flows.service)     # --flows: network watch
FLOWS_PROGS=(sectop-flows-load sectop-flows)
SBIN=/usr/local/sbin
FLOWS_DROP=$UNIT_DIR/sectop-flows-load.service.d/guard.conf
FLOWS_TMPFILES=/etc/tmpfiles.d/sectop-flows.conf      # makes $PINS at boot
FLOWS_RUN=/run/sectop-flows
PINS=/sys/fs/bpf/sectop
STARTS_UNITS=(sectop-starts-load.service sectop-starts.service)  # --starts: start watch
STARTS_PROGS=(sectop-starts-load sectop-starts)
STARTS_TMPFILES=/etc/tmpfiles.d/sectop-starts.conf
STARTS_PINS=/sys/fs/bpf/sectop-starts
STARTS_REPORT=/var/lib/sectop-starts/report.json
COMMIT_FILE=INSTALLED-COMMIT   # in $DEST: the commit install took the tree from
SETTLE=8            # s after the restart: a unit that dies at start has restarted once (RestartSec=5s)
TMP=""
SWAPPED=0           # 1 = the new code is in $DEST, the version before in $DEST.old
STARTED=()          # units (re)started by this run: checked, rolled back

log()  { printf '\e[32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

relabel() { if command -v restorecon >/dev/null; then restorecon -R "$@"; fi; }

# the tried program and its unit are gone, however --watch-rust ends
watch_try_end() {
  systemctl stop "$WATCH_TRY" >/dev/null 2>&1 || true
  rm -f "/run/systemd/system/$WATCH_TRY" "$WATCH_NEW"
  systemctl daemon-reload
  systemctl reset-failed "$WATCH_TRY" >/dev/null 2>&1 || true
}

# An exit with an error once the new code is in (a die, Ctrl-C, a failed command): the
# version before comes back (rollback below).
on_exit() {
  local rc=$?
  if [[ -n $TMP ]]; then rm -rf "$TMP"; fi
  if [[ ${TRYING:-0} == 1 ]]; then watch_try_end; fi
  if (( SWAPPED )) && (( rc != 0 )); then rollback || true; fi
}
trap on_exit EXIT

remove() {
  systemctl disable --now sectop.service sectop-net.service sectop-whois.socket \
    sectop-ids.service sectop-lanwatch.service sectop-system.service >/dev/null 2>&1 || true
  local inst
  for inst in $(systemctl list-units --all --plain --no-legend 'sectop-user@*.service' \
                  'sectop-home@*.service' | awk '{print $1}'); do
    systemctl disable --now "$inst" >/dev/null 2>&1 || true
  done
  rm -f "$UNIT_DIR"/multi-user.target.wants/sectop-user@*.service \
        "$UNIT_DIR"/multi-user.target.wants/sectop-home@*.service
  local u
  for u in "${UNITS[@]}"; do rm -f "$UNIT_DIR/$u"; done
  rm -f "$UNIT_DIR/sectop.service.d/ids.conf"
  rmdir "$UNIT_DIR/sectop.service.d" 2>/dev/null || true
  rm -f "$WATCH_DROP" "$WATCH_BIN" "$WATCH_BIN.old"
  rmdir "$UNIT_DIR/$WATCH.d" 2>/dev/null || true
  if flows_installed; then flows_off; fi
  if starts_installed; then starts_off; fi
  systemctl daemon-reload
  rm -f "$BIN"
  rm -rf "$DEST" "$DEST.old"
  rm -f "$SYSUSERS"
  log "removed: units, $DEST, $BIN, $SYSUSERS"
  log "kept: $CONF (config, lists, lan.key); users sectop, sectop-net, sectop-home, sectop-ids,"
  log "  sectop-lanwatch, sectop-system, sectop-flows, sectop-starts and groups sectop, sectop-feed"
  log "  (by hand: userdel sectop; userdel sectop-net; userdel sectop-home; userdel sectop-ids;"
  log "  userdel sectop-lanwatch; userdel sectop-system; userdel sectop-flows;"
  log "  userdel sectop-starts; rm -r $(dirname "$STARTS_REPORT");"
  log "  groupdel sectop; groupdel sectop-feed; the desktop user: setfacl -R -x u:sectop-home"
  log "  on its home)"
}

have() { command -v "$1" >/dev/null 2>&1; }

# preflight: a missing must-have stops before anything is written; a missing extra
# only warns (sectop reads what silverblue-privacy-hardening sets up: README Requirements)
preflight() {
  local miss=0 c v
  [[ -d /run/systemd/system ]] || { warn "need: systemd as init"; miss=1; }
  if [[ -x /usr/bin/python3 ]]; then
    v=$(/usr/bin/python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    /usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
      || { warn "need: python3 >= 3.11 (tomllib), found $v"; miss=1; }
  else
    warn "need: /usr/bin/python3 >= 3.11"; miss=1
  fi
  for c in git journalctl systemctl systemd-sysusers; do
    have "$c" || { warn "need: $c"; miss=1; }
  done
  (( miss == 0 )) || die "requirements missing (README Requirements): nothing changed"
  log "must-haves: systemd, python3 $v, git, journalctl, systemd-sysusers"

  systemctl is-active --quiet systemd-journald-audit.socket \
    || warn "systemd-journald-audit.socket not active: no audit records for sectop"
  if ! systemctl is-active --quiet auditd.service; then
    warn "auditd not running: security screen mostly empty"
  elif ! auditctl -l 2>/dev/null | grep 'key=root_cmds' >/dev/null; then
    warn "no audit rule key root_cmds (silverblue-privacy-hardening audit-rules): no commands"
  fi
  for c in nft ss ip; do have "$c" || warn "no $c: firewall screen incomplete"; done
  if have nft && ! nft list table inet hostfw >/dev/null 2>&1; then
    warn "no nftables table inet hostfw (silverblue-privacy-hardening firewall/): firewall boxes empty"
  fi
  have wg || warn "no wg (wireguard-tools): no tunnel details"
  have restorecon || warn "no restorecon: SELinux labels not set (fine without SELinux)"
  log "posture: /etc/sectop/posture.toml checks my baseline; other hosts: expect fails"
}

# HEAD's tree is what root installs: a symbolic link in it would make root chmod or copy a
# file outside it (chmod, install and compileall follow links). Refused, nothing installed
no_links() {   # $1 = unpacked tree
  local l
  l=$(find "$1" -type l -print -quit)
  [[ -z $l ]] || die "symbolic link in HEAD: ${l#"$1"/} (refused: root installs this tree)"
}

# A commit's tree as install puts it, before byte-compiling: git archive as my user (root
# refuses a repo owned by someone else: safe.directory), no tests/, no link, the posture
# default rendered. $4 = an empty root-owned dir; the tar goes next to it (root's, my user
# must not write there: the redirect stays root on purpose).
commit_tree() {   # $1 = repo, $2 = user, $3 = commit, $4 = dir
  local repo=$1 user=$2 rev=$3 out=$4
  # shellcheck disable=SC2024
  sudo -u "$user" git -C "$repo" archive --format=tar "$rev" > "$out.tar" \
    || die "git archive $rev failed"
  tar -x -C "$out" -f "$out.tar"
  rm -f "$out.tar"
  rm -rf "$out/tests" "$out/watch" "$out/flows" # not needed to run (Rust: built apart)
  no_links "$out"                               # (the test fixtures hold links: gone above)
  render_defaults "$out" "$user"
}

install_code() {   # $1 = repo, $2 = admin (runs git, posture default)
  local repo=$1 user=$2 rev
  install -d -m 0755 "$(dirname "$DEST")"
  TMP=$(mktemp -d "$(dirname "$DEST")/.sectop.XXXXXX")     # same filesystem: mv = rename
  rev=$(sudo -u "$user" git -C "$repo" rev-parse --verify HEAD) || die "no HEAD in $repo"
  if [[ -n $(sudo -u "$user" git -C "$repo" status --porcelain --untracked-files=no) ]]; then
    warn "uncommitted changes are not installed (HEAD only)"
  fi
  mkdir "$TMP/new"
  commit_tree "$repo" "$user" "$rev" "$TMP/new"
  printf '%s\n' "$rev" > "$TMP/new/$COMMIT_FILE"     # what --verify compares against
  /usr/bin/python3 -I -m compileall -q "$TMP/new/core" "$TMP/new/modules" >/dev/null
  chown -R root:root "$TMP/new"
  find "$TMP/new" -type d -exec chmod 0755 {} +
  find "$TMP/new" -type f -exec chmod 0644 {} +
  chmod 0755 "$TMP/new/bin/"*
  # the version before stays in $DEST.old until every unit runs the new one (check_units)
  rm -rf "$DEST.old"
  if [[ -e $DEST ]]; then mv "$DEST" "$DEST.old"; fi
  SWAPPED=1
  mv "$TMP/new" "$DEST"
  rm -rf "$TMP"
  TMP=""
  relabel "$DEST"
  install -d -m 0755 "$(dirname "$BIN")"
  ln -sfn "$DEST/bin/sectop" "$BIN"
  relabel "$BIN"
  log "code: $DEST ($(sudo -u "$user" git -C "$repo" log -1 --format='%h %s'))"
}

# deploy/posture.toml: "@admin" in want lists -> the admin's name (wheel, sectop,
# mullvad members). $2 matched the user name regex in main: safe in sed.
render_defaults() {   # $1 = new code dir, $2 = admin
  local f=$1/deploy/posture.toml
  sed -i -E "/^want = /s/\"@admin\"/\"$2\"/g" "$f"
  if grep -qE '^want = .*"@admin"' "$f"; then die "posture default: @admin left in $f"; fi
}

install_users() {  # $1 = admin (only member of group sectop added here)
  install -d -m 0755 "$(dirname "$SYSUSERS")"   # Silverblue: /etc/sysusers.d does not exist
  { cat "$DEST/deploy/sectop.sysusers"
    printf 'm %s sectop\n' "$1"
  } > "$SYSUSERS.tmp"
  chmod 0644 "$SYSUSERS.tmp"
  mv "$SYSUSERS.tmp" "$SYSUSERS"
  relabel "$SYSUSERS"
  systemd-sysusers "$SYSUSERS"
  log "users: $(id sectop), $(id sectop-net), $(id sectop-home), $(id sectop-lanwatch), $(id sectop-system), $(id sectop-flows), $(id sectop-starts)"
}

put_default() {    # $1 = watch | posture: deploy/$1.toml -> $CONF/$1.toml when missing
  local name=$1
  local file=$CONF/$name.toml defaults=$DEST/deploy/$name.toml
  if [[ ! -e $file && ! -L $file ]]; then            # mine stays mine: never over it
    install -m 0644 -o root -g root "$defaults" "$file"
    relabel "$file"
    log "$name: $file (new, from deploy/$name.toml)"
  elif [[ $(sha256sum < "$file") != "$(sha256sum < "$defaults")" ]]; then
    log "$name: $file kept (differs from $defaults)"
  else
    log "$name: $file (same as deploy/$name.toml)"
  fi
}

check_conf() {     # collector and net unit read the config as non-root users
  install -d -m 0755 -o root -g root "$CONF"
  put_default watch
  put_default posture
  local f
  for f in "$CONF"/*.toml; do
    [[ -e $f ]] || continue
    chown root:root "$f"
    chmod 0644 "$f"
  done
  log "config: $CONF 0755, *.toml 0644 root:root (read by sectop users, no secrets)"
}

# setuid-known.txt: the setuid / setgid programs under /usr I have seen (posture
# setuid-known). The first install writes the ones there now; later only --setuid-accept,
# never an update (silverblue-privacy-hardening gives a new one audit rules by itself).
setuid_scan() { find /usr -xdev -type f -perm /6000 | LC_ALL=C sort; }

write_setuid_list() {   # $1 = paths, one per line
  local tmp
  tmp=$(mktemp "$CONF/.setuid-known.XXXXXX")
  { echo "# setuid / setgid programs under /usr I have seen (sectop posture setuid-known)."
    echo "# Written by install.sh; a new one: sudo ./install.sh --setuid-accept"
    printf '%s\n' "$1"
  } > "$tmp"
  chown root:root "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$SETUID_LIST"
  relabel "$SETUID_LIST"
}

seed_setuid_list() {
  local now
  if [[ -e $SETUID_LIST || -L $SETUID_LIST ]]; then
    log "setuid list: $SETUID_LIST kept (new programs: sudo ./install.sh --setuid-accept)"
    return 0
  fi
  now=$(setuid_scan)
  [[ -n $now ]] || { warn "no setuid / setgid program under /usr: no setuid list"; return 0; }
  write_setuid_list "$now"
  log "setuid list: $SETUID_LIST (new: the $(wc -l <<< "$now") programs under /usr now)"
}

# --setuid-accept: show what is new / gone with its package, then the list = /usr now
setuid_accept() {
  local now old new gone p pkg ans
  [[ -d $CONF ]] || die "no $CONF: install first"
  now=$(setuid_scan)
  [[ -n $now ]] || die "no setuid / setgid program found under /usr: list kept"
  old=""
  if [[ -f $SETUID_LIST && ! -L $SETUID_LIST ]]; then
    old=$(grep -v '^[[:space:]]*#' "$SETUID_LIST" | grep . | LC_ALL=C sort || true)
  fi
  new=$(LC_ALL=C comm -13 <(printf '%s\n' "$old") <(printf '%s\n' "$now") | grep . || true)
  gone=$(LC_ALL=C comm -23 <(printf '%s\n' "$old") <(printf '%s\n' "$now") | grep . || true)
  if [[ -z $new && -z $gone ]]; then
    log "setuid list: nothing new ($(wc -l <<< "$now") programs)"
    return 0
  fi
  while IFS= read -r p; do
    [[ -n $p ]] || continue
    pkg=$(rpm -qf "$p" 2>/dev/null || echo "no package")
    printf '  new:  %s  (%s, %s)\n' "$p" "$pkg" "$(stat -c '%U:%G %a' "$p")"
  done <<< "$new"
  while IFS= read -r p; do
    [[ -n $p ]] && printf '  gone: %s\n' "$p"
  done <<< "$gone"
  read -r -p "accept: the list = these $(wc -l <<< "$now") programs? [y/N] " ans < /dev/tty || ans=n
  if [[ $ans == y || $ans == Y ]]; then
    write_setuid_list "$now"
    log "setuid list: $SETUID_LIST written (sectop reads it at the next collect, every 5 min)"
  else
    log "setuid list: not changed"
  fi
}

# --home-accept: what differs from the accepted list (core/homed.py accept), y = the list
# is the home watch's report now. Root reads the report in /run, never the home.
home_accept() {
  [[ -d $CONF ]] || die "no $CONF: install first"
  [[ -f $DEST/bin/sectop-home ]] || die "no $DEST/bin/sectop-home: install first"
  /usr/bin/python3 -I -B "$DEST/bin/sectop-home" --accept
  [[ -f $CONF/home-known.txt ]] && relabel "$CONF/home-known.txt"
  return 0
}

# --system-accept, --sysctl-accept: what differs from the accepted list, y = the list is what
# is there now (core/sysd.py, core/sysctls.py accept). $1 = system | sysctl
list_accept() {
  [[ -d $CONF ]] || die "no $CONF: install first"
  [[ -f $DEST/bin/sectop-$1 ]] || die "no $DEST/bin/sectop-$1: install first"
  /usr/bin/python3 -I -B "$DEST/bin/sectop-$1" --accept
  [[ -f $CONF/$1-known.txt ]] && relabel "$CONF/$1-known.txt"
  return 0
}

# --lan-accept: the router of the network this laptop is on now as trusted for that network
# (core/lan.py accept: numbered question; ids only, no MAC / Wi-Fi name in the files).
# The first one makes the key. Both files root:sectop 0640 (the collector reads them).
lan_accept() {
  [[ -d $CONF ]] || die "no $CONF: install first"
  [[ -f $DEST/bin/sectop-lan ]] || die "no $DEST/bin/sectop-lan: install first"
  local rc=0
  /usr/bin/python3 -I -B "$DEST/bin/sectop-lan" --accept || rc=$?
  local f
  for f in "$CONF/lan.key" "$CONF/lan-known.txt"; do
    [[ -f $f ]] && relabel "$f"
  done
  return "$rc"
}

# --lan-devices-accept: the devices sectop-lanwatch sees now on this network as mine
# (core/landev.py accept_devices: list, numbered question; ids only in the file).
# Needs the key: the router's accept first. root:sectop 0640.
lan_devices_accept() {
  [[ -d $CONF ]] || die "no $CONF: install first"
  [[ -f $DEST/bin/sectop-lan ]] || die "no $DEST/bin/sectop-lan: install first"
  local rc=0
  /usr/bin/python3 -I -B "$DEST/bin/sectop-lan" --devices-accept || rc=$?
  [[ -f $CONF/lan-devices.txt ]] && relabel "$CONF/lan-devices.txt"
  return "$rc"
}

install_units() {  # $1 = desktop user: its user helper + home watch
  local u inst helper=sectop-user@$1.service watch=sectop-home@$1.service
  for u in "${UNITS[@]}"; do
    install -m 0644 -o root -g root "$DEST/deploy/$u" "$UNIT_DIR/$u"
  done
  ids_old_dropin
  if [[ -e $WATCH_DROP ]]; then                 # the Rust system watch stays, this version's drop-in
    install -m 0644 -o root -g root "$DEST/$WATCH_CONF" "$WATCH_DROP"
  fi
  if flows_installed; then flows_units; fi      # the network watch stays, this version's units
  if starts_installed; then starts_units; fi    # the start watch the same
  relabel "$UNIT_DIR"/sectop*
  systemctl daemon-reload
  # one helper: another desktop user's instance (older install) goes
  for inst in $( { systemctl list-units --all --plain --no-legend 'sectop-user@*.service' \
                     'sectop-home@*.service' | awk '{print $1}'
                   find "$UNIT_DIR/multi-user.target.wants" -maxdepth 1 \( \
                     -name 'sectop-user@*.service' -o -name 'sectop-home@*.service' \) \
                     -printf '%f\n' 2>/dev/null; } | sort -u); do
    [[ $inst == "$helper" || $inst == "$watch" ]] && continue
    systemctl disable --now "$inst" >/dev/null 2>&1 || true
    log "$inst stopped + disabled (desktop user is now $1)"
  done
  ids_helper
  if flows_installed; then                      # the reader; the kernel part stays as it is
    STARTED+=(sectop-flows.service)
    systemctl restart sectop-flows.service
  fi
  if starts_installed; then
    STARTED+=(sectop-starts.service)
    systemctl restart sectop-starts.service
  fi
  # sectop-lanwatch and sectop-system before the collector: their first file is there sooner
  systemctl enable sectop-lanwatch.service sectop-system.service sectop-net.service \
    sectop.service sectop-whois.socket "$helper" "$watch" >/dev/null
  STARTED+=(sectop-lanwatch.service sectop-system.service sectop-net.service sectop.service
            sectop-whois.socket "$helper" "$watch")
  systemctl restart sectop-lanwatch.service sectop-system.service sectop-net.service \
    sectop.service sectop-whois.socket "$helper" "$watch"
}

# every unit this run started: active SETTLE s later and not restarted by systemd meanwhile
# (Restart=on-failure: a unit that dies at start is "activating" or has a higher NRestarts;
# sockets have no NRestarts, both reads empty). 0 = all fine
units_ok() {   # $@ = units
  local u st n1 bad=0
  local -A n0=()
  for u in "$@"; do n0[$u]=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || true); done
  sleep "$SETTLE"
  for u in "$@"; do
    st=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
    n1=$(systemctl show -p NRestarts --value "$u" 2>/dev/null || true)
    if [[ $st == active && $n1 == "${n0[$u]}" ]]; then
      log "$u active"
    else
      warn "$u ${st:-unknown}, restarts ${n0[$u]:-0} -> ${n1:-0}: journalctl -b -u $u"
      bad=1
    fi
  done
  return "$bad"
}

# after install_units: all active -> the version before is removed; else rollback + exit 1
check_units() {
  log "units: ${#STARTED[@]} started, checked in $SETTLE s (active, no restart meanwhile)"
  if units_ok "${STARTED[@]}"; then
    if [[ -e $DEST.old ]]; then rm -rf "$DEST.old"; fi
    SWAPPED=0
    log "all units run the new version (the version before removed)"
    return 0
  fi
  rollback || true
  die "install failed: see the unit lines above"
}

# The version before back: units stopped, $DEST.old -> $DEST, unit files from its deploy/
# (a unit it did not have: disabled + removed), the same units started and checked.
# First install (no version before): the units stay stopped, the new code stays for the
# journal. Config, lists, users and the sysusers file are not touched (a new default file
# was only written where none was).
rollback() {
  local u f
  local -a back=()
  SWAPPED=0
  warn "rollback: units stopped, the version installed before comes back"
  if (( ${#STARTED[@]} )); then systemctl stop "${STARTED[@]}" >/dev/null 2>&1 || true; fi
  if [[ ! -d $DEST.old ]]; then
    warn "first install, no version before: units stay stopped, code in $DEST (journalctl -b -u <unit>)"
    return 1
  fi
  rm -rf "$DEST.failed"
  if [[ -e $DEST ]]; then mv "$DEST" "$DEST.failed"; fi
  mv "$DEST.old" "$DEST"
  rm -rf "$DEST.failed"
  relabel "$DEST"
  local -a all=("${UNITS[@]}")
  if flows_installed; then all+=("${FLOWS_UNITS[@]}"); fi
  if starts_installed; then all+=("${STARTS_UNITS[@]}"); fi
  for u in "${all[@]}"; do
    if [[ -f $DEST/deploy/$u ]]; then
      install -m 0644 -o root -g root "$DEST/deploy/$u" "$UNIT_DIR/$u"
    elif [[ -e $UNIT_DIR/$u ]]; then
      systemctl disable --now "$u" >/dev/null 2>&1 || true
      rm -f "$UNIT_DIR/$u"
      warn "rollback: $u removed (not in the version before)"
    fi
  done
  relabel "$UNIT_DIR"/sectop*
  systemctl daemon-reload
  for u in "${STARTED[@]}"; do
    f=$u
    if [[ $u == *@*.service ]]; then f=${u%%@*}@.service; fi
    if [[ -f $UNIT_DIR/$f ]]; then back+=("$u"); fi
  done
  if (( ${#back[@]} == 0 )); then
    warn "rollback: code back in $DEST, no unit was started by this run"
    return 0
  fi
  systemctl restart "${back[@]}"
  if units_ok "${back[@]}"; then
    warn "rollback done: the version before runs again (${#back[@]} units active)"
    return 0
  fi
  warn "rollback: the version before does not run either (lines above)"
  return 1
}

# ids box (modules/ids): sectop-ids.service reads Suricata's eve.json (suricata 0640)
# through group suricata, read only, and writes a summary for the collector (core/idsd.py).
# Started only when the group exists: an unknown group in SupplementaryGroups= stops the
# unit (216/GROUP). The collector itself is not in group suricata: the drop-in an older
# install wrote (2026-11-25) goes. Install Suricata later: run install.sh again.
IDS_UNIT=sectop-ids.service
OLD_DROPIN_DIR=$UNIT_DIR/sectop.service.d
OLD_DROPIN=$OLD_DROPIN_DIR/ids.conf
ids_old_dropin() {   # before daemon-reload
  if [[ -e $OLD_DROPIN || -L $OLD_DROPIN ]]; then
    rm -f "$OLD_DROPIN"
    rmdir "$OLD_DROPIN_DIR" 2>/dev/null || true
    log "ids: collector no longer in group suricata ($OLD_DROPIN removed)"
  fi
}
ids_helper() {       # after daemon-reload
  if getent group suricata >/dev/null; then
    systemctl enable "$IDS_UNIT" >/dev/null
    STARTED+=("$IDS_UNIT")
    systemctl restart "$IDS_UNIT"
    log "ids: $IDS_UNIT started (eve.json read through group suricata, read only)"
  else
    systemctl disable --now "$IDS_UNIT" >/dev/null 2>&1 || true
    log "ids: no group suricata (Suricata not installed): $IDS_UNIT off, ids box empty"
  fi
}

# --watch-rust FILE: the system watch as the Rust program watch/build.sh wrote. First it runs
# beside the present one as a unit of its own (same user, the sandbox it will have) and both
# reports must be the same; then it takes the place, and the one before comes back when it
# does not stay up.
watch_rust() {   # $1 = file
  local prog=$1 size sum n=0 had=0 try=${WATCH_TRY%.service}
  [[ -f $DEST/$WATCH_CONF ]] || die "installed sectop is older than this option: sudo ./install.sh first"
  [[ -f $prog && ! -L $prog ]] || die "$prog: not a regular file"
  size=$(stat -c %s "$prog")
  (( size > 100000 && size < 16777216 )) || die "$prog: $size bytes, not the program of watch/build.sh"
  systemctl is-active --quiet "$WATCH" || die "$WATCH is not active: nothing to compare with"
  install -d -m 0755 "$(dirname "$WATCH_BIN")"
  TRYING=1
  # from here on root's own copy, whatever happens to FILE
  install -m 0755 -o root -g root "$prog" "$WATCH_NEW"
  [[ $(od -An -tx1 -N4 "$WATCH_NEW" | tr -d ' ') == 7f454c46 ]] || die "$prog: not a program (ELF)"
  relabel "$WATCH_NEW"
  sum=$(sha256sum < "$WATCH_NEW" | cut -c1-64)
  log "candidate: $size bytes, sha256 $sum"

  { sed -E "s/^RuntimeDirectory=.*/RuntimeDirectory=$try/; /^Before=/d; /^\[Install\]/,\$d" \
      "$DEST/deploy/$WATCH"
    sed "s|$WATCH_BIN|$WATCH_NEW|" "$DEST/$WATCH_CONF"
  } > "/run/systemd/system/$WATCH_TRY"
  relabel "/run/systemd/system/$WATCH_TRY"
  systemctl daemon-reload
  if ! systemctl start "$WATCH_TRY"; then
    journalctl --sync 2>/dev/null || true
    journalctl -b -q -o cat -n 8 --no-pager -u "$WATCH_TRY" || true
    die "candidate does not start (its last lines above), nothing changed"
  fi
  while [[ ! -e /run/$try/report.json ]] && (( n++ < 20 )); do sleep 0.5; done
  log "both run: comparing (up to a minute)"
  if ! /usr/bin/python3 -I -B "$DEST/bin/sectop-system" --compare "/run/$try"; then
    journalctl -b -q -o cat -n 5 --no-pager -u "$WATCH_TRY" || true
    die "candidate not taken: nothing changed"
  fi

  if [[ -e $WATCH_DROP ]]; then had=1; cp -p "$WATCH_BIN" "$WATCH_BIN.old"; fi
  mv -T "$WATCH_NEW" "$WATCH_BIN"
  watch_try_end
  TRYING=0
  install -d -m 0755 "$(dirname "$WATCH_DROP")"
  install -m 0644 -o root -g root "$DEST/$WATCH_CONF" "$WATCH_DROP"
  relabel "$WATCH_BIN" "$(dirname "$WATCH_DROP")"
  systemctl daemon-reload
  if systemctl restart "$WATCH" && units_ok "$WATCH"; then
    rm -f "$WATCH_BIN.old"
    log "system watch: Rust, $WATCH_BIN (sha256 ${sum:0:16}...)"
    log "  new on its own list: the program, the drop-in and its folder: sudo ./install.sh --system-accept"
    return 0
  fi
  if (( had )); then
    mv -T "$WATCH_BIN.old" "$WATCH_BIN"
    systemctl restart "$WATCH" || true
    die "the new program does not stay up: the one before is started again"
  fi
  watch_python
  die "the new program does not stay up: Python again"
}

watch_python() {
  rm -f "$WATCH_DROP" "$WATCH_BIN" "$WATCH_BIN.old"
  rmdir "$UNIT_DIR/$WATCH.d" 2>/dev/null || true
  systemctl daemon-reload
  systemctl reset-failed "$WATCH" >/dev/null 2>&1 || true
  systemctl restart "$WATCH" || die "$WATCH does not start: journalctl -b -u $WATCH"
  log "system watch: Python (core/sysd.py)"
}

# the programs of flows/build.sh in DIR -> $SBIN/.NAME.new
kernel_programs() {   # $1 = folder, then the names
  local dir=$1 p size
  shift
  [[ -e /sys/kernel/btf/vmlinux ]] || die "this kernel has no BTF (/sys/kernel/btf/vmlinux)"
  grep -qw bpf /sys/kernel/security/lsm || die "this kernel has no BPF LSM (/sys/kernel/security/lsm)"
  install -d -m 0755 "$SBIN"
  for p in "$@"; do                          # all of them, before the first one is copied
    [[ -f $dir/$p && ! -L $dir/$p ]] || die "$dir/$p: not a regular file"
    size=$(stat -c %s "$dir/$p")
    (( size > 100000 && size < 16777216 )) || die "$dir/$p: $size bytes, not a program of flows/build.sh"
  done
  for p in "$@"; do
    # from here on root's own copy, whatever happens to DIR
    install -m 0755 -o root -g root "$dir/$p" "$SBIN/.$p.new"
    [[ $(od -An -tx1 -N4 "$SBIN/.$p.new" | tr -d ' ') == 7f454c46 ]] ||
      { rm -f "$SBIN"/.sectop-*.new; die "$dir/$p: not a program (ELF)"; }
  done
}

# --- the network watch (flows/, docs/flows.md): a kernel part, its loader, its reader ---
flows_installed() { [[ -e $SBIN/sectop-flows-load ]]; }

flows_state() {   # none | log | on: the guard of the kernel part that is loaded now
  local s=none prog=${1:-$SBIN/sectop-flows-load}
  if [[ -x $prog && -d $PINS ]]; then s=$("$prog" state 2>/dev/null || echo none); fi
  [[ $s == log || $s == on ]] || s=none
  printf '%s\n' "$s"
}

flows_units() {    # before daemon-reload
  local u
  for u in "${FLOWS_UNITS[@]}"; do
    install -m 0644 -o root -g root "$DEST/deploy/$u" "$UNIT_DIR/$u"
  done
  install -d -m 0755 "$(dirname "$FLOWS_TMPFILES")"
  install -m 0644 -o root -g root "$DEST/deploy/sectop-flows.tmpfiles" "$FLOWS_TMPFILES"
  relabel "$FLOWS_TMPFILES"
}

flows_write_guard() {   # $1 = on | log
  install -d -m 0755 "$(dirname "$FLOWS_DROP")"
  printf '# written by install.sh --flows-guard\n[Service]\nEnvironment=GUARD=%s\n' "$1" > "$FLOWS_DROP.tmp"
  chmod 0644 "$FLOWS_DROP.tmp"
  mv -T "$FLOWS_DROP.tmp" "$FLOWS_DROP"
  relabel "$(dirname "$FLOWS_DROP")"
}

# the kernel part out and in again, then the reader; both must work
flows_start() {
  systemctl daemon-reload
  systemctl stop sectop-flows.service sectop-flows-load.service >/dev/null 2>&1 || true
  if [[ -d $PINS ]]; then "$SBIN/sectop-flows-load" unload >/dev/null || return 1; fi
  systemd-tmpfiles --create "$FLOWS_TMPFILES" || return 1
  systemctl reset-failed "${FLOWS_UNITS[@]}" >/dev/null 2>&1 || true
  if ! systemctl start sectop-flows-load.service; then
    journalctl --sync 2>/dev/null || true
    journalctl -b -q -o cat -n 8 --no-pager -u sectop-flows-load.service || true
    return 1
  fi
  systemctl start sectop-flows.service || return 1
  units_ok sectop-flows.service || return 1
  /usr/bin/python3 -I -B "$DEST/bin/sectop-flowcheck" --check
}

# --flows DIR: the two programs of flows/build.sh. The ones before come back when the new
# ones do not work. While the guard is on nothing can take the kernel part out: then the new
# one comes with the next boot, and until then the present one goes on with its reader.
flows_install() {   # $1 = folder
  local dir=$1 p state had=0
  [[ -f $DEST/deploy/sectop-flows.service && -f $DEST/bin/sectop-flowcheck ]] ||
    die "installed sectop is older than this option: sudo ./install.sh first"
  id sectop-flows >/dev/null 2>&1 || die "no user sectop-flows: sudo ./install.sh first"
  kernel_programs "$dir" "${FLOWS_PROGS[@]}"
  state=$(flows_state "$SBIN/.sectop-flows-load.new")
  if flows_installed; then
    had=1
    for p in "${FLOWS_PROGS[@]}"; do cp -p "$SBIN/$p" "$SBIN/.$p.old"; done
  fi
  for p in "${FLOWS_PROGS[@]}"; do
    mv -T "$SBIN/.$p.new" "$SBIN/$p"
    log "$SBIN/$p: sha256 $(sha256sum < "$SBIN/$p" | cut -c1-64)"
  done
  flows_units
  [[ -e $FLOWS_DROP ]] || flows_write_guard log
  relabel "$SBIN" "$UNIT_DIR"/sectop-flows*
  if [[ $state == on ]]; then
    systemctl daemon-reload
    systemctl enable "${FLOWS_UNITS[@]}" >/dev/null 2>&1
    systemctl start "${FLOWS_UNITS[@]}" || true          # the reader that runs is not touched
    rm -f "$SBIN"/.sectop-flows*.old
    log "network watch: new programs in place. The guard is on, so the new kernel part comes with"
    log "  the next boot; until then the present one goes on. Reboot soon"
    return 0
  fi
  if flows_start; then
    systemctl enable "${FLOWS_UNITS[@]}" >/dev/null 2>&1
    rm -f "$SBIN"/.sectop-flows*.old
    log "network watch: on, guard: $(flows_state) (log = only notes; on: --flows-guard on)"
    log "  new on the system watch's list: the programs and units: sudo ./install.sh --system-accept"
    return 0
  fi
  journalctl -b -q -o cat -n 8 --no-pager -u sectop-flows.service || true
  if (( had )); then
    for p in "${FLOWS_PROGS[@]}"; do mv -T "$SBIN/.$p.old" "$SBIN/$p"; done
    flows_start || true
    die "the new network watch does not work (lines above): the one before is started again"
  fi
  flows_off
  die "the network watch does not work (lines above): taken out again"
}

flows_guard() {   # $1 = on | log
  [[ $1 == on || $1 == log ]] || die "usage: sudo $0 --flows-guard on | log"
  flows_installed || die "no network watch: sudo ./install.sh --flows DIR first"
  flows_write_guard "$1"
  systemctl daemon-reload
  if [[ $(flows_state) == on ]]; then
    log "guard: on until the next boot, then: $1"
    return 0
  fi
  flows_start || die "the network watch does not start again (lines above)"
  log "guard: $(flows_state)"
}

flows_off() {
  local state
  state=$(flows_state)
  systemctl disable --now sectop-flows.service sectop-flows-load.service >/dev/null 2>&1 || true
  if [[ $state != on && -d $PINS ]]; then
    "$SBIN/sectop-flows-load" unload >/dev/null || warn "kernel part not taken out: it goes with the next boot"
    rmdir "$PINS" 2>/dev/null || true
  fi
  rm -f "$SBIN/sectop-flows" "$SBIN/sectop-flows-load" "$SBIN"/.sectop-flows*.{new,old} "$FLOWS_DROP"
  rmdir "$(dirname "$FLOWS_DROP")" 2>/dev/null || true
  rm -f "$UNIT_DIR/sectop-flows.service" "$UNIT_DIR/sectop-flows-load.service"
  rm -f "$FLOWS_TMPFILES"
  rm -rf "$FLOWS_RUN"
  systemctl daemon-reload
  systemctl reset-failed "${FLOWS_UNITS[@]}" >/dev/null 2>&1 || true
  log "network watch: out$([[ $state == on ]] && printf ' (guard on: its kernel part stays until the next boot)' || true)"
}

# --- the start watch (flows/, docs/starts.md): a second kernel part, its loader, its reader.
# It refuses nothing and has no guard: it can go at any time ---
starts_installed() { [[ -e $SBIN/sectop-starts-load ]]; }

starts_units() {   # before daemon-reload
  local u
  for u in "${STARTS_UNITS[@]}"; do
    install -m 0644 -o root -g root "$DEST/deploy/$u" "$UNIT_DIR/$u"
  done
  install -d -m 0755 "$(dirname "$STARTS_TMPFILES")"
  install -m 0644 -o root -g root "$DEST/deploy/sectop-starts.tmpfiles" "$STARTS_TMPFILES"
  relabel "$STARTS_TMPFILES"
}

# the kernel part out and in again, then the reader: it runs and wrote its report
starts_start() {
  local began
  systemctl daemon-reload
  systemctl stop sectop-starts.service sectop-starts-load.service >/dev/null 2>&1 || true
  if [[ -d $STARTS_PINS ]]; then "$SBIN/sectop-starts-load" unload >/dev/null || return 1; fi
  systemd-tmpfiles --create "$STARTS_TMPFILES" || return 1
  systemctl reset-failed "${STARTS_UNITS[@]}" >/dev/null 2>&1 || true
  began=$(date +%s)
  if ! systemctl start sectop-starts-load.service; then
    journalctl --sync 2>/dev/null || true
    journalctl -b -q -o cat -n 8 --no-pager -u sectop-starts-load.service || true
    return 1
  fi
  systemctl start sectop-starts.service || return 1
  units_ok sectop-starts.service || return 1
  (( $(stat -c %Y "$STARTS_REPORT" 2>/dev/null || echo 0) >= began )) ||
    { warn "$STARTS_REPORT: not written"; return 1; }
}

# --starts DIR: the two programs of flows/build.sh. The ones before come back when the new
# ones do not work
starts_install() {   # $1 = folder
  local p had=0
  [[ -f $DEST/deploy/sectop-starts.service ]] ||
    die "installed sectop is older than this option: sudo ./install.sh first"
  id sectop-starts >/dev/null 2>&1 || die "no user sectop-starts: sudo ./install.sh first"
  kernel_programs "$1" "${STARTS_PROGS[@]}"
  if starts_installed; then
    had=1
    for p in "${STARTS_PROGS[@]}"; do cp -p "$SBIN/$p" "$SBIN/.$p.old"; done
  fi
  for p in "${STARTS_PROGS[@]}"; do
    mv -T "$SBIN/.$p.new" "$SBIN/$p"
    log "$SBIN/$p: sha256 $(sha256sum < "$SBIN/$p" | cut -c1-64)"
  done
  starts_units
  relabel "$SBIN" "$UNIT_DIR"/sectop-starts*
  if starts_start; then
    systemctl enable "${STARTS_UNITS[@]}" >/dev/null 2>&1
    rm -f "$SBIN"/.sectop-starts*.old
    log "start watch: on. It only notes, it refuses nothing"
    log "  new on the system watch's list: the programs and units: sudo ./install.sh --system-accept"
    return 0
  fi
  journalctl -b -q -o cat -n 8 --no-pager -u sectop-starts.service || true
  if (( had )); then
    for p in "${STARTS_PROGS[@]}"; do mv -T "$SBIN/.$p.old" "$SBIN/$p"; done
    starts_start || true
    die "the new start watch does not work (lines above): the one before is started again"
  fi
  starts_off
  die "the start watch does not work (lines above): taken out again"
}

starts_off() {
  systemctl disable --now "${STARTS_UNITS[@]}" >/dev/null 2>&1 || true
  if [[ -d $STARTS_PINS ]]; then
    "$SBIN/sectop-starts-load" unload >/dev/null || warn "kernel part not taken out: it goes with the next boot"
    rmdir "$STARTS_PINS" 2>/dev/null || true
  fi
  rm -f "$SBIN/sectop-starts" "$SBIN/sectop-starts-load" "$SBIN"/.sectop-starts*.{new,old}
  rm -f "$UNIT_DIR/sectop-starts.service" "$UNIT_DIR/sectop-starts-load.service" "$STARTS_TMPFILES"
  systemctl daemon-reload
  systemctl reset-failed "${STARTS_UNITS[@]}" >/dev/null 2>&1 || true
  log "start watch: out (its sums stay in $(dirname "$STARTS_REPORT"))"
}

# --verify: what is installed = the tree of the commit it came from (INSTALLED-COMMIT),
# nothing more, nothing changed: every file byte for byte, every .pyc = its source as
# Python compiles it (code objects compared), root-owned, modes as install sets them, no
# link; unit files = its deploy/; the launcher link. Read only, any time; before
# harden-check --accept after an update. The code that checks comes from this clone,
# never from $DEST. Installed commit != this clone's HEAD: said, checked against the
# installed one (that commit must be in the clone).
verify() {
  local user=${SUDO_USER:-} repo rc=0 u inst cur
  [[ $user =~ $USER_RE && $user != root ]] || die "run with sudo from your login"
  [[ -d $DEST && ! -L $DEST ]] || die "not installed: $DEST"
  repo=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  inst=$(head -c 41 "$DEST/$COMMIT_FILE" 2>/dev/null | tr -d '\n' || true)
  [[ $inst =~ ^[0-9a-f]{40}$ ]] || die "$DEST/$COMMIT_FILE missing or bad (installed before --verify existed: install once more)"
  cur=$(sudo -u "$user" git -C "$repo" rev-parse --verify HEAD)
  sudo -u "$user" git -C "$repo" cat-file -e "$inst^{commit}" 2>/dev/null ||
    die "installed commit ${inst:0:12} is not in this clone (git fetch, or another clone)"
  if [[ $inst != "$cur" ]]; then
    warn "installed: ${inst:0:12}, this clone's HEAD: ${cur:0:12} (checked against the installed one)"
  fi
  TMP=$(mktemp -d)
  mkdir "$TMP/tree"
  commit_tree "$repo" "$user" "$inst" "$TMP/tree"
  /usr/bin/python3 -I -B - "$TMP/tree" "$DEST" owner <<'PY' || rc=1
import importlib.util, marshal, os, stat, sys

want_dir, dest, owner = sys.argv[1], sys.argv[2], sys.argv[3] == "owner"
SKIP = {"INSTALLED-COMMIT"}
bad, notes = [], []


def show(p):
    return "".join(c if " " <= c <= "~" else "?" for c in p)[:150]


want, want_dirs = {}, {"."}
for root, dirs, files in os.walk(want_dir):
    for d in dirs:
        want_dirs.add(os.path.relpath(os.path.join(root, d), want_dir))
    for f in files:
        p = os.path.join(root, f)
        want[os.path.relpath(p, want_dir)] = p


def pyc(path, rel):
    """__pycache__/<mod>.<tag>[.opt-N].pyc = <mod>.py one level up, compiled."""
    parts = rel.split("/")
    name = parts[-1].split(".")
    if len(name) < 3 or name[-1] != "pyc":
        return bad.append(f"{show(rel)}: not a .pyc name")
    mod, tag, opt = name[0], name[1], name[2] if len(name) == 4 else ""
    src = "/".join(parts[:-2] + [mod + ".py"])
    if src not in want:
        return bad.append(f"{show(rel)}: no source {show(src)} in the commit")
    if tag != sys.implementation.cache_tag:
        return notes.append(f"{show(rel)}: for another Python ({tag}), never loaded")
    level = {"": 0, "opt-1": 1, "opt-2": 2}.get(opt)
    if level is None:
        return bad.append(f"{show(rel)}: odd optimization part")
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != importlib.util.MAGIC_NUMBER:
        return bad.append(f"{show(rel)}: wrong magic number")
    try:
        code = marshal.loads(data[16:])
    except (ValueError, EOFError, TypeError):
        return bad.append(f"{show(rel)}: not readable")
    with open(want[src], "rb") as f:
        ref = compile(f.read(), os.path.join(dest, src), "exec", dont_inherit=True,
                      optimize=level)
    if code != ref:
        bad.append(f"{show(rel)}: CHANGED (not what its source compiles to)")


seen = set()
for root, dirs, files in os.walk(dest):
    for d in dirs + files:
        p = os.path.join(root, d)
        rel = os.path.relpath(p, dest)
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            bad.append(f"{show(rel)}: a link")
            continue
        isdir = stat.S_ISDIR(st.st_mode)
        if not isdir and not stat.S_ISREG(st.st_mode):
            bad.append(f"{show(rel)}: not a regular file")
            continue
        if owner and (st.st_uid, st.st_gid) != (0, 0):
            bad.append(f"{show(rel)}: owner {st.st_uid}:{st.st_gid}, not root")
        mode = stat.S_IMODE(st.st_mode)
        want_mode = 0o755 if isdir or (rel.startswith("bin/") and rel.count("/") == 1) else 0o644
        if rel in SKIP or rel.split("/")[-1] == "__pycache__":
            want_mode = 0o755 if isdir else 0o644
        if mode != want_mode:
            bad.append(f"{show(rel)}: mode {mode:o}, want {want_mode:o}")
        if isdir:
            if d != "__pycache__" and rel not in want_dirs:
                bad.append(f"{show(rel)}/: not in the commit")
            continue
        if rel in SKIP:
            continue
        if "/__pycache__/" in "/" + rel:
            pyc(p, rel)
            continue
        if rel not in want:
            bad.append(f"{show(rel)}: not in the commit")
            continue
        seen.add(rel)
        with open(p, "rb") as f1, open(want[rel], "rb") as f2:
            if f1.read() != f2.read():
                bad.append(f"{show(rel)}: CHANGED")
for rel in sorted(set(want) - seen):
    bad.append(f"{show(rel)}: missing")
for n in notes[:10]:
    print(f"  note: {n}")
for b in bad[:60]:
    print(f"  DIFF {b}")
if len(bad) > 60:
    print(f"  ... {len(bad) - 60} more")
print(f"  files: {len(seen)} same as the commit, .pyc checked against their sources")
sys.exit(1 if bad else 0)
PY
  local -a all=("${UNITS[@]}")
  if flows_installed; then all+=("${FLOWS_UNITS[@]}"); fi
  if starts_installed; then all+=("${STARTS_UNITS[@]}"); fi
  for u in "${all[@]}"; do
    if ! cmp -s "$TMP/tree/deploy/$u" "$UNIT_DIR/$u"; then
      warn "  DIFF $UNIT_DIR/$u: not deploy/$u of the installed commit (or missing)"
      rc=1
    fi
  done
  if [[ -e $WATCH_DROP ]]; then
    if ! cmp -s "$TMP/tree/$WATCH_CONF" "$WATCH_DROP"; then
      warn "  DIFF $WATCH_DROP: not $WATCH_CONF of the installed commit"
      rc=1
    fi
    if [[ -L $WATCH_BIN || $(stat -c '%a %u:%g' "$WATCH_BIN" 2>/dev/null) != "755 0:0" ]]; then
      warn "  DIFF $WATCH_BIN: missing, a link, or not root's 0755"
      rc=1
    else
      log "system watch: Rust, sha256 $(sha256sum < "$WATCH_BIN" | cut -c1-64) (compare: watch/build.sh, same commit)"
    fi
  fi
  if flows_installed; then
    if ! cmp -s "$TMP/tree/deploy/sectop-flows.tmpfiles" "$FLOWS_TMPFILES"; then
      warn "  DIFF $FLOWS_TMPFILES: not deploy/sectop-flows.tmpfiles of the installed commit"
      rc=1
    fi
    for u in "${FLOWS_PROGS[@]}"; do
      if [[ -L $SBIN/$u || $(stat -c '%a %u:%g' "$SBIN/$u" 2>/dev/null) != "755 0:0" ]]; then
        warn "  DIFF $SBIN/$u: missing, a link, or not root's 0755"
        rc=1
      else
        log "network watch: $u, sha256 $(sha256sum < "$SBIN/$u" | cut -c1-64) (compare: flows/build.sh, same commit)"
      fi
    done
    log "network watch: guard now $(flows_state), at the next boot $(sed -n 's/^Environment=GUARD=//p' "$FLOWS_DROP" 2>/dev/null || true)"
  fi
  if starts_installed; then
    if ! cmp -s "$TMP/tree/deploy/sectop-starts.tmpfiles" "$STARTS_TMPFILES"; then
      warn "  DIFF $STARTS_TMPFILES: not deploy/sectop-starts.tmpfiles of the installed commit"
      rc=1
    fi
    for u in "${STARTS_PROGS[@]}"; do
      if [[ -L $SBIN/$u || $(stat -c '%a %u:%g' "$SBIN/$u" 2>/dev/null) != "755 0:0" ]]; then
        warn "  DIFF $SBIN/$u: missing, a link, or not root's 0755"
        rc=1
      else
        log "start watch: $u, sha256 $(sha256sum < "$SBIN/$u" | cut -c1-64) (compare: flows/build.sh, same commit)"
      fi
    done
  fi
  if [[ ! -L $BIN || $(readlink "$BIN") != "$DEST/bin/sectop" ]]; then
    warn "  DIFF $BIN: not the link to $DEST/bin/sectop"
    rc=1
  fi
  if (( rc == 0 )); then
    log "verify ok: $DEST, ${#all[@]} unit files and $BIN = commit ${inst:0:12}"
  else
    warn "verify: DIFFERENCES above (installed commit ${inst:0:12}): changed after the install, or by hand"
  fi
  return "$rc"
}

USER_RE='^[a-z_][a-z0-9_-]{0,31}$'

# no 'cmd | grep -q' under pipefail: grep -q quits at the first match, the writer can get
# SIGPIPE and the pipe fails although the line was there
in_group() { [[ " $(id -nG "$1" 2>/dev/null) " == *" $2 "* ]]; }

# the desktop user: a login account, not the admin's privileges
check_desktop() {  # $1 = desktop user, $2 = admin
  local d=$1 uid
  [[ $d =~ $USER_RE && $d != root ]] || die "--desktop-user: bad user name '$d'"
  uid=$(id -u "$d" 2>/dev/null) || die "--desktop-user: no such user '$d'"
  (( uid >= 1000 )) || die "--desktop-user: $d is a system user (uid $uid)"
  [[ $d == "$2" ]] && return 0
  if in_group "$d" wheel; then
    warn "$d is in wheel: sudo from the desktop session (from the admin: gpasswd -d $d wheel)"
  fi
  if in_group "$d" sectop; then
    warn "$d is in group sectop: reads the UI state + whois socket. sysusers never removes"
    warn "  a member: sudo gpasswd -d $d sectop, then $d logs out and in (or reboot)"
  fi
}

# the desktop user of the install before: kept when --desktop-user is not given, so an
# update run from the admin's account does not move the user helper and the home watch to
# the admin (host 2026-11-30: an update without --desktop-user did)
kept_desktop() {  # $1 = sudo user -> the other desktop user with an enabled helper, or ""
  local f n
  local -a names=()
  for f in "$UNIT_DIR"/multi-user.target.wants/sectop-user@*.service; do
    [[ -e $f || -L $f ]] || continue
    n=${f##*/sectop-user@}
    n=${n%.service}
    if [[ $n =~ $USER_RE ]]; then names+=("$n"); fi
  done
  if (( ${#names[@]} == 1 )) && [[ ${names[0]} != "$1" ]]; then
    printf '%s\n' "${names[0]}"
  fi
  return 0
}

# --ports-accept: the ports the ports screen saw and the list does not have (core/ports.py
# accept: numbered list, all / some / none). Root reads the collector's state file.
ports_accept() {
  [[ -d $CONF ]] || die "no $CONF: install first"
  [[ -f $DEST/bin/sectop-ports ]] || die "no $DEST/bin/sectop-ports: install first"
  /usr/bin/python3 -I -B "$DEST/bin/sectop-ports" --accept
  [[ -f $CONF/ports-known.txt ]] && relabel "$CONF/ports-known.txt"
  return 0
}

main() {
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ ${1:-} == --remove ]] && { remove; return; }
  [[ ${1:-} == --check ]] && { preflight; return; }
  [[ ${1:-} == --verify ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --verify"; verify; return; }
  [[ ${1:-} == --watch-rust ]] && { [[ $# -eq 2 ]] || die "usage: sudo $0 --watch-rust FILE"; watch_rust "$2"; return; }
  [[ ${1:-} == --watch-python ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --watch-python"; watch_python; return; }
  [[ ${1:-} == --flows ]] && { [[ $# -eq 2 ]] || die "usage: sudo $0 --flows DIR"; flows_install "$2"; return; }
  [[ ${1:-} == --flows-guard ]] && { [[ $# -eq 2 ]] || die "usage: sudo $0 --flows-guard on | log"; flows_guard "$2"; return; }
  [[ ${1:-} == --flows-off ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --flows-off"; flows_installed || die "no network watch"; flows_off; return; }
  [[ ${1:-} == --starts ]] && { [[ $# -eq 2 ]] || die "usage: sudo $0 --starts DIR"; starts_install "$2"; return; }
  [[ ${1:-} == --starts-off ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --starts-off"; starts_installed || die "no start watch"; starts_off; return; }
  [[ ${1:-} == --setuid-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --setuid-accept"; setuid_accept; return; }
  [[ ${1:-} == --home-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --home-accept"; home_accept; return; }
  [[ ${1:-} == --system-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --system-accept"; list_accept system; return; }
  [[ ${1:-} == --sysctl-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --sysctl-accept"; list_accept sysctl; return; }
  [[ ${1:-} == --lan-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --lan-accept"; lan_accept; return; }
  [[ ${1:-} == --lan-devices-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --lan-devices-accept"; lan_devices_accept; return; }
  [[ ${1:-} == --ports-accept ]] && { [[ $# -eq 1 ]] || die "usage: sudo $0 --ports-accept"; ports_accept; return; }
  local desktop=""
  if [[ ${1:-} == --desktop-user ]]; then
    [[ $# -eq 2 ]] || die "usage: sudo $0 --desktop-user NAME"
    desktop=$2; shift 2
  fi
  [[ $# -eq 0 ]] || die "usage: sudo $0 [--desktop-user NAME | --check | --verify | --remove | --setuid-accept | --home-accept | --system-accept | --sysctl-accept | --lan-accept | --lan-devices-accept | --ports-accept | --watch-rust FILE | --watch-python | --flows DIR | --flows-guard on|log | --flows-off | --starts DIR | --starts-off]"
  local user=${SUDO_USER:-} repo
  [[ $user =~ $USER_RE && $user != root ]] \
    || die "run with sudo from your login (SUDO_USER missing or root)"
  if [[ -z $desktop ]]; then
    desktop=$(kept_desktop "$user")
    if [[ -n $desktop ]]; then
      log "desktop user: $desktop, as in the install before (another one: --desktop-user NAME)"
    fi
  fi
  desktop=${desktop:-$user}
  check_desktop "$desktop" "$user"
  repo=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  local member=no
  if in_group "$user" sectop; then member=yes; fi
  preflight
  install_code "$repo" "$user"
  install_users "$user"
  check_conf
  seed_setuid_list
  install_units "$desktop"
  check_units
  if [[ $desktop == "$user" ]]; then
    log "one account: $user reads sectop and runs the user helper"
  else
    log "admin $user: group sectop | desktop $desktop: user helper only, no sectop group"
  fi
  if [[ $member == yes ]]; then
    log "UI: sectop   (as $user, no sudo)"
  else
    log "UI: $user is new in group sectop: log out and in once, then: sectop"
  fi
  log "check: systemd-analyze security sectop.service sectop-net.service sectop-whois@x.service"
  log "       systemd-analyze security sectop-ids.service sectop-lanwatch.service sectop-system.service"
  log "       systemd-analyze security sectop-user@$desktop.service sectop-home@$desktop.service"
  if [[ ! -e $CONF/lan-known.txt ]]; then
    log "lan box: on your own network, its router as trusted once: sudo ./install.sh --lan-accept"
  fi
  if [[ ! -e $CONF/lan-devices.txt ]]; then
    log "devices box: my devices on this network, once they were seen: sudo ./install.sh --lan-devices-accept"
  fi
  if [[ ! -e $CONF/ports-known.txt ]]; then
    log "ports screen: after a day of normal use, the expected ports: sudo ./install.sh --ports-accept"
  fi
  if [[ ! -e $CONF/system-known.txt || ! -e $CONF/sysctl-known.txt ]]; then
    log "system watch: the first lists: sudo ./install.sh --system-accept, then --sysctl-accept"
  fi
  if [[ ! -e $CONF/home-known.txt ]]; then
    log "home watch: $desktop's account gives sectop-home read access (docs/install.md, Home"
    log "  watch), then the first list: sudo ./install.sh --home-accept"
  fi
}

main "$@"
