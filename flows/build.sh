#!/usr/bin/env bash
#
# build.sh - build the network watch and the start watch (Rust: each a kernel part, a loader, a
# reader) from this clone's HEAD in a container without network. The same way as watch/build.sh.
#
#   flows/build.sh --image    once, and to update the compiler: Fedora's image + Fedora's rust,
#                             rust-src, cargo, clang, gcc, static glibc (downloads about 600 MB)
#   flows/build.sh DIR        tests, then the four programs: written to the new folder DIR
#
# As the admin, not root (rootless podman), from the admin's own clone: the kernel parts see
# every connection and program start of the machine, so what they are built from must not be
# writable by the desktop user. Nothing is mounted: the container gets HEAD's flows/ as a tar on stdin and
# gives the programs as one on stdout. No network, no capability, its root read only, thrown
# away after. The crates' sources are in flows/vendor, their sha256 in Cargo.lock; the kernel
# parts use none.
# Then: sudo ./install.sh --flows DIR, sudo ./install.sh --starts DIR
#
set -euo pipefail

FEDORA=44
BASE=registry.fedoraproject.org/fedora:$FEDORA
IMAGE=localhost/sectop-flows-build:$FEDORA
PROGRAMS=(sectop-flows sectop-flows-load sectop-starts sectop-starts-load)

die() { printf 'build: %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || die "not as root: podman runs as your user"
command -v podman >/dev/null || die "no podman"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

make_image() {
  podman pull "$BASE" || die "cannot download $BASE"
  podman build --pull=never --no-cache --tag "$IMAGE" - <<EOF || die "image not built"
FROM $BASE
RUN dnf -y --setopt=install_weak_deps=False install rust rust-src cargo clang gcc glibc-static tar && dnf clean all && useradd build
USER build
EOF
  podman run --rm --network=none "$IMAGE" rustc --version
  printf 'build: image %s ready\n' "$IMAGE"
}

# what a failed build leaves: the programs and the tar, then the empty folder
drop() {   # $1 = folder
  rm -f "$1/programs.tar" "${PROGRAMS[@]/#/$1/}"
  rmdir "$1" 2>/dev/null || true
}

build() {   # $1 = folder to make
  local out=$1 rev p
  [[ ! -e $out && ! -L $out ]] || die "$out exists: another name, or delete it"
  podman image exists "$IMAGE" || die "no image yet: flows/build.sh --image"
  rev=$(git -C "$HERE" rev-parse --verify --short=12 HEAD) || die "no HEAD in $HERE"
  if [[ -n $(git -C "$HERE" status --porcelain -- flows) ]]; then
    printf 'build: uncommitted changes in flows/ are not built (HEAD only)\n' >&2
  fi
  printf 'build: commit %s, tests + programs, about two minutes\n' "$rev" >&2
  mkdir -m 0700 "$out"
  if ! git -C "$HERE" archive --format=tar HEAD:flows | podman run --rm -i --network=none \
      --cap-drop=all --security-opt=no-new-privileges --read-only --pids-limit=512 \
      --tmpfs /build:rw,exec,nosuid,nodev,size=2g,mode=1777 --tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777 \
      --env HOME=/tmp --env CARGO_HOME=/tmp/cargo --workdir /build "$IMAGE" \
      sh -euc 'tar -x; ./all.sh >&2; exec tar -cf - -C out "$@"' \
      sh "${PROGRAMS[@]}" \
      > "$out/programs.tar"; then
    drop "$out"
    die "failed (lines above): no program written"
  fi
  if ! tar -xf "$out/programs.tar" -C "$out" --no-same-owner --no-same-permissions "${PROGRAMS[@]}"; then
    drop "$out"
    die "no programs came out"
  fi
  rm -f "$out/programs.tar"
  for p in "${PROGRAMS[@]}"; do
    if [[ ! -f $out/$p || -L $out/$p || $(head -c 4 "$out/$p") != $'\x7fELF' ]]; then
      drop "$out"
      die "$p: not a program"
    fi
    chmod 0755 "$out/$p"
    printf 'build: %s  %s bytes\nbuild: sha256 %s\n' "$out/$p" "$(stat -c %s "$out/$p")" "$(sha256sum < "$out/$p" | cut -c1-64)" >&2
  done
  printf 'build: next: sudo ./install.sh --flows %q\nbuild:   or: sudo ./install.sh --starts %q\n' "$out" "$out" >&2
}

case ${1:-} in
  --image) [[ $# -eq 1 ]] || die "usage: flows/build.sh --image | DIR"; make_image ;;
  ""|-*) sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  *) [[ $# -eq 1 ]] || die "usage: flows/build.sh --image | DIR"; build "$1" ;;
esac
