#!/usr/bin/env bash
#
# build.sh - build sectop-system (Rust) from this clone's HEAD in a container without network.
#
#   watch/build.sh --image    once, and to update the compiler: Fedora's image + Fedora's rust,
#                             cargo, gcc, static glibc (downloads about 400 MB)
#   watch/build.sh OUT        tests, then the program: written to the new file OUT
#
# As the admin, not root (rootless podman), from the admin's own clone: the service reads every
# file of the machine, so what it is built from must not be writable by the desktop user.
# Nothing is mounted: the container gets HEAD's watch/ as a tar on stdin and gives the program
# on stdout. No network, no capability, its root read only, thrown away after.
# The crates' sources are in watch/vendor, their sha256 in Cargo.lock.
# Then: sudo ./install.sh --watch-rust OUT
#
set -euo pipefail

FEDORA=44
BASE=registry.fedoraproject.org/fedora:$FEDORA
IMAGE=localhost/sectop-build:$FEDORA
BIN=target/x86_64-unknown-linux-gnu/release/sectop-system

die() { printf 'build: %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || die "not as root: podman runs as your user"
command -v podman >/dev/null || die "no podman"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

make_image() {
  podman pull "$BASE" || die "cannot download $BASE"
  podman build --pull=never --no-cache --tag "$IMAGE" - <<EOF || die "image not built"
FROM $BASE
RUN dnf -y --setopt=install_weak_deps=False install rust cargo gcc glibc-static tar && dnf clean all && useradd build
USER build
EOF
  podman run --rm --network=none "$IMAGE" rustc --version
  printf 'build: image %s ready\n' "$IMAGE"
}

build() {   # $1 = file to write
  local out=$1 rev
  [[ ! -e $out && ! -L $out ]] || die "$out exists: another name, or delete it"
  podman image exists "$IMAGE" || die "no image yet: watch/build.sh --image"
  rev=$(git -C "$HERE" rev-parse --verify --short=12 HEAD) || die "no HEAD in $HERE"
  if [[ -n $(git -C "$HERE" status --porcelain -- watch) ]]; then
    printf 'build: uncommitted changes in watch/ are not built (HEAD only)\n' >&2
  fi
  printf 'build: commit %s, tests + program, about a minute\n' "$rev" >&2
  if ! git -C "$HERE" archive --format=tar HEAD:watch | podman run --rm -i --network=none \
      --cap-drop=all --security-opt=no-new-privileges --read-only --pids-limit=512 \
      --tmpfs /build:rw,exec,nosuid,nodev,size=2g,mode=1777 --tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777 \
      --env HOME=/tmp --env CARGO_HOME=/tmp/cargo --workdir /build "$IMAGE" sh -euc '
        tar -x
        rustc --version >&2
        cargo test --quiet --locked --offline >&2
        cargo build --quiet --release --locked --offline --bin sectop-system >&2
        cat '"$BIN" > "$out"; then
    rm -f "$out"
    die "failed (lines above): no program written"
  fi
  [[ $(head -c 4 "$out") == $'\x7fELF' ]] || { rm -f "$out"; die "no program came out"; }
  chmod 0755 "$out"
  printf 'build: %s  %s bytes\nbuild: sha256 %s\n' "$out" "$(stat -c %s "$out")" "$(sha256sum < "$out" | cut -c1-64)" >&2
  printf 'build: next: sudo ./install.sh --watch-rust %q\n' "$out" >&2
}

case ${1:-} in
  --image) [[ $# -eq 1 ]] || die "usage: watch/build.sh --image | OUT"; make_image ;;
  ""|-*) sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  *) [[ $# -eq 1 ]] || die "usage: watch/build.sh --image | OUT"; build "$1" ;;
esac
