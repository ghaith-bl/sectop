#!/usr/bin/env bash
#
# all.sh - tests and the four programs into out/, in this folder. Run by build.sh in the
# container and by CI: the same steps in the same folder, so the same bytes.
#
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
rustc --version
clang --version | head -n 1
kernel/make.sh "$PWD/kernel-out"
export SECTOP_KERNEL=$PWD/kernel-out/kernel.o SECTOP_STARTS=$PWD/kernel-out/starts.o
cargo test --quiet --locked --offline
cargo build --quiet --release --locked --offline --bins
mkdir -p out
cp target/x86_64-unknown-linux-gnu/release/sectop-{flows,starts}{,-load} out/
sha256sum kernel-out/{kernel,starts}.o out/*
