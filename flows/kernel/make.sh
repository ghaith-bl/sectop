#!/usr/bin/env bash
#
# make.sh DIR [clippy] - the kernel part as DIR/kernel.o, or only clippy's opinion of it.
#
# Fedora's rustc has the BPF target built in, but no core library for it (Rust's platform
# support: tier 3), so core is built first, from Fedora's own rust-src. The target makes LLVM
# bitcode; asked for assembler text instead, clang makes the object file: no bpf-linker, no
# nightly compiler, nothing from outside Fedora. RUSTC_BOOTSTRAP=1: the features that a
# stable compiler keeps closed (core's own, atomic_xadd), for these two calls only.
#
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
OUT=$1
CORE=$(rustc --print sysroot)/lib/rustlib/src/rust/library/core/src/lib.rs
[[ -f $CORE ]] || { printf 'make: no %s (package rust-src)\n' "$CORE" >&2; exit 1; }
mkdir -p "$OUT"
export RUSTC_BOOTSTRAP=1
# v3: 32-bit instructions and atomic operations that return the old value
FLAGS=(--target bpfel-unknown-none --edition 2024 --crate-type rlib -Copt-level=3 -Cpanic=abort
       -Ccodegen-units=1 -Ctarget-cpu=v3 -Cdebuginfo=0)

[[ -f $OUT/libcore.rlib ]] || rustc "${FLAGS[@]}" --crate-name core --cap-lints allow -Zforce-unstable-if-unmarked \
  --out-dir "$OUT" "$CORE"

# rustc wants this crate beside core; its contents (long division and the like) are not for BPF
rustc "${FLAGS[@]}" --crate-name compiler_builtins --out-dir "$OUT" -Zunstable-options \
  --extern "noprelude:core=$OUT/libcore.rlib" - <<< '#![feature(compiler_builtins)] #![allow(internal_features)] #![compiler_builtins] #![no_std]'

KERNEL=("${FLAGS[@]}" --crate-name sectop_kernel --extern "noprelude:core=$OUT/libcore.rlib"
        --extern "noprelude:compiler_builtins=$OUT/libcompiler_builtins.rlib"
        -Zunstable-options "$HERE/src/lib.rs")
if [[ ${2:-} == clippy ]]; then
  CLIPPY_CONF_DIR=$HERE/.. clippy-driver "${KERNEL[@]}" --emit=metadata --out-dir "$OUT" -D warnings \
    -W clippy::pedantic -D clippy::undocumented_unsafe_blocks -A clippy::inline_always
  exit 0
fi
rustc "${KERNEL[@]}" -D warnings --emit="asm=$OUT/kernel.s"
clang -target bpf -mcpu=v3 -c "$OUT/kernel.s" -o "$OUT/kernel.o"
