#!/bin/sh
set -eu

case ${1:-} in
    --check|--write) ;;
    *) echo 'Usage: rebuild.sh --check|--write' >&2; exit 2 ;;
esac

cd "$(dirname "$0")"
zig=${ZIG:-zig}
if [ "$("$zig" version)" != 0.17.1 ]; then
    echo 'Zig 0.17.1 is required for byte-for-byte reproduction.' >&2
    exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-$tmp/global-cache}
export ZIG_LOCAL_CACHE_DIR=${ZIG_LOCAL_CACHE_DIR:-$tmp/local-cache}
"$zig" cc -target bpfel-freestanding -mcpu=v4 -O2 -g0 -ffreestanding -fno-stack-protector -fno-ident \
    -fno-unwind-tables -fno-asynchronous-unwind-tables \
    -Wall -Wextra -Werror -c faults.c -o "$tmp/faults.o"
"$zig" cc -target x86_64-linux-musl -O2 -g0 -UNDEBUG -static -Wall -Wextra -Werror \
    collect_test.c -o "$tmp/collect_test"
"$tmp/collect_test"

case $1 in
    --check) cmp "$tmp/faults.o" faults.o ;;
    --write) cp "$tmp/faults.o" faults.o ;;
esac
