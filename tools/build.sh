#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
lab=$(realpath "${L4RE_LAB_DIR:-l4re}")
out=$lab/build/l4re-amd64
src=$lab/l4re-snapshot-26.09.0/src/l4
args=("O=$out" "L4DIR=$src" "CAPCOMP_DIR=$root" -j"${L4RE_JOBS:-8}")
mkdir -p build
if [[ ! -f build/zydis/src/Decoder.c ]]; then
    git clone https://github.com/zyantific/zydis.git build/zydis
    git -C build/zydis checkout --detach a2278f1d254e492f6a6b39f6cb5d1f5d515659dc
fi
if [[ ! -f build/zydis/dependencies/zycore/include/Zycore/Types.h ]]; then
    git -C build/zydis submodule update --init dependencies/zycore
fi
make -C linux "${args[@]}"
archive="$out/ext-pkg$root/linux/OBJ-amd64_gen-std-l4f/libcapcomp-linux.p.a"
ld -shared --defsym=capcomp_preserves_x87=1 -Bsymbolic -z now -z text -z max-page-size=4096 --hash-style=sysv \
    --version-script=linux/exports.map -e capcomp_main -soname linux-comp.so \
    -o build/linux-comp.so --whole-archive "$archive" --no-whole-archive
strip --strip-unneeded build/linux-comp.so
python3 tools/imports.py build/linux-comp.so "$@" >build/exports.inc.tmp
cmp -s build/exports.inc{.tmp,} || mv build/exports.inc{.tmp,}
rm -f build/exports.inc.tmp
make -C memory "${args[@]}"
make -C scheduler "${args[@]}"
make -C runtime "${args[@]}"
python3 tools/check-x87.py "$out/ext-pkg$root/runtime/OBJ-amd64_gen-std-l4f/capcomp-runtime" build/linux-comp.so "$@"
cp "$out/bin/amd64_gen/l4f/"{capcomp-runtime,scheduler-proxy,capcomp-memory} build/
