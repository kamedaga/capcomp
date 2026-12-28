#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
cd build
version=1.2.5
digest=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
if [[ ! -f musl.tgz ]]; then
    curl -fL --retry 2 -o musl.tgz.tmp "https://musl.libc.org/releases/musl-$version.tar.gz"
    mv musl.tgz.tmp musl.tgz
fi
printf '%s  musl.tgz\n' "$digest" | sha256sum -c -
if [[ ! -d musl-$version ]]; then tar xzf musl.tgz; fi
prefix=$PWD/musl
cd "musl-$version"
./configure --prefix="$prefix" --syslibdir="$prefix/lib"
make -j"${L4RE_JOBS:-8}"
make install
