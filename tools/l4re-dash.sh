#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
work_dir=${1:?Usage: l4re-dash.sh <work directory>}
[[ "$work_dir" == /* && "$work_dir" != / ]] || exit 1
cache="$work_dir/dash-alpine"
archive="$cache/dash-0.5.13.1-r2.apk"
mkdir -p "$cache"
# 配布ELFをそのまま使う。取得したAPKのinstall scriptは実行しない。
if [[ ! -f "$archive" ]]; then
    partial=$(mktemp "$cache/download.XXXXXX")
    trap 'rm -f -- "$partial"' EXIT
    curl -fL --retry 2 --connect-timeout 10 --max-time 120 \
        https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/dash-0.5.13.1-r2.apk -o "$partial"
    printf '%s  %s\n' 19efd2b6bc7cda203cfbdf3efa2fbbdd027430fcb5f2a63e9ee9a83cd93771f0 "$partial" | sha256sum -c -
    mv -- "$partial" "$archive"
fi
printf '%s  %s\n' 19efd2b6bc7cda203cfbdf3efa2fbbdd027430fcb5f2a63e9ee9a83cd93771f0 "$archive" | sha256sum -c -
tar --warning=no-unknown-keyword --no-same-owner -xzf "$archive" -C "$cache" usr/bin/dash
cp -- "$cache/usr/bin/dash" "$work_dir/dash-linux"
printf '%s  %s\n' aa07217ca9ad2590c13cda04784df1d9218d665a81bb768db9fa58c410c5334a "$work_dir/dash-linux" | sha256sum -c -

# capcompと同じ配布muslを使い、組込み・外部実行・パイプをnative Linuxでも先に確認する。
(cd "$project_dir/tests/l4re/files" && env -i "$work_dir/busybox-musl" "$work_dir/dash-linux" -ec '
    value=dash; test "$value" = dash; test "$((2 + 3))" = 5
    bytes=$("$1" "$2" cat public.txt | "$1" "$2" wc -c)
    test "$bytes" = 8
    printf "PASS: Unmodified Alpine dash completed native builtins, external commands, and a pipeline.\n"
' dash "$work_dir/busybox-musl" "$work_dir/busybox")
