#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
lab_dir=$(realpath -m -- "${L4RE_LAB_DIR:-$project_dir/l4re}")
fail() { printf 'capcomp-runtime: %s\n' "$*" >&2; exit 1; }
[[ "$lab_dir" == /* && "$lab_dir" != / && "$lab_dir" != *[[:space:]:]* ]] \
    || fail 'L4RE_LAB_DIR must be an absolute path without whitespace or colons.'
source_dir="$lab_dir/l4re-snapshot-26.09.0/src/l4"
l4re_dir="$lab_dir/build/l4re-amd64"
kernel_dir="$lab_dir/build/fiasco-amd64"
port_dir="$project_dir/linux"
work_dir="$lab_dir/build/capcomp-tests"
mode=${1:-run}
selected_case=${L4RE_CASE:-all}
jobs=${L4RE_JOBS:-8}
cpus=${L4RE_CPUS:-1}
[[ "$cpus" =~ ^[1-9][0-9]*$ && "$cpus" -le 64 ]] || fail 'L4RE_CPUS must be between 1 and 64.'
[[ "$mode" == build || "$mode" == run || "$mode" == check ]] || fail 'Usage: l4re-capcomp.sh [build|run|check]'
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || fail 'L4RE_JOBS must be a positive integer.'
case "$selected_case" in
    all) image_entry=capcomp ;;
    pool) image_entry=capcomp_pool ;;
    module) image_entry=capcomp_module ;;
    migration) image_entry=capcomp_migration; cpus=4 ;;
    dynamic) image_entry=capcomp_dynamic ;;
    bypass-dynamic) image_entry=capcomp_bypass_dynamic ;;
    busybox) image_entry=capcomp_busybox ;;
    sqlite) image_entry=capcomp_sqlite ;;
    shell) image_entry=capcomp_shell ;;
    dash) image_entry=capcomp_dash ;;
    exec) image_entry=capcomp_exec ;;
    *) fail 'L4RE_CASE must be all, pool, module, migration, dynamic, bypass-dynamic, busybox, sqlite, shell, dash, or exec.' ;;
esac
[[ -x "$kernel_dir/fiasco" && -f "$l4re_dir/Makefile" ]] || fail 'Build Fiasco and L4Re first: make l4re-build'
mkdir -p "$work_dir" "$lab_dir/logs"
bash "$project_dir/tools/build.sh"
if [[ -x "$project_dir/build/musl/bin/musl-gcc" ]]; then
    export PATH="$project_dir/build/musl/bin:$PATH"
    export L4RE_MUSL_LOADER=${L4RE_MUSL_LOADER:-$project_dir/build/musl/lib/libc.so}
fi
cp "$project_dir/tests/l4re/files/"{public,secret}.txt "$work_dir/"

if [[ "$selected_case" == pool ]]; then
    gcc -nostdlib -static -Wl,-Ttext-segment=0x40000000 \
        "$project_dir/tests/l4re/fault-linux.S" -o "$work_dir/fault-linux"
    cp "$project_dir/tests/l4re/pool.cfg" "$work_dir/"
    musl-gcc -static -no-pie -O2 -Wall -Wextra -Werror \
        "$project_dir/tests/l4re/quota-linux.c" -o "$work_dir/quota-linux"
    musl-gcc -static -no-pie -pthread -O2 -Wall -Wextra -Werror \
        "$project_dir/tests/l4re/pool-linux.c" -o "$work_dir/pool-linux"
elif [[ "$selected_case" == migration ]]; then
    test_dir="$project_dir/tests/l4re/migration"
    make -C "$test_dir" O="$l4re_dir" L4DIR="$source_dir" -j"$jobs"
    cp "$test_dir/migration.cfg" "$l4re_dir/bin/amd64_gen/l4f/migration-test" "$work_dir/"
elif [[ "$selected_case" == module ]]; then
    cp "$project_dir/tests/l4re/module.cfg" "$work_dir/"
    module_flags=(-O2 -shared -nostdlib -fPIC -ftls-model=initial-exec -fno-stack-protector
                  -I"$project_dir/include" -Wl,--hash-style=sysv,-z,now,-z,text)
    c++ "${module_flags[@]}" -Wl,-e,capcomp_main -o "$work_dir/test-module.so" "$project_dir/tests/l4re/module.cc"
    c++ "${module_flags[@]}" -o "$work_dir/companion.so" "$project_dir/tests/l4re/companion.cc"
elif [[ "$selected_case" == busybox || "$selected_case" == shell || "$selected_case" == dash ]]; then
    bash "$project_dir/tools/l4re-busybox.sh" "$work_dir"
    if [[ "$selected_case" == dash ]]; then bash "$project_dir/tools/l4re-dash.sh" "$work_dir"; fi
elif [[ "$selected_case" == sqlite ]]; then
    bash "$project_dir/tools/l4re-sqlite.sh" "$work_dir"
else
    command -v musl-gcc >/dev/null || fail 'musl-gcc is required; install musl-tools.'
    musl_loader=${L4RE_MUSL_LOADER:-/lib/ld-musl-x86_64.so.1}
    [[ -f "$musl_loader" ]] || fail 'Set L4RE_MUSL_LOADER to the musl interpreter.'
    cp "$musl_loader" "$work_dir/ld-musl-x86_64.so.1"
    if [[ "$selected_case" == exec ]]; then
        musl-gcc -static -no-pie -O2 -Wall -Wextra -Werror -mno-red-zone \
            -o "$work_dir/exec-probe" "$project_dir/tests/l4re/exec-linux.c"
        # Two amd64 entry points, one page apart: return 42 and invoke getpid.
        printf '\xb8\x2a\x00\x00\x00\xc3' > "$work_dir/exec-code.bin"
        truncate -s 4096 "$work_dir/exec-code.bin"
        printf '\x90%.0s' {1..64} >> "$work_dir/exec-code.bin"
        printf '\xb8\x27\x00\x00\x00\x0f\x05\xc3' >> "$work_dir/exec-code.bin"
        truncate -s $((4096 + 512 * 1024)) "$work_dir/exec-code.bin"
        # execve must reach the ELF parser even when the source checkout has mode 0644.
        install -m 0755 "$project_dir/tests/l4re/files/public.txt" "$work_dir/public.txt"
        (cd "$work_dir" && timeout 20s env -i "$work_dir/exec-probe" native) \
            > "$work_dir/ex-ok.native.out"
    fi
    if [[ "$selected_case" == all ]]; then
        cc -static -no-pie -nostdlib -O2 -Wall -Wextra -Werror -fno-pie -fno-builtin \
            -fno-stack-protector -fcf-protection=none -mno-red-zone -mgeneral-regs-only \
            -o "$work_dir/policy-linux" "$project_dir/tests/l4re/policy-entry.S" \
            "$project_dir/tests/l4re/policy-linux.c"
        (cd "$project_dir/tests/l4re/files" && timeout 20s env -i "$work_dir/policy-linux" all success) \
            > "$work_dir/cap-ok.native.out"
        for target in resources-linux pthread-linux quota-linux; do
            musl-gcc -static -no-pie -O2 -Wall -Wextra -Werror -pthread \
                -o "$work_dir/$target" "$project_dir/tests/l4re/$target.c"
            # 同じELFを先にLinuxでも実行し、fixtureや試験器の失敗を互換層の失敗と混同しない。
            (cd "$project_dir/tests/l4re/files" && timeout 20s env -i "$work_dir/$target")
        done
    fi
    if [[ "$selected_case" == all || "$selected_case" == dynamic ]]; then
        tar --format=ustar -cf "$work_dir/fixture.tar" -C "$work_dir" public.txt
        musl-gcc -shared -fPIC -O2 -Wall -Wextra -Werror -mno-red-zone \
            -Wl,-soname,libcapcomp-example.so -o "$work_dir/libcapcomp-example.so" \
            "$project_dir/tests/l4re/dynamic-library.c"
        # ホスト用のPT_INTERPだけを差し替え、カーネルのauxvも検査する。
        for variant in native guest; do
            interp=$musl_loader
            target=dynamic-hello.native
            if [[ $variant == guest ]]; then
                interp=/lib/ld-musl-x86_64.so.1
                target=dynamic-hello
            fi
            musl-gcc -fPIE -pie -O2 -Wall -Wextra -Werror -mno-red-zone \
                -Wl,--dynamic-linker,"$interp",-rpath,/lib -L"$work_dir" -o "$work_dir/$target" \
                "$project_dir/tests/l4re/dynamic-hello.c" -lcapcomp-example
        done
        env -i LD_LIBRARY_PATH="$work_dir" "$work_dir/dynamic-hello.native" native
    fi
    if [[ "$selected_case" == all || "$selected_case" == bypass-dynamic ]]; then
        # 実際にリンクしたnative Envの位置を渡す。固定番地や秘密のcap番号を隔離の前提にしない。
        unstripped="$l4re_dir/ext-pkg$project_dir/runtime/OBJ-amd64_gen-std-l4f/capcomp-runtime"
        env_address=$(nm -n "$unstripped" | awk '$3 == "l4re_global_env" { print "0x" $1 }')
        [[ "$env_address" =~ ^0x[[:xdigit:]]+$ ]] || fail 'Cannot locate l4re_global_env.'
        c++ -std=c++17 -O2 -Wall -Wextra -Werror -mno-red-zone -mgeneral-regs-only \
            -fno-exceptions -fno-rtti -fno-stack-protector -fcf-protection=none \
            -I"$port_dir" -c "$project_dir/tests/l4re/bypass-count.cc" -o "$work_dir/bypass-count.o"
        musl-gcc -shared -nostdlib -fPIC -Wl,-soname,libcapcomp-native.so \
            -o "$work_dir/libcapcomp-native.so" "$project_dir/tests/l4re/bypass-native.S"
        musl-gcc -no-pie -fno-pie -O2 -Wall -Wextra -Werror -fno-builtin -fno-stack-protector \
            -fcf-protection=none -mno-red-zone -mgeneral-regs-only \
            -I"$l4re_dir/include/amd64" -I"$l4re_dir/include" -DCAPCOMP_ENV_ADDRESS="$env_address" \
            -DCAPCOMP_DYNAMIC_PROBE -Wl,--dynamic-linker,/lib/ld-musl-x86_64.so.1,-rpath,/lib -L"$work_dir" -o "$work_dir/dynamic-bypass" \
            "$project_dir/tests/l4re/dynamic-bypass.c" "$project_dir/tests/l4re/bypass-linux.c" \
            "$project_dir/tests/l4re/bypass-linux-call.S" "$work_dir/bypass-count.o" -lcapcomp-native
        (cd "$project_dir/tests/l4re/files" && env -i LD_LIBRARY_PATH="$work_dir" "$musl_loader" "$work_dir/dynamic-bypass" native public)
        hidden=$(mktemp -d "$work_dir/native-hidden.XXXXXX")
        cp "$project_dir/tests/l4re/files/public.txt" "$hidden/"
        (cd "$hidden" && env -i LD_LIBRARY_PATH="$work_dir" "$musl_loader" "$work_dir/dynamic-bypass" native hidden)
    fi
fi
if [[ "$mode" == build ]]; then
    printf 'Build complete: capcomp-runtime and the selected Linux ELFs.\n'
    exit 0
fi

case ${L4RE_ACCEL:-kvm} in
    kvm)
        [[ -r /dev/kvm && -w /dev/kvm ]] || fail '/dev/kvm is unavailable; use L4RE_ACCEL=tcg.'
        accelerator=(-accel kvm -cpu host) ;;
    tcg) accelerator=(-accel tcg -cpu max) ;;
    *) fail 'L4RE_ACCEL must be kvm or tcg.' ;;
esac
make -C "$l4re_dir" "E=$image_entry" elfimage "MODULES_LIST=$port_dir/modules.list" \
    "MODULE_SEARCH_PATH=$project_dir/build:$kernel_dir:$port_dir:$work_dir"
command=(/usr/bin/qemu-system-x86_64 -kernel "$l4re_dir/images/l4re_$image_entry.elf"
    -machine q35 "${accelerator[@]}" -m 512 -smp "$cpus" -display none
    -serial stdio -monitor none -nic none -no-reboot)
if [[ "$selected_case" == shell || "$selected_case" == dash ]]; then
    command=(/usr/bin/qemu-system-x86_64 -kernel "$l4re_dir/images/l4re_$image_entry.elf"
        -machine q35 "${accelerator[@]}" -m 512 -smp "$cpus" -display none
        -chardev stdio,id=capcomp_console,signal=off,mux=on -serial chardev:capcomp_console
        -monitor none -nic none -no-reboot)
fi
if [[ "$mode" == run ]]; then
    if [[ "$selected_case" == shell || "$selected_case" == dash ]]; then
        printf 'Starting capcomp-runtime. Ctrl+C/Ctrl+Z control the guest job; Ctrl+A, then x exits QEMU.\n'
        exec python3 "$project_dir/tools/l4re-console.py" "${command[@]}"
    fi
    printf 'Starting capcomp-runtime. Press Ctrl+C to exit QEMU.\n'
    exec "${command[@]}"
fi
if [[ "$selected_case" == shell || "$selected_case" == dash ]]; then
    guest_shell=busybox
    if [[ "$selected_case" == dash ]]; then guest_shell=dash; fi
    exec python3 "$project_dir/tests/l4re/shell.py" "$lab_dir/logs/capcomp-$selected_case-${L4RE_ACCEL:-kvm}.log" \
        --shell "$guest_shell" \
        --timeout "${L4RE_CHECK_TIMEOUT:-90}" -- "${command[@]}"
fi
python3 "$project_dir/tests/l4re/check.py" "$selected_case" "$work_dir" \
    "$lab_dir/logs/capcomp-$selected_case-${L4RE_ACCEL:-kvm}.log" \
    --timeout "${L4RE_CHECK_TIMEOUT:-90}" -- "${command[@]}"
