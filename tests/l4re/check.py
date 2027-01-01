"""公開用の代表ケースを、終了状態・実際の出力・捕捉の証拠で確認する。"""
import argparse
from pathlib import Path
import re
import selectors
import subprocess
import time
from log import normalize

CASES = {
    "pool": ("pool",),
    "module": ("module",),
    "migration": ("placement", "migration"),
    "all": ("dynamic", "files", "pthread", "quota", "db-full", "db-hide",
            "cap-ok", "no-out", "no-file", "low-mem", "no-mem", "no-proc", "lo-proc"),
    "dynamic": ("dynamic",),
    "bypass-dynamic": ("db-full", "db-hide"),
    "busybox": ("bb-echo", "bb-cat", "bb-hide", "bb-secr", "bb-full", "bb-sha", "bb-wc"),
    "sqlite": ("sq-mem", "sq-read"),
    "exec": ("ex-ok", "ex-low"),
}
EXIT_STATUS = {"module": 37, "bb-hide": 1, "bb-secr": 1}
DENIED_CAPS = {"no-out": "linux_stdout", "no-file": "linux_files",
               "no-mem": "linux_memory", "no-proc": "linux_process"}
LIMITED_CAPS = {"low-mem": "linux_memory", "lo-proc": "linux_process"}
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
DONE = re.compile(r"\[capcomp-suite\] complete cases=(\d+) failed=(\d+)")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def capture(command, path, timeout):
    require(command and timeout > 0, "Expected a QEMU command and positive timeout")
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    data = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with path.open("wb") as output:
            while time.monotonic() < deadline:
                for key, _ in selector.select(0.2):
                    chunk = key.fileobj.read1(65536)
                    require(chunk, "QEMU exited before the suite completed")
                    data.extend(chunk)
                    output.write(chunk)
                    output.flush()
                text = ANSI.sub("", data.decode(errors="replace")).replace("\r", "")
                if DONE.search(text):
                    return normalize(text)
            raise RuntimeError("The suite timed out")
    finally:
        selector.close()
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def validate(text, selected, work):
    expected = CASES[selected]
    require("Welcome to the L4Re Microkernel!" in text, "Guest kernel did not boot")
    results = re.findall(r"\[capcomp-result\] case=([\w-]+) status=(\d+)", text)
    require(sorted(results) == sorted((name, str(EXIT_STATUS.get(name, 0))) for name in expected),
            "Missing, failed, or unexpected guest tasks")
    require(DONE.findall(text) == [(str(len(expected)), "0")], "Incomplete suite")
    if selected == "pool":
        require("PASS: killed owner, EOF, CoW and quota reuse." in text, "Missing owner recovery")
        require("PASS: sparse 2 GiB pool mapping and fork" in text, "Missing sparse pool test")
        require("PASS: fork child synchronous signals" in text, "Missing guest exception delivery")
        require("pool inheritance passed" in text and "pool teardown passed" in text and "pool passed" in text, "Incomplete pool tests")
        require("pool residency passed" in text and "PASS: Shared mmap reservations" in text,
                "Missing page residency or quota results")
        require(text.count("pool cycles fork=") == 5 and "method=pool+moe-cow" in text,
                "Missing fork timings or page pool inheritance")
        for line in text.splitlines():
            if "pool " in line and ("ns=" in line or "cycles" in line):
                print(line)
        print("PASS: private pages, parallel faults, inheritance, discard, and task teardown")
        return
    if selected == "migration":
        require("sched online=f mode=place" in text, "Initial placement mode not enabled")
        require("placement masks pinned=2 flexible=2" in text, "Unexpected migration in placement mode")
        require("sched online=f mode=balance" in text, "Dynamic balancing not enabled")
        require("migration masks pinned=2 flexible=a" in text, "Unexpected CPU assignment")
        print("PASS: Only the eligible worker migrated from CPU 1 to CPU 3.")
        return
    if selected == "module":
        require("PASS: Runtime modules initialized" in text, "Runtime module failed")
        print("PASS: Two modules, cross-module functions, data, TLS and constructor order.")
        return
    for case in expected:
        output = (case + "-out")[:8]
        diagnostic = "\n".join(re.findall(rf"^{case}\s*\| (.*)$", text, re.M))
        actual = "".join(line + "\n" for line in re.findall(rf"^{output}\s*\| (.*)$", text, re.M))
        status = EXIT_STATUS.get(case, 0)
        require(re.search(rf"Guest exited: status={status} calls=[1-9]\d* ", diagnostic), f"No dispatch evidence: {case}")
        require(re.search(r"dropped=rom aliases=\d+ probe=removed", diagnostic), f"Startup ROM remained: {case}")
        if case == "dynamic":
            require("PASS: Dynamic musl auxv, relocation, constructors, TLS, shared-library syscall, and fork." in actual,
                    "Dynamic startup or fork failed")
            for feature in ("Memfd file-backed", "Eventfd counters", "Epoll level-triggered",
                            "Epoll edge", "Named Unix sockets", "Object lifetime across fork", "Unix socketpair and SCM_RIGHTS"):
                require(f"PASS: {feature}" in actual, f"Missing dynamic test: {feature}")
        elif case == "files":
            require("PASS: File operations, private mappings, zeroing, partial protection, and unmapping." in actual,
                    "Resource operations failed")
        elif case == "quota":
            require("PASS: killed owner, EOF, CoW and quota reuse." in actual,
                    "Missing owner recovery")
            require("PASS: Shared mmap reservations and fork under 64 MiB." in actual,
                    "Guest reservation checks were skipped")
        elif case == "pthread":
            require("PASS: Split mapping offsets and private writes across fork." in actual,
                    "Split mapping restore failed")
            require("PASS: Concurrent clone publishes parent and child TIDs." in actual,
                    "Concurrent clone failed")
            require("PASS: x87, MXCSR and XMM across syscall, signal return, fork and clone." in actual,
                    "Guest floating point state corrupted")
            require("PASS: GS across syscalls, thread switches and fork." in actual, "Guest GS corrupted")
            require("PASS: Signal interruption and fork during Unix socket read." in actual,
                    "Socket wait across process control failed")
            require("PASS: Concurrent Unix socket streams and EOF." in actual, "Unix stream concurrency failed")
            require("PASS: Private futex compare, requeue and bitset wake." in actual,
                    "Private futex requeue failed")
            require("PASS: Signal and fork during requeued private futex wait." in actual,
                    "Interrupting a requeued futex failed")
            require("PASS: Blocking eventfd reader and saturated writer across fork." in actual,
                    "Blocking eventfd fork failed")
            require("PASS: Poll timer rearm and alias notification." in actual,
                    "Poll subscription failed")
            require("PASS: Concurrent epoll one-shot delivery and descriptor reuse." in actual,
                    "Concurrent epoll delivery failed")
            require("PASS: Concurrent ioctl, clock_nanosleep and mprotect made progress." in actual,
                    "Mapping readers did not make progress")
            require("PASS: Concurrent noreplace and mprotect against fixed replacement." in actual,
                    "Competing mmap and mprotect failed")
            require("PASS: Concurrent guest access, mprotect, munmap and fixed remap." in actual,
                    "Concurrent memory access failed")
            require("PASS: Pthread create/join, private TLS, mutex, condition variable, and futex." in actual,
                    "Thread operations failed")
            require("PASS: Async signal preserved GPR, flags, XMM, red zone, and TLS." in actual,
                    "Asynchronous signal state was corrupted")
            require(re.search(r"\blseek=200\b", diagnostic), "Worker syscalls lost or double counted")
            require("PASS: Fork with a computing peer and separate private and process signals." in actual,
                    "Concurrent fork and signal delivery failed")
            require("PASS: Two waiters reaped one child exactly once." in actual, "Competing waitpid failed")
            tids = re.search(r"gettid_cached=(\d+)", diagnostic)
            require(tids and int(tids[1]) >= 200, "Worker cached TID calls lost")
            cached = re.search(r"getpid_cached=(\d+)", diagnostic)
            require(cached and int(cached[1]) >= 200, "Worker fast-path calls lost")
        elif case.startswith("db-"):
            secret = "readable" if case == "db-full" else "hidden"
            require(f"PASS: route=shim public=readable secret={secret}" in actual, f"Shim policy failed: {case}")
            require(f"PASS: route=native-l4 public=readable secret={secret} rom-secret=hidden rom-cap=absent" in actual,
                    f"Native IPC policy failed: {case}")
            require("PASS: Native L4 IPC used an unpatched overlapping instruction." in actual,
                    f"The bypass was not exercised: {case}")
            counts = re.findall(r"^BYPASS_COUNTS shim_before=(\d+) shim_after=(\d+) "
                                r"native_before=(\d+) native_after=(\d+)$", actual, re.M)
            require(len(counts) == 1, f"Missing or duplicate bypass counter comparison: {case}")
            shim_before, shim_after, native_before, native_after = map(int, counts[0])
            require(shim_before > 0 and shim_after == shim_before + 2, f"Shim counter control failed: {case}")
            require(native_before == shim_after and native_after == native_before,
                    f"Native IPC changed the shim call count: {case}")
        elif case in DENIED_CAPS or case in LIMITED_CAPS:
            # 終了0はゲストがerrnoを検査した結果。起動設定も照合し、別の権限での成功を混ぜない。
            require(actual == "", f"Unexpected policy output: {case}")
            if case in DENIED_CAPS:
                require(f"name={DENIED_CAPS[case]} " not in diagnostic, f"Denied capability was supplied: {case}")
            else:
                require(re.search(rf"name={LIMITED_CAPS[case]} quota=65536 used=\d+", diagnostic),
                        f"Expected a 64 KiB allocator: {case}")
        elif case == "ex-low":
            require(actual == "PASS: Exec preparation failure preserved the old image.\n", "Exec failure changed the old image")
            require("name=linux_memory quota=65536 " in diagnostic, "Missing exec allocation limit")
            require("name=linux_stdin rights=4" in diagnostic, "Expected a read-only input capability")
        else:
            require(actual == (work / f"{case}.native.out").read_text(), f"Native output mismatch: {case}")
        if case == "ex-ok":
            require("PASS: descriptor exhaustion, truncated rights and reuse." in actual,
                    "Missing descriptor exhaustion test")
            require("PASS: Sparse descriptor, soft limit, large poll and directory inheritance." in actual,
                    "Missing sparse descriptor test")
            # 起動確認の前に、渡された cap と R だけを残した複製をカーネルで比較する。
            readers = set(re.findall(r"\[capcomp-fork\] child=(\d+) fresh-native=yes "
                                     r"guest-restored=yes startup-caps=absent events=ro", diagnostic))
            forks = re.findall(r"\[capcomp-fork\] parent=(\d+) child=(\d+) method=", diagnostic)
            require(any(parent in readers and child in readers for parent, child in forks),
                    "Missing read-only process snapshots across two fork generations")
            # exec-code.bin has one syscall per range. Scan both in the parent,
            # then only the different offset after each of the two execs.
            require(diagnostic.count("Scan: candidates=1 accepted=1 covered=0") == 4,
                    "Unexpected executable mapping reuse across exec")
        print(f"PASS: {case}")


def main():
    parser = argparse.ArgumentParser(description="Run the small L4Re test suite")
    parser.add_argument("case", choices=CASES)
    parser.add_argument("work", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--timeout", type=float, default=90)
    args, command = parser.parse_known_args()
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        validate(capture(command, args.log, args.timeout), args.case, args.work)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"FAIL: {error}. Log: {args.log}\n")


if __name__ == "__main__":
    main()
