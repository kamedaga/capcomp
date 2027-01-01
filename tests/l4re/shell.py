"""配布シェルへ一行ずつ入力し、組込み・別task・パイプ・ジョブ制御を確認する。"""
import argparse
from pathlib import Path
import re
import selectors
import subprocess
import time

from check import ANSI, require

COMMANDS = (
    ("PS1='capcomp> '; value=builtin; echo \"$value\"-ready", "builtin-ready"),
    ("/bin/echo external; printf 'echo-status:%s\\n' \"$?\"", "echo-status:0"),
    ("/bin/cat public.txt; printf 'cat-status:%s\\n' \"$?\"", "cat-status:0"),
    ("/bin/false; printf 'false-status:%s\\n' \"$?\"", "false-status:1"),
    ("/bin/not-published; printf 'hidden-status:%s\\n' \"$?\"", "hidden-status:127"),
    ("echo \"$value\"-survived", "builtin-survived"),
    ("printf 'builtin-pipe\\n' | read value; printf 'builtin-pipe-status:%s\\n' \"$?\"", "builtin-pipe-status:0"),
    ("bytes=$(/bin/cat < public.txt | /bin/wc -c); printf 'input-bytes:%s\\n' \"$bytes\"", "input-bytes:8"),
    ("bytes=$(/bin/busybox seq 1 3000 | /bin/wc -l); printf 'pipe-lines:%s\\n' \"$bytes\"", "pipe-lines:3000"),
    ("printf '%s' first > /tmp/out; printf '%s\\n' second >> /tmp/out; /bin/cat /tmp/out", "firstsecond"),
    ("/bin/cat public.txt > /tmp/out; /bin/cat < /tmp/out; printf 'redirect-status:%s\\n' \"$?\"", "redirect-status:0"),
    ("printf '%s\\n' descriptor >&2; printf 'dup-status:%s\\n' \"$?\"", "dup-status:0"),
    ("bytes=$(/bin/busybox yes data | /bin/busybox head -c 32 | /bin/wc -c); printf 'early-bytes:%s\\n' \"$bytes\"", "early-bytes:32"),
    ("/bin/busybox yes x | /bin/busybox head -c 70000 > /tmp/full; printf 'full-status:%s\\n' \"$?\"", "full-status:1"),
    ("bytes=$(/bin/wc -c < /tmp/full); printf 'limited-bytes:%s\\n' \"$bytes\"", "limited-bytes:65536"),
    ("/bin/cat < secret.txt; printf 'private-input:%s\\n' \"$?\"", "private-input:{redirect_status}"),
    ("echo denied > public.txt; printf 'rom-write:%s\\n' \"$?\"", "rom-write:{redirect_status}"),
    ("echo \"$value\"-after-pipes", "builtin-after-pipes"),
    ("/bin/busybox setsid /bin/sh -c 'if /bin/true </dev/tty; then echo attached; "
     "else echo tty-$1; fi' sh detached | /bin/cat", "tty-detached"),
)


def run(command, log, timeout, shell):
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    data = bytearray()
    deadline = time.monotonic() + timeout
    current = ""

    def until(marker, offset=0):
        nonlocal current
        step_deadline = min(deadline, time.monotonic() + 20)
        while time.monotonic() < step_deadline:
            for key, _ in selector.select(0.2):
                chunk = key.fileobj.read1(65536)
                require(chunk, "QEMU exited before the interactive shell completed")
                data.extend(chunk)
                log.write(chunk)
                log.flush()
            text = ANSI.sub("", data.decode(errors="replace")).replace("\r", "")
            current = text
            require(not any(error in text for error in ("[linux-comp] Error:", "event=exception", "lua error:",
                                                       "sh: can't fork:", "Out of memory")),
                    "Guest execution failed")
            if marker in text[offset:]:
                return text
        raise RuntimeError(f"Timed out waiting for shell output: {marker}")

    def send(line):
        offset = len(current)
        process.stdin.write((line + "\n").encode())
        process.stdin.flush()
        return offset

    def command(line, expected):
        require(expected not in line, "A shell expectation occurs in its input")
        offset = send(line)
        text = until(expected, offset)
        return until("capcomp> ", text.index(expected, offset) + len(expected))

    def stopped_job():
        # 別 Task の exec 完了と親の停止通知は独立に進む。
        for _ in range(30):
            time.sleep(0.1)
            offset = send("jobs")
            text = until("capcomp> ", offset)
            if "Stopped" in text[offset:]:
                return text
        raise RuntimeError("The background job did not stop")

    def control(line, executable, key):
        offset = send(line)
        until(f"path=/bin/{executable}", offset)
        time.sleep(0.1)
        # execの入口を観測してから、端末の制御文字を同じserial経路へ送る。
        process.stdin.write(bytes([key])); process.stdin.flush()
        return until("capcomp> ", len(current))

    try:
        until("$ ")
        for line, expected in COMMANDS:
            text = command(line, expected.format(redirect_status=2 if shell == "dash" else 1))
        require("job control turned off" not in text, "The shell did not enable job control")
        command("/bin/sh -c 'echo tty-$1 >/dev/tty' sh output", "tty-output")
        command("/bin/busybox stty size </dev/tty", "24 80")
        command("read p c s pp g sid tty fg rest </proc/self/stat; echo job-$g-$sid-$tty-$fg", "job-1-1-1281-1")
        # 子の端末読み取りが SIGTTIN で止まり、fg 後に同じ read が再開する。
        offset = send("/bin/cat </dev/tty >/tmp/tty-line &")
        until("path=/bin/cat", offset)
        stopped_job()
        offset = send("fg")
        until("/bin/cat", offset)
        time.sleep(0.1)
        offset = send("tty-resumed")
        until("tty-resumed", offset)
        process.stdin.write(b"\x04"); process.stdin.flush()
        until("capcomp> ", len(current))
        command("/bin/cat /tmp/tty-line", "tty-resumed")
        # TOSTOP を端末経由で設定すると、別 Task の書き込みも停止対象になる。
        offset = send("/bin/busybox stty tostop; /bin/sh -c 'echo tty-$1' sh writer &")
        until("path=/bin/sh", offset)
        text = stopped_job()
        require("tty-writer" not in text[offset:], "Background output bypassed TOSTOP")
        command("fg", "tty-writer")
        command("/bin/busybox stty -tostop; echo stty-$?", "stty-0")
        control("/bin/sleep 60", "sleep", 3)
        command("printf 'sleep-interrupt:%s\\n' \"$?\"", "sleep-interrupt:130")
        control("/bin/sh -c 'while :; do :; done'", "sh", 3)
        command("printf 'compute-interrupt:%s\\n' \"$?\"", "compute-interrupt:130")
        control("/bin/sleep 60 | /bin/cat", "cat", 3)
        command("printf 'pipeline-interrupt:%s\\n' \"$?\"", "pipeline-interrupt:130")
        control("/bin/sleep 60", "sleep", 26)
        command("jobs", "Stopped")
        offset = send("bg")
        until("capcomp> ", offset)
        command("jobs", "Running")
        offset = send("fg")
        until("/bin/sleep 60", offset)
        time.sleep(0.1)
        process.stdin.write(b"\x03"); process.stdin.flush()
        until("capcomp> ", len(current))
        command("printf 'foreground-interrupt:%s\\n' \"$?\"", "foreground-interrupt:130")
        control("/bin/sh -c 'while :; do :; done'", "sh", 26)
        command("jobs", "Stopped")
        offset = send("fg")
        until("/bin/sh -c", offset)
        time.sleep(0.1)
        process.stdin.write(b"\x03"); process.stdin.flush()
        until("capcomp> ", len(current))
        command("printf 'resumed-interrupt:%s\\n' \"$?\"", "resumed-interrupt:130")
        offset = send("/bin/sleep 60 &")
        until("path=/bin/sleep", offset)
        time.sleep(0.1)
        process.stdin.write(b"\x03"); process.stdin.flush()
        # dashはnative Linuxでも入力待ちのCtrl-C後、次の改行でpromptを再表示する。
        if shell == "dash": process.stdin.write(b"\n"); process.stdin.flush()
        until("capcomp> ", len(current))
        command("jobs", "Running")
        command("kill \"$!\"; wait \"$!\"; printf 'background-exit:%s\\n' \"$?\"", "background-exit:143")
        control("/bin/cat", "cat", 4)
        command("printf 'terminal-eof:%s\\n' \"$?\"", "terminal-eof:0")
        command("echo \"$value\"-after-jobs", "builtin-after-jobs")
        offset = send("exit 0")
        text = until("[capcomp-suite] complete cases=1 failed=0", offset)
        require("public!" in text, "The external cat did not read the published file")
        executions = re.findall(r"\[capcomp-exec\] pid=(\d+) path=/bin/(echo|cat|false) prepared=yes", text)
        require({name for _, name in executions} == {"echo", "cat", "false"}, "Missing external exec evidence")
        children = {int(pid) for pid, _ in executions}
        require(len(children) >= 3 and min(children) > 1, "External commands did not use distinct child processes")
        forks = {int(pid) for pid in re.findall(r"\[capcomp-fork\] parent=\d+ child=(\d+)", text)}
        require(children <= forks, "An exec did not belong to a forked child")
        calls = re.search(r"Process calls: clone=(\d+) wait4=(\d+)", text)
        require(calls and int(calls[1]) >= 3 and int(calls[2]) >= 3, "The shell did not fork and reap its commands")
        print("PASS: Interactive commands, pipes, EOF, redirection, /dev/tty, SIGTTIN, TOSTOP, Ctrl-C, Ctrl-Z, jobs, fg, and bg.")
    finally:
        selector.close()
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description="Check an interactive Linux shell on L4Re")
    parser.add_argument("log", type=Path)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--shell", choices=("busybox", "dash"), default="busybox")
    args, command = parser.parse_known_args()
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        require(command and args.timeout > 0, "Expected a QEMU command and positive timeout")
        with args.log.open("wb") as log:
            run(command, log, args.timeout, args.shell)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"FAIL: {error}. Log: {args.log}\n")


if __name__ == "__main__":
    main()
