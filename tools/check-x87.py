"""Verify the x87-preserving contract of the linked amd64 runtime and opt-in modules."""
import re
import subprocess
import sys

# All floating-point formatting in this libc goes through the protected vfprintf.
callers = {"vfprintf": {"__wrap_vfprintf"}, "printf_core": {"vfprintf"},
           "pop_arg": {"printf_core"}, "frexpl": {"printf_core", "frexpl"}}
protected = {"__wrap_vfprintf", "printf_core", "pop_arg", "frexpl"}


def check(path, runtime):
    function = ""
    wrapped = False
    code = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", path], text=True)
    for line in code.splitlines():
        label = re.match(r"^\w+ <(.+)>:$", line)
        if label:
            function = label[1]
            continue
        ins = re.match(r"\s*[0-9a-f]+:\s+(\w+)\s*(.*)", line)
        if not ins:
            continue
        op, operands = ins.groups()
        if op.startswith(("call", "jmp")) and runtime:
            target = re.search(r"<([^+>]+)", operands)
            if target and target[1] != function and target[1] in callers:
                if function not in callers[target[1]]:
                    raise SystemExit(f"{path}: unprotected call from {function}: {line}")
                wrapped |= target[1] == "vfprintf"
        if op in ("fxsave64", "fxrstor64"):
            continue
        if (op.startswith("f") or op in ("wait", "emms", "xrstor", "xrstor64")
                or re.search(r"%mm[0-7]\b", operands)):
            if not runtime or function not in protected:
                raise SystemExit(f"{path}: x87 state used in {function}: {line}")
    if runtime and not wrapped:
        raise SystemExit(f"{path}: missing vfprintf wrapper")


check(sys.argv[1], True)
for module in sys.argv[2:]:
    symbols = subprocess.check_output(["nm", "-D", "--defined-only", module], text=True)
    if re.search(r"^0*1 A capcomp_preserves_x87$", symbols, re.M):
        check(module, False)
