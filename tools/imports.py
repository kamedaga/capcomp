"""Generate host imports after resolving symbols provided by the loaded modules."""
import re
import subprocess
import sys

provided = set()
required = set()
for path in sys.argv[1:]:
    symbols = subprocess.check_output(['nm', '-D', '--format=posix', path], text=True)
    for line in symbols.splitlines():
        name, kind = line.split()[:2]
        # libstdc++ probes this weak symbol to select atomic shared_ptr counts.
        # The runtime always links pthread, including for a single guest thread.
        if kind == 'U' or (kind == 'w' and name == 'pthread_cancel'):
            required.add(name)
        elif kind not in ('w', 'v'):
            provided.add(name)

entries = []
for name in sorted(required - provided):
    if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name):
        raise SystemExit(f'unsupported import {name}')
    alias = 'host_' + str(len(entries))
    print(f'extern char {alias} asm("{name}");')
    entries.append(f'    {{"{name}", &{alias}}},')
print('static const Export exports[] = {')
print(*entries, sep='\n')
print('};')
