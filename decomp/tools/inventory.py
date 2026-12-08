#!/usr/bin/env python3
"""Export dynamic FUNC symbols, retaining aliases and undefined entries."""
import csv
import hashlib
import pathlib
import re
import subprocess
import sys

EXPECTED = "594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"

def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: inventory.py ELF OUTPUT.tsv")
    elf, output = map(pathlib.Path, sys.argv[1:])
    if hashlib.sha256(elf.read_bytes()).hexdigest() != EXPECTED:
        raise SystemExit("ELF fingerprint mismatch")
    raw = subprocess.check_output(["readelf", "--dyn-syms", "--wide", str(elf)], text=True)
    rows = []
    for line in raw.splitlines():
        m = re.match(r"^\s*(\d+):\s+([0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|\d+)\s+FUNC\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if m:
            row = list(m.groups())
            row[2] = str(int(row[2], 0))
            rows.append(tuple(row))
    names = [r[-1] for r in rows]
    demangled = subprocess.check_output(["c++filt"], input="\n".join(names)+"\n", text=True).splitlines()
    if len(demangled) != len(rows):
        raise SystemExit("demangler output count mismatch")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="") as out:
        w = csv.writer(out, delimiter="\t")
        w.writerow(["dynsym_index", "elf_va", "size", "binding", "visibility", "section", "symbol", "demangled"])
        for row, name in zip(rows, demangled):
            w.writerow(row + (name,))
    defined = [r for r in rows if r[5] != "UND"]
    print(f"total={len(rows)} defined={len(defined)} distinct_defined_starts={len({r[1] for r in defined})}")

if __name__ == "__main__":
    main()
