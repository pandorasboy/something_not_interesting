#!/usr/bin/env python3
"""Inspect exact integer CL_Vec2 const-source normalize candidates."""
import argparse
import csv
import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "leaf"))
import lift

INTEGER_COPY = re.compile(r"^_ZN7CL_Vec2I[acijhst]E9normalizeERK")
QUEUED_ROOT = 0xA037B8


def inspect(elf_path, catalog, objdump):
    elf = elf_path.read_bytes()
    if len(elf) != 31_481_784 or hashlib.sha256(elf).hexdigest() != lift.SHA:
        raise ValueError("original ELF identity mismatch")
    summary = json.loads((catalog / "catalog-summary.json").read_text())
    if summary["elf_sha256"] != lift.SHA or summary["native_text_entries"] != 57572:
        raise ValueError("catalog 86 provenance mismatch")
    with (catalog / "native-functions.tsv").open(newline="") as stream:
        inventory = {
            int(row["elf_va"], 16): row for row in csv.DictReader(stream, delimiter="\t")
        }
    text, symbols = lift.read_elf(elf)
    roots = {
        va: aliases for va, aliases in symbols.items()
        if any(INTEGER_COPY.match(name) for _, name in aliases)
    }
    if {size for size, _ in roots.get(QUEUED_ROOT, ())} != {96}:
        raise ValueError("queued unsigned const-source normalize symbol/extent mismatch")
    for va, aliases in sorted(roots.items()):
        row = inventory[va]
        if row["machine_lift"] or row["semantic_model"]:
            continue
        sizes = {size for size, _ in aliases}
        if len(sizes) != 1:
            raise ValueError(f"conflicting symbol extents at {va:#x}")
        size = sizes.pop()
        if not (text[3] <= va < va + size <= text[3] + text[5] and size % 4 == 0):
            raise ValueError(f"invalid text extent at {va:#x}")
        if any(va < other < va + size for other in symbols):
            raise ValueError(f"interior dynamic start at {va:#x}")
        offset = text[4] + va - text[3]
        digest = hashlib.sha256(elf[offset:offset + size]).hexdigest()
        print(f"{va:#x} {size} {digest} {aliases}", flush=True)
        subprocess.run(
            [objdump, "-d", f"--start-address={va}",
             f"--stop-address={va + size}", str(elf_path)],
            check=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", required=True, type=pathlib.Path)
    parser.add_argument("--catalog", required=True, type=pathlib.Path)
    parser.add_argument("--objdump", required=True)
    args = parser.parse_args()
    inspect(args.elf, args.catalog, args.objdump)
