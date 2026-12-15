#!/usr/bin/env python3
"""Offline pinned frontier inventory preflight; never awards coverage."""
import argparse
import csv
import hashlib
import json
import zipfile

PINS = {
    "catalog": ("663ca9f08cfc027de8b9d9ba13c549ee20ae005720bff75a40506ebf7a6f8342", "native-functions.tsv", "18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"),
    "ledger": ("4d82b01e5f61688e27d4dd44b6998b7a4ae44ced992b867d2097031614595679", "verified-delta.tsv", "c8250d98a6447fde6c8918a84410314dbd748ceb9eb42bc63fe848b3cb51b1fa"),
    "rank": ("7d938c092bf70f99c0f0eb463a15aeb0189630d142c89e29ec4e1d7ad8d40455", "scale-family-evidence.json", "a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"),
}
GROUP = "95685c3467a59f5dadabc0730b9584b7940044d4089cdb91129324336e92c19a"
ROOTS = {0x102d9b4, 0x102e974}
EXCLUDED = {0x1777564, 0x177758c}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pinned(path, pin):
    archive_sha, member, member_sha = pin
    with open(path, "rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == archive_sha, "archive digest mismatch")
    with zipfile.ZipFile(path) as archive:
        require(archive.testzip() is None, "archive CRC mismatch")
        require(archive.namelist().count(member) == 1, "ambiguous member")
        data = archive.read(member)
    require(hashlib.sha256(data).hexdigest() == member_sha, "member digest mismatch")
    return data


def rows(data):
    return list(csv.DictReader(data.decode().splitlines(), delimiter="\t"))


def audit(catalog, ledger, rank):
    inventory = rows(catalog)
    starts = {int(row["elf_va"], 16): row for row in inventory}
    require(len(starts) == len(inventory) == 57572, "inventory duplicate/count")
    defined = {v for v, row in starts.items() if row["defined_symbol"] == "1"}
    base = {v for v in defined if starts[v]["machine_lift"] or starts[v]["semantic_model"]}
    delta_rows = rows(ledger)
    delta = {int(row["elf_va"], 16) for row in delta_rows}
    require(len(defined) == 48120 and len(base) == 30855, "catalog count")
    require(len(delta) == len(delta_rows) == 273, "delta duplicate/count")
    require(delta <= defined - base, "delta overlap or undefined root")
    require(not (base | delta) & EXCLUDED, "historical exclusion")
    comparisons = sum(int(row["native_compiled_cases"]) for row in delta_rows)
    require(comparisons == 8736, "comparison count")
    groups = json.loads(rank)["groups"]
    selected = [g for g in groups if g["skeleton_sha256"] == GROUP]
    require(len(selected) == 1, "missing or duplicate shutdown group")
    group = selected[0]
    members = group["members"]
    require(len(members) == group["count"] == 2 and group["size"] == 84, "shutdown group shape")
    require({m["va"] for m in members} == ROOTS <= defined - base - delta - EXCLUDED, "shutdown roots not eligible")
    pending = defined - base - delta - EXCLUDED
    remaining_groups = sum(any(m["va"] in pending for m in g["members"]) for g in groups)
    return dict(defined=len(defined), base=len(base), delta=len(delta), comparisons=comparisons,
                union=len(base | delta), remaining_rank_groups=remaining_groups,
                shutdown_roots=sorted(hex(v) for v in ROOTS), coverage_credit=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in PINS:
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(*(pinned(getattr(args, name), pin) for name, pin in PINS.items())), sort_keys=True))


if __name__ == "__main__":
    main()
