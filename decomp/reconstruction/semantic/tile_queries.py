#!/usr/bin/env python3
"""Execute four exact Tile bodies with verified, explicitly synthetic call returns."""
import argparse
import csv
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bulk"))
from local_fp import calls, lift
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm64_const as ac

TARGETS = {
    0xb78358: ("did_effect_just_end", 76, "9f48e27eb06605be8b4e3ac927d0c9e3c4d0456cf809e9b075316217b364e746", (1, 2, 3)),
    0xb783a4: ("did_background_effect_just_end", 76, "0082471227bfec53b36cabab6bbc22336149146bdaece72ea74f9bfbcbbf573f", (1, 2, 3)),
    0xb709f0: ("health_percent", 160, "2a5fbc5cac18aeb878c64d36d1332c7cd37cde90d2c70202180a09c4cab3d5d3", (1, 2, 3, 4)),
    0xb782fc: ("is_collidable_horiz", 76, "7b8306155c20ccb0920446b79ab586e36681c9399f00ccace90ab3d6aed5642c", (5,)),
}
# PLT entry, defined symbol address and symbol identity from the audited disassembly.
BOUNDARIES = {
    1: (0x948a40, 0xb2cf54, "_Z10GetBaseAppv"),
    2: (0x99a400, 0xa6b5c8, "_ZN7BaseApp21GetActiveTimingSystemEv"),
    3: (0x965e10, 0xa6d470, "_Z7GetTick13eTimingSystem"),
    4: (0x98c5f0, 0xb33c90, "_Z18GetItemInfoManagerv"),
    5: (0x98f080, 0xb77d6c, "_ZN4Tile12IsCollidableEiP5Worldb"),
}
FIELDS = ((0x4c, 4), (0x60, 4), (0x34, 4), (0x40, 4), (0x30, 1), (0x3c, 1))
TILE, APP, MANAGER, ITEMS, WORLD, STACK, STOP = (i << 20 for i in range(2, 9))
SYSTEM, PLAYER = 2, 0x87654321
INPUT_FIELDS = ("end", "now", "replacement", "damage", "foreground", "capacity",
                "direction", "flags", "option", "delegated")
RESULT_FIELDS = ("value", "calls", "writes", "fpsr", *(f"field{i}" for i in range(len(FIELDS))))

def cases(name):
    ticks = (0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff)
    if name.startswith("did_"):
        for end, now, replacement in itertools.product(ticks, ticks, (0, 3, 0xffffffff)):
            yield (end, now, replacement, 0, 0, 1, 0, 0, 0, 0)
    elif name == "health_percent":
        for end, now, damage, fg, cap in itertools.product(
            (0, 1, 0x80000000, 0xffffffff), (0, 1, 0x80000000, 0xffffffff),
            (0, 1, 127, 255), (0, 1), (1, 3, 127, 255)
        ):
            yield (end, now, 255 if damage == 1 else damage, damage, fg, cap, 0, 0, 0, 0)
    else:
        for kind, direction, flip, option, result in itertools.product(
            (0, 5, 0xffffffff), (0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f7fffff, 0xff7fffff),
            (0, 0xff), (0, 1), (0, 1)
        ):
            yield (kind, 0, 0, 0, 0, 1, direction, flip, option, result)

def verify_roots(data):
    text, symbols = lift.read_elf(data)
    stubs, _ = calls.resolved_plt(data)
    for va, (name, size, digest, dependencies) in TARGETS.items():
        assert {n for n, _ in symbols[va]} == {size}
        assert text[3] <= va < va + size <= text[3] + text[5]
        off = text[4] + va - text[3]
        code = data[off:off + size]
        assert hashlib.sha256(code).hexdigest() == digest
        external = set()
        for i, (word,) in enumerate(struct.iter_unpack("<I", code)):
            if word >> 26 in (5, 37):
                pc = va + i * 4
                target = pc + 4 * lift.sign_value(word & 0x3ffffff, 26)
                if not va <= target < va + size:
                    external.add(target)
        assert external == {BOUNDARIES[d][0] for d in dependencies}
        bindings = {}
        for d in dependencies:
            stub, target, symbol = BOUNDARIES[d]
            row = stubs[stub]
            assert row["targets"] == [target] and row["aliases"] == [symbol + "@plt"]
            bindings[d] = row
        yield va, name, code, bindings

def native(va, name, code, bindings, inputs, seed):
    end, now, replacement, damage, fg, cap, direction, flags, option, delegated = inputs
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    bias = lift.CODE_BIAS + (seed << 32)
    root = bias + va
    mapped = set()
    readable, writable, written = set(), set(), set()
    executed = {}
    def put(address, data):
        for page in range(address & -4096, ((address + len(data) - 1) & -4096) + 1, 4096):
            if page not in mapped:
                u.mem_map(page, 4096)
                mapped.add(page)
        u.mem_write(address, data)
    def value(address, data, size):
        put(address, data.to_bytes(size, "little"))
        readable.update(range(address, address + size))

    put(root, code)
    for d, stub in bindings.items():
        put(bias + stub["va"], bytes.fromhex("".join(
            int(w, 16).to_bytes(4, "little").hex() for w in stub["words"])))
        target = bias + stub["targets"][0]
        put(target, b"\xc0\x03\x5f\xd6")  # synthetic callback return
        value(bias + stub["got_slot"], target, 8)
        executed[target] = d

    initial = (end, end, end, 0x13579bdf, damage, 0xa5)
    for (offset, size), data in zip(FIELDS, initial):
        value(TILE + offset, data, size)
    effect = name.startswith("did_")
    health = name == "health_percent"
    if effect:
        index = 0 if name == "did_effect_just_end" else 1
        writable.update(range(TILE + FIELDS[index][0], TILE + FIELDS[index][0] + 4))
    elif health:
        for offset, size in FIELDS[2:]:
            writable.update(range(TILE + offset, TILE + offset + size))
        value(TILE + 4, fg, 2)
        value(TILE + 6, 2, 2)
        value(MANAGER + 8, ITEMS, 8)
        value(ITEMS + 1136 + 0x40, cap if fg else 0xee, 1)
        value(ITEMS + 2272 + 0x40, cap if not fg else 0xee, 1)
    else:
        value(TILE + 0x14, end, 4)
        value(TILE + 8, flags, 1)

    put(STACK - 64, bytes(64))
    stack = set(range(STACK - 64, STACK))
    path, errors = [], []
    def fail(uc, why):
        errors.append(why)
        uc.emu_stop()
    def access(uc, kind, address, size, data, _):
        span = set(range(address, address + size))
        if kind == UC_MEM_WRITE:
            if not span <= writable | stack:
                fail(uc, ("write", address, size))
            written.update(span - stack)
        elif not span <= readable | stack:
            fail(uc, ("read", address, size))
    def step(uc, address, size, _):
        if size != 4:
            fail(uc, ("instruction width", address, size))
        if root <= address < root + len(code) or any(
            bias + row["va"] <= address < bias + row["va"] + 16 for row in bindings.values()
        ):
            return
        d = executed.get(address)
        if d is None or len(path) >= len(bindings):
            fail(uc, ("unexpected control flow", address))
            return
        path.append(d)
        x0 = uc.reg_read(ac.UC_ARM64_REG_X0)
        if d == 2:
            assert x0 == APP
        if d == 3:
            assert x0 == SYSTEM
            offset, width = FIELDS[index if effect else 4]
            uc.mem_write(TILE + offset, replacement.to_bytes(width, "little"))
        if d == 5:
            assert x0 == TILE and uc.reg_read(ac.UC_ARM64_REG_X1) == PLAYER
            assert uc.reg_read(ac.UC_ARM64_REG_X2) == WORLD and uc.reg_read(ac.UC_ARM64_REG_X3) == option
        uc.reg_write(ac.UC_ARM64_REG_X0, (0, APP, SYSTEM, now, MANAGER, delegated)[d])

    u.hook_add(UC_HOOK_CODE, step)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    for reg, data in ((ac.UC_ARM64_REG_X0, TILE), (ac.UC_ARM64_REG_X1, PLAYER),
                      (ac.UC_ARM64_REG_X2, WORLD), (ac.UC_ARM64_REG_X3, option | 0xfe),
                      (ac.UC_ARM64_REG_Q0, direction), (ac.UC_ARM64_REG_SP, STACK),
                      (ac.UC_ARM64_REG_X30, STOP)):
        u.reg_write(reg, data)
    u.emu_start(root, STOP, count=128)
    assert not errors and u.reg_read(ac.UC_ARM64_REG_PC) == STOP, (name, inputs, errors)
    assert u.reg_read(ac.UC_ARM64_REG_SP) == STACK
    assert u.reg_read(ac.UC_ARM64_REG_FPCR) == 0
    fpsr = u.reg_read(ac.UC_ARM64_REG_FPSR)
    assert fpsr & ~16 == 0
    result = u.reg_read(ac.UC_ARM64_REG_S0 if health else ac.UC_ARM64_REG_X0)
    assert health or result in (0, 1)
    writes = 0
    final = []
    for i, (offset, size) in enumerate(FIELDS):
        span = set(range(TILE + offset, TILE + offset + size))
        if span & written:
            assert span <= written
            writes |= 1 << i
        final.append(int.from_bytes(u.mem_read(TILE + offset, size), "little"))
    call_order = int("".join(map(str, path)) or "0")
    return result, call_order, writes, fpsr, *final

def generate(out, roots):
    out.mkdir()
    records = []
    with (out / "tile-query-fixtures.tsv").open("w", newline="") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n")
        writer.writerow(("elf_va", "operation", "case", *INPUT_FIELDS, *RESULT_FIELDS))
        for va, name, code, bindings in roots:
            count = 0
            for i, inputs in enumerate(cases(name)):
                result = native(va, name, code, bindings, inputs, i % 2)
                writer.writerow((f"{va:08x}", name, i, *inputs, *result))
                count += 1
            records.append(dict(elf_va=f"{va:08x}", semantic_model=f"TileQueryModel::{name}",
                                extent_bytes=len(code), exact_words_sha256=hashlib.sha256(code).hexdigest(),
                                native_cases=count, callback_boundaries=[BOUNDARIES[d] for d in bindings]))
    (out / "tile-query-evidence.json").write_text(json.dumps(
        dict(elf_sha256=lift.SHA, models=records, conditional_callbacks=True), indent=2) + "\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    generate(args.out, verify_roots(data))
