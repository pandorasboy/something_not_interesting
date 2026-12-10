#!/usr/bin/env python3
"""Typed clothing queries compared with their complete exact native closures."""
import argparse
import csv
import hashlib
import inspect
import itertools
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bulk"))
from local_fp import calls, lift

MACHINE_ARTIFACT = 16410486587
ROOTS = (0x1093b6c, 0x10a5648, 0x10a9978, 0x10ac674, 0x11f5f0c, 0x11fe098)
NEON = 0x110cdd8
OBJECT, AVATAR, LINK, OUTPUT = (i << 20 for i in range(2, 6))
STACK = 0x70000000
IDS = (10048, 3464, 7384)

def cases(va):
    if va == NEON:
        for linked, hair in itertools.product((0, 1), range(10047, 10050)):
            yield linked, 0, hair, 0, 0
    else:
        for linked, flags, *clothes in itertools.product(
            (0, 1), (0, 1, 2, 255), *(range(i - 1, i + 2) for i in IDS)
        ):
            yield linked, flags, *clothes

def get_bodies(data, source):
    text, symbols = lift.read_elf(data)
    stubs, _ = calls.resolved_plt(data)
    manifest = {r["va"]: r for r in json.loads((source / "closure-manifest.json").read_text())}
    roots = {r["va"] for r in json.loads((source / "manifest.json").read_text())}
    report = json.loads((source / "coverage.json").read_text())
    assert report["elf_sha256"] == lift.SHA
    assert (source / "native-cpp-result.txt").read_text().strip() == (
        "268 direct native/compiled C++ fixture cases passed"
    )
    assert set((*ROOTS, NEON)) <= roots
    available = {}
    closure = set().union(*(calls.closure(a, manifest) for a in (*ROOTS, NEON)))
    for a in sorted(closure):
        r = manifest[a]
        size = r["size"]
        if r["kind"] == "plt":
            stub = stubs[a]
            for key in ("size", "words", "targets", "kind", "got_slot", "relocation_symbol_index"):
                assert r[key] == stub[key]
            ops = stub["ops"]
        else:
            assert r["kind"] == "text" and text[3] <= a < a + size <= text[3] + text[5]
            assert {n for n, _ in symbols[a]} == {size}
            offset = text[4] + a - text[3]
            raw = data[offset:offset + size]
            words = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, size, 4)]
            assert [f"{w:08x}" for w in words] == r["words"]
            decoded, why = calls.decode_extent(a, words)
            assert why is None and set(decoded[1]) == set(r["targets"])
            ops = decoded[0]
        assert [list(op) for op in ops] == r["ops"] and not r["contains_fp"]
        available[a] = dict(r, ops=ops)
    assert all(available[a]["ops"] == available[ROOTS[0]]["ops"] for a in ROOTS)
    return available

def make_replay():
    # Reuse the closed proof's exact instruction, target, LR, stack and trace
    # checks. Add an allowlist for the isolated semantic storage.
    source = inspect.getsource(calls.native_case)
    def add(anchor, insertion):
        nonlocal source
        assert source.count(anchor) == 1
        source = source.replace(anchor, insertion + anchor)
    add("    for address,value in got.items():\n",
        "    initial[0]=OBJECT\n"
        "    initial[8]=OUTPUT\n"
        "    readable=set(fixture_bytes) | {a+j for a in got for j in range(8)}\n"
        "    got.update(fixture_words)\n")
    add("        if immutable_image is not None:\n",
        "        span=set(range(addr,addr+size))\n"
        "        allowed=(output_bytes if kind==UC_MEM_WRITE else readable) | stack_bytes\n"
        "        if not span<=allowed:\n"
        "            block('outside_clothing_fixture',address=addr,size=size);uc.emu_stop();return\n")
    return compile(source, "<clothing query native replay>", "exec")

REPLAY = make_replay()

def replay(va, available, seed, inputs):
    linked, flags, hair, chest, shoes = inputs
    observed = (hair, chest, shoes)
    other = tuple(i + 1 if v == i else i for i, v in zip(IDS, observed))
    fixture = {}
    def word(address, size, value):
        fixture.update((address + j, (value >> (j * 8)) & 255) for j in range(size))
    word(OBJECT + 24, 8, AVATAR)
    word(AVATAR + 9464, 8, LINK if linked else 0)
    word(AVATAR + 7697, 1, flags)
    for base, items in ((AVATAR + 10404, other if linked else observed),
                        (LINK + 540, observed if linked else other)):
        for offset, value in zip((2, 4, 6), items):
            word(base + offset, 2, value)

    qwords = {}
    for address, value in fixture.items():
        base, byte = address & ~7, address & 7
        qwords[base] = qwords.get(base, 0) | (value << (byte * 8))
    stack_bytes = set(range(STACK - 80, STACK))
    output_bytes = set() if va == NEON else set(range(OUTPUT, OUTPUT + 8))
    scope = dict(vars(calls), OBJECT=OBJECT, OUTPUT=OUTPUT, fixture_bytes=fixture,
                 fixture_words=qwords, stack_bytes=stack_bytes, output_bytes=output_bytes)
    exec(REPLAY, scope)
    diagnostic = {}
    result, reason = scope["native_case"](va, available, seed, diagnostic=diagnostic)
    assert reason is None, (hex(va), inputs, reason, diagnostic)
    state = result[3]
    writes = {a: byte for a, byte in state["writes"] if a not in stack_bytes}
    assert writes.keys() == output_bytes and state["fpsr"] == 0
    if va == NEON:
        assert state["registers"][0] in (0, 1)
        return state["registers"][0], 0
    return tuple(sum(writes[OUTPUT + i + j] << (j * 8) for j in range(4)) for i in (0, 4))

def evidence(va, available, count):
    name = "allow_neon_wings" if va == NEON else "growformer_offset"
    closure = []
    for address in sorted(calls.closure(va, available)):
        r = available[address]
        raw = b"".join(int(w, 16).to_bytes(4, "little") for w in r["words"])
        closure.append(dict(va=address, extent_bytes=r["size"],
                            exact_words_sha256=hashlib.sha256(raw).hexdigest()))
    return dict(elf_va=f"{va:08x}", semantic_model=f"ClothingQueryModel::{name}",
                native_cases=count, closure=closure)

def generate(out, available):
    out.mkdir()
    model_evidence = []
    with (out / "clothing-query-fixtures.tsv").open("w", newline="") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n")
        writer.writerow(("elf_va", "operation", "case", "linked", "flags", "hair",
                         "chest", "shoes", "result0", "result1"))
        for va in sorted((*ROOTS, NEON)):
            name = "allow_neon_wings" if va == NEON else "growformer_offset"
            inputs = list(cases(va))
            for i, params in enumerate(inputs):
                writer.writerow((f"{va:08x}", name, i, *params,
                                 *replay(va, available, i % 2, params)))
            model_evidence.append(evidence(va, available, len(inputs)))
    (out / "clothing-query-evidence.json").write_text(json.dumps(
        dict(elf_sha256=lift.SHA, source_machine_artifact=MACHINE_ARTIFACT, models=model_evidence),
        indent=2) + "\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("elf", "machine", "out"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    args = parser.parse_args()
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    generate(args.out, get_bodies(data, args.machine))
