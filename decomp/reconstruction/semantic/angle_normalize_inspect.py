#!/usr/bin/env python3
"""Hash-gated root instruction/ABI inspection for CL_Angle normalization."""
import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "calls"), str(ROOT / "leaf"), str(ROOT / "elf_data"), str(ROOT / "bulk")]
import lift
import lift_calls as calls
from elf_image import Image
import fde_batch
import angle_normalize


def main(args):
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    image = Image(data)
    text, symbols = lift.read_elf(data)
    fdes, _ = fde_batch.fde_extents(data, text, symbols)
    rows = []
    for va, (name, size) in angle_normalize.METHODS.items():
        aliases = symbols[va]
        assert {n for n, _ in aliases} == {size}
        raw = image.file_bytes(va, size)
        assert raw is not None and len(raw) == size
        words = list(struct.unpack("<" + "I" * (size // 4), raw))
        decoded, reason = calls.decode_extent(va, words)
        assert reason is None, (hex(va), reason)
        ops, targets = decoded
        instructions = [dict(offset=4*i, pc=f"{va+4*i:08x}", word=f"{word:08x}", operation=list(op))
                        for i, (word, op) in enumerate(zip(words, ops))]
        rows.append(dict(elf_va=f"{va:08x}", name=name, size=size,
            body_sha256=hashlib.sha256(raw).hexdigest(),
            instructions=instructions,
            register_operands=[dict(pc=item["pc"], operation=item["operation"][:4]) for item in instructions],
            memory_operations=[item for item in instructions if item["operation"][0] in
                ("load", "store", "loads", "v_mem", "loadpair", "storepair", "writeback",
                 "pairwriteback", "pcload", "indexed", "acquireload", "exclusive_store")],
            control_flow=[item for item in instructions if item["operation"][0] in
                ("branch", "comparebranch", "testbranch", "flagbranch", "call", "tail", "return")],
            targets=[angle_normalize.target_identity(data, image, text, symbols, fdes, target)
                     for target in sorted(targets)]))
    result = dict(elf_sha256=lift.SHA, description="decoded original instructions; no ABI or object layout inferred",
                  methods=rows)
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "angle-normalize-abi-inspection.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    main(parser.parse_args())
