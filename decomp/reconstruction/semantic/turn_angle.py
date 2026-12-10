#!/usr/bin/env python3
"""Replay the exact TurnAngleToward_Degrees body over bounded FP inputs."""
import argparse
import csv
import hashlib
import itertools
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "calls"), str(ROOT / "leaf"), str(ROOT / "elf_data")]
import lift
import fp_lift as fp
import lift_calls as calls
from elf_image import Image
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm64_const as ac

VA = 0x00a55e6c
SIZE = 148
BODY_SHA = "7da3575d8230787109117103230fa4c1532b416ed494a4b9c23ec50f7ae89218"
POINTER = 0x300000
STOP = 0x70000000

# A bounded finite normal/signed-zero grid around the two immutable constants
# found by the exact original body. Steps are positive finite binary32 values.
ANGLES = (-721.0, -360.0, -181.0, -180.0, -1.0, -0.0, 0.0, 1.0,
          179.0, 180.0, 181.0, 359.0, 360.0, 361.0, 539.0, 540.0, 720.0, 721.0)
STEPS = (0.0, 0.25, 1.0, 10.0, 90.0, 180.0, 360.0, 720.0)

def fbits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]

def native_cases(data):
    text, symbols = lift.read_elf(data)
    aliases = symbols[VA]
    assert {size for size, _ in aliases} == {SIZE}
    raw = data[text[4] + VA - text[3]:text[4] + VA - text[3] + SIZE]
    assert hashlib.sha256(raw).hexdigest() == BODY_SHA
    words = list(struct.unpack("<" + "I" * (SIZE // 4), raw))
    decoded, reason = calls.decode_extent(VA, words)
    assert reason is None and not decoded[1]
    ops, _ = decoded

    # The body has two immutable PC-relative literal reads. Derive the load
    # addresses from its exact instruction-derived PC-relative bases.
    pc_bases = {}
    loads = set()
    for i, op in enumerate(ops):
        if op[0] == "pcaddr":
            _, rd, _, displacement, _, page = op
            pc = VA + i * 4
            pc_bases[rd] = (pc & ~0xfff if page else pc) + displacement
        elif op[0] == "v_mem" and op[5] and op[2] in pc_bases:
            loads.add(pc_bases[op[2]] + op[3])
    assert loads == {0x17e158c, 0x17e3cec, 0x17e3cf0}, sorted(hex(a) for a in loads)
    image = Image(data)
    literals = {}
    for address in loads:
        content = image.immutable(address, 4)
        assert content is not None and not image.overlaps_reloc(address, 4)
        literals[address] = content

    bias = lift.CODE_BIAS
    root = bias + VA
    stop = bias + VA + SIZE
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped = set()
    def put(address, content):
        for page in range(address & ~4095, ((address + len(content) - 1) & ~4095) + 1, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(address, content)
    put(root, raw)
    for address, content in literals.items():
        put(bias + address, content)
    put(POINTER, bytes(4))

    rows = []
    for current, target, step in itertools.product(ANGLES, ANGLES, STEPS):
        inputs = tuple(fbits(value) for value in (current, target, step))
        for seed in (0, 1):
            # Use an independent image bias on the second execution.
            if seed:
                uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
                mapped = set()
                bias = lift.CODE_BIAS + 0x100000000
                root = bias + VA
                stop = root + SIZE
                put(root, raw)
                for address, content in literals.items(): put(bias + address, content)
                put(POINTER + 0x10000, bytes(4))
                pointer = POINTER + 0x10000
            else:
                pointer = POINTER
            trace, reads, writes, errors = [], set(), set(), []
            last_fp = [None]
            def access(machine, kind, address, size, value, _):
                span = set(range(address, address + size))
                if kind == UC_MEM_WRITE:
                    if not span <= set(range(pointer, pointer + 4)):
                        errors.append(("write", address, size)); machine.emu_stop(); return
                    writes.update(span)
                else:
                    allowed = set(range(pointer, pointer + 4))
                    allowed.update(bias + a + j for a, content in literals.items() for j in range(len(content)))
                    if not span <= allowed:
                        errors.append(("read", address, size)); machine.emu_stop(); return
                    reads.update(span)
            def instruction(machine, address, size, _):
                if not root <= address < root + SIZE or size != 4 or len(trace) >= 8192:
                    errors.append(("trace", address, size)); machine.emu_stop(); return
                trace.append(address)
                op = ops[(address - root) // 4]
                def read_vector(reg): return uc.reg_read(getattr(ac, f"UC_ARM64_REG_Q{reg}"))
                status = uc.reg_read(ac.UC_ARM64_REG_FPSR)
                if last_fp[0] is not None and not fp.check_output(last_fp[0], read_vector, status):
                    errors.append(("FP output domain", address)); machine.emu_stop(); return
                last_fp[0] = None
                if op[0].startswith("fp_"):
                    if not fp.check_input(op, read_vector,
                            (uc.reg_read(ac.UC_ARM64_REG_NZCV) >> 28) & 15, lift.condition):
                        errors.append(("FP input domain", address)); machine.emu_stop(); return
                    last_fp[0] = op
            uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
            uc.hook_add(UC_HOOK_CODE, instruction)
            uc.reg_write(ac.UC_ARM64_REG_X0, pointer)
            uc.reg_write(ac.UC_ARM64_REG_X30, stop)
            uc.reg_write(ac.UC_ARM64_REG_SP, 0x70010000)
            uc.reg_write(ac.UC_ARM64_REG_S0, inputs[1])
            uc.reg_write(ac.UC_ARM64_REG_S1, inputs[2])
            uc.reg_write(ac.UC_ARM64_REG_FPCR, 0)
            uc.reg_write(ac.UC_ARM64_REG_FPSR, 0)
            uc.reg_write(ac.UC_ARM64_REG_NZCV, (15 if seed else 0) << 28)
            uc.mem_write(pointer, inputs[0].to_bytes(4, "little"))
            uc.emu_start(root, stop, count=8192)
            assert not errors and uc.reg_read(ac.UC_ARM64_REG_PC) == stop, (current, target, step, errors)
            assert uc.reg_read(ac.UC_ARM64_REG_FPCR) == 0
            fpsr = uc.reg_read(ac.UC_ARM64_REG_FPSR)
            if last_fp[0] is not None:
                assert fp.check_output(last_fp[0], lambda reg: uc.reg_read(getattr(ac, f"UC_ARM64_REG_Q{reg}")), fpsr)
            assert fpsr & ~16 == 0
            assert writes == set(range(pointer, pointer + 4))
            assert set(range(pointer, pointer + 4)) <= reads
            literal_ranges = {bias + a + j for a, content in literals.items() for j in range(len(content))}
            assert reads - set(range(pointer, pointer + 4)) <= literal_ranges
            assert len(trace) <= 8192
            result = uc.reg_read(ac.UC_ARM64_REG_S0)
            stored = int.from_bytes(uc.mem_read(pointer, 4), "little")
            read_set = ",".join(
                (f"p+{address - pointer:x}" if pointer <= address < pointer + 4
                 else f"i+{address - bias:x}") for address in sorted(reads))
            write_set = ",".join(f"p+{address - pointer:x}" for address in sorted(writes))
            rows.append((inputs[0], inputs[1], inputs[2], result, stored, fpsr,
                         len(trace), seed, read_set, write_set))
    return rows, literals

def main(args):
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    rows, literals = native_cases(data)
    args.out.mkdir(parents=True, exist_ok=False)
    with (args.out / "turn-angle-fixtures.tsv").open("w", newline="") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n")
        writer.writerow(("current_bits", "target_bits", "step_bits", "result_bits", "stored_bits", "fpsr", "trace_count", "seed", "read_set", "write_set"))
        for row in rows:
            writer.writerow((*[f"{value:08x}" for value in row[:5]],
                             f"{row[5]:x}", f"{row[6]:x}", f"{row[7]:x}", row[8], row[9]))
    evidence = dict(elf_sha256=lift.SHA, function_va=f"{VA:08x}", extent_bytes=SIZE,
        exact_words_sha256=BODY_SHA, cases=len(rows), fpcr=0,
        input_domain="finite normal binary32 and signed zero; nonnegative finite step from the listed grid",
        literal_bytes={f"{a:08x}": value.hex() for a, value in sorted(literals.items())},
        exact_pointer_read_write=True, max_trace=8192,
        literal_vas=[f"{a:08x}" for a in sorted(literals)],
        observed_read_write_sets=sorted({(r[8], r[9]) for r in rows}))
    (args.out / "turn-angle-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    main(parser.parse_args())
