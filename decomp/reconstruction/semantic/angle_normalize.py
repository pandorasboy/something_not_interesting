#!/usr/bin/env python3
"""Bounded exact-body native replay for CL_Angle normalization methods."""
import argparse
import hashlib
import itertools
import json
import math
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "calls"), str(ROOT / "leaf"), str(ROOT / "elf_data")]
import lift
import fp_lift as fp
import lift_calls as calls
from elf_image import Image
sys.path.insert(0, str(ROOT / "bulk"))
import fde_batch
from lift import decode as decode_word
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm64_const as ac

METHODS = {
    0x009f1530: ("normalize", 80),
    0x009f1580: ("normalize_180", 108),
}
POINTER = 0x300000
STACK = 0x70010000
CALLBACK = 0x71000000
ANGLES = (
    -25.132742, -18.849556, -12.566371, -9.424778, -6.2831855,
    -6.2831850, -4.712389, -3.1415927, -3.1415925, -1.5707964,
    -1.0, -0.5, -0.0, 0.0, 0.5, 1.0, 1.5707964,
    3.1415925, 3.1415927, 4.712389, 6.2831850, 6.2831855,
    9.424778, 12.566371, 18.849556, 25.132742,
)


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def decode_function(data, image, va, name, size):
    text, symbols = lift.read_elf(data)
    aliases = symbols[va]
    assert {(n, symbol) for n, symbol in aliases} == {(size, name)} or {n for n, _ in aliases} == {size}
    raw = data[text[4] + va - text[3]:text[4] + va - text[3] + size]
    words = list(struct.unpack("<" + "I" * (size // 4), raw))
    decoded, reason = calls.decode_extent(va, words)
    assert reason is None, (hex(va), reason)
    ops, _ = decoded
    pc_bases, literal_loads = {}, {}
    for i, op in enumerate(ops):
        if op[0] == "pcaddr":
            _, rd, _, displacement, _, page = op
            pc = va + i * 4
            pc_bases[rd] = (pc & ~0xfff if page else pc) + displacement
        elif op[0] == "v_mem" and op[5] and op[2] in pc_bases:
            address = pc_bases[op[2]] + op[3]
            literal_loads[address] = max(literal_loads.get(address, 0), op[4] // 8)
    literals = {}
    for address, size in sorted(literal_loads.items()):
        content = image.immutable(address, size)
        assert content is not None and not image.overlaps_reloc(address, size)
        literals[address] = content
    return raw, words, ops, literals, sorted(decoded[1])


def target_identity(data, image, text, symbols, fdes, target):
    """Classify an instruction-derived external transfer without guessing."""
    aliases = symbols.get(target, [])
    section = image.section(target, 4)
    base = dict(target_va=f"{target:08x}", aliases=sorted({n for _, n in aliases}),
                symbol_extents=sorted({n for n, _ in aliases}),
                section=image.names[section] if section is not None else None)
    if aliases:
        extents = sorted({n for n, _ in aliases})
        if len(extents) == 1:
            size = extents[0]
            raw = image.file_bytes(target, size)
            if raw is not None:
                base.update(identity="defined_dynamic_symbol", extent_bytes=size,
                            body_sha256=hashlib.sha256(raw).hexdigest())
                return base
    if target in fdes:
        extent = fdes[target]["size"]
        raw = image.file_bytes(target, extent)
        if raw is not None:
            base.update(identity="exact_fde_body", extent_bytes=extent,
                        body_sha256=hashlib.sha256(raw).hexdigest(), fde=fdes[target])
            return base
    for index, sec in enumerate(image.sections):
        if image.names[index] not in (".plt", ".plt.sec") or not (sec[3] <= target < sec[3] + sec[5]):
            continue
        stub = image.file_bytes(target, 16)
        if stub is None:
            break
        words = struct.unpack("<IIII", stub)
        a, b, c = (decode_word(w) for w in words[:3])
        if not (a and b and c and a[:3] == ("pcaddr", 16, 0) and a[4:] == (64, True)
                and b[:3] == ("load", 17, 16) and b[4:] == (64,)
                and c == ("add", 16, 16, b[3], 64) and words[3] == 0xd61f0220):
            base.update(identity="unrecognized_plt_stub", extent_bytes=16,
                        stub_sha256=hashlib.sha256(stub).hexdigest())
            return base
        slot = (target & ~0xfff) + a[3] + b[3]
        relocs = [r for r in image.reloc_by_offset.get(slot, []) if r.kind == 1026]
        record = dict(identity="plt_stub", extent_bytes=16,
                      stub_sha256=hashlib.sha256(stub).hexdigest(),
                      words=[f"{w:08x}" for w in words], got_slot_va=f"{slot:08x}")
        if len(relocs) != 1:
            record.update(import_identity="unresolved_jump_slot", matching_jump_slots=len(relocs))
            base.update(record)
            return base
        reloc = relocs[0]
        symbol = image.symbols[reloc.symbol]
        record.update(relocation_type=reloc.kind, relocation_symbol_index=reloc.symbol,
                      relocation_symbol=symbol["name"], relocation_addend=reloc.addend,
                      symbol_section=symbol["section"], symbol_va=f"{symbol['va']:x}",
                      symbol_size=symbol["size"],
                      import_identity="undefined_import" if symbol["section"] == 0 else "defined_import")
        base.update(record)
        return base
    # A bounded target may be an interior cold label without its own dynamic
    # symbol/FDE. Record the containing section but do not infer its extent.
    symbols_sorted = sorted(symbols)
    before = max((a for a in symbols_sorted if a < target), default=None)
    after = min((a for a in symbols_sorted if a > target), default=None)
    base.update(identity="unbounded_text_target", previous_symbol=f"{before:08x}" if before is not None else None,
                next_symbol=f"{after:08x}" if after is not None else None)
    return base


def inspect_targets(args):
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    image = Image(data)
    text, symbols = lift.read_elf(data)
    fdes, fde_stats = fde_batch.fde_extents(data, text, symbols)
    records = []
    for va, (name, size) in METHODS.items():
        aliases = symbols[va]
        assert {n for n, _ in aliases} == {size}
        raw = image.file_bytes(va, size)
        assert raw is not None
        words = list(struct.unpack("<" + "I" * (size // 4), raw))
        decoded, reason = calls.decode_extent(va, words)
        assert reason is None, (hex(va), reason)
        ops, targets = decoded
        records.append(dict(elf_va=f"{va:08x}", name=name, extent_bytes=size,
                            exact_words_sha256=hashlib.sha256(raw).hexdigest(),
                            targets=[target_identity(data, image, text, symbols, fdes, t)
                                     for t in sorted(targets)],
                            instructions=[dict(offset=4*i, word=f"{words[i]:08x}", operation=list(op))
                                          for i, op in enumerate(ops)]))
    result = dict(elf_sha256=lift.SHA, fde_summary=fde_stats, methods=records)
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "angle-normalize-targets.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def run_one(va, raw, ops, literals, input_bits, seed, stub_va, stub_raw, got_slot):
    bias = lift.CODE_BIAS + (0x100000000 if seed else 0)
    root, stop = bias + va, bias + va + len(raw)
    stub = bias + stub_va
    got = bias + got_slot
    pointer = POINTER + (0x10000 if seed else 0)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped = set()

    def put(address, content):
        for page in range(address & ~4095, ((address + len(content) - 1) & ~4095) + 1, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(address, content)

    put(root, raw)
    put(stub, stub_raw)
    put(got, CALLBACK.to_bytes(8, "little"))
    put(STACK - 0x10000, bytes(0x10000))
    put(CALLBACK, (0xd65f03c0).to_bytes(4, "little"))
    for address, content in literals.items():
        put(bias + address, content)
    put(pointer, input_bits.to_bytes(4, "little"))
    trace, reads, writes, stack_reads, stack_writes, errors, callbacks = [], set(), set(), set(), set(), [], []
    last_fp = [None]

    def read_vector(reg):
        return uc.reg_read(getattr(ac, f"UC_ARM64_REG_Q{reg}"))

    def access(machine, kind, address, size, value, _):
        span = set(range(address, address + size))
        if kind == UC_MEM_WRITE:
            if STACK - 0x10000 <= address < address + size <= STACK:
                stack_writes.update(span); return
            if not span <= set(range(pointer, pointer + 4)):
                errors.append(("write", address, size)); machine.emu_stop(); return
            writes.update(span)
        else:
            if STACK - 0x10000 <= address < address + size <= STACK:
                stack_reads.update(span); return
            allowed = set(range(pointer, pointer + 4))
            allowed.update(range(got, got + 8))
            allowed.update(bias + a + j for a, content in literals.items() for j in range(len(content)))
            if not span <= allowed:
                errors.append(("read", address, size)); machine.emu_stop(); return
            reads.update(span)

    def instruction(machine, address, size, _):
        status = machine.reg_read(ac.UC_ARM64_REG_FPSR)
        if last_fp[0] is not None and not fp.check_output(last_fp[0], read_vector, status):
            errors.append(("FP output domain", address)); machine.emu_stop(); return
        last_fp[0] = None
        if address == CALLBACK:
            if len(callbacks) >= 64:
                errors.append(("callback budget", address)); machine.emu_stop(); return
            a = machine.reg_read(ac.UC_ARM64_REG_D0)
            b = machine.reg_read(ac.UC_ARM64_REG_D1)
            av = struct.unpack("<d", a.to_bytes(8, "little"))[0]
            bv = struct.unpack("<d", b.to_bytes(8, "little"))[0]
            if not math.isfinite(av) or not math.isfinite(bv) or bv == 0.0:
                errors.append(("fmod callback domain", av, bv)); machine.emu_stop(); return
            rv = math.fmod(av, bv)
            rb = int.from_bytes(struct.pack("<d", rv), "little")
            callbacks.append(dict(input_a=f"{a:016x}", input_b=f"{b:016x}", result=f"{rb:016x}"))
            machine.reg_write(ac.UC_ARM64_REG_D0, rb)
            return
        if size != 4 or len(trace) >= 4096:
            errors.append(("trace", address, size)); machine.emu_stop(); return
        if root <= address < stop:
            trace.append(address)
            op = ops[(address - root) // 4]
        elif stub <= address < stub + len(stub_raw):
            trace.append(address)
            op = None  # Exact mapped PLT bytes are executed; lift need not model `br x17`.
        else:
            errors.append(("outside exact closure/callback", address)); machine.emu_stop(); return
        if op is not None and op[0].startswith("fp_"):
            if not fp.check_input(op, read_vector,
                    (machine.reg_read(ac.UC_ARM64_REG_NZCV) >> 28) & 15, lift.condition):
                errors.append(("FP input domain", address)); machine.emu_stop(); return
            last_fp[0] = op

    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.reg_write(ac.UC_ARM64_REG_X0, pointer)
    uc.reg_write(ac.UC_ARM64_REG_X30, stop)
    uc.reg_write(ac.UC_ARM64_REG_SP, STACK)
    uc.reg_write(ac.UC_ARM64_REG_FPCR, 0)
    uc.reg_write(ac.UC_ARM64_REG_FPSR, 0)
    uc.reg_write(ac.UC_ARM64_REG_NZCV, (15 if seed else 0) << 28)
    uc.emu_start(root, stop, count=4096)
    assert not errors and uc.reg_read(ac.UC_ARM64_REG_PC) == stop, (va, input_bits, seed, errors)
    assert uc.reg_read(ac.UC_ARM64_REG_FPCR) == 0
    return_x0 = uc.reg_read(ac.UC_ARM64_REG_X0)
    return_s0 = uc.reg_read(ac.UC_ARM64_REG_S0) & 0xffffffff
    assert return_x0 == pointer, (va, input_bits, hex(return_x0), hex(pointer))
    fpsr = uc.reg_read(ac.UC_ARM64_REG_FPSR)
    if last_fp[0] is not None:
        assert fp.check_output(last_fp[0], read_vector, fpsr)
    assert fpsr & ~16 == 0
    assert set(range(pointer, pointer + 4)) <= reads
    got_read = set(range(got, got + 8)) <= reads
    assert got_read == bool(callbacks)
    literal_ranges = {bias + a + j for a, content in literals.items() for j in range(len(content))}
    got_ranges = set(range(got, got + 8)) if got_read else set()
    assert reads - set(range(pointer, pointer + 4)) - got_ranges <= literal_ranges
    assert writes in (set(), set(range(pointer, pointer + 4)))
    return (int.from_bytes(uc.mem_read(pointer, 4), "little"), return_x0, return_s0,
            fpsr, len(trace),
            [a - pointer for a in sorted(reads) if pointer <= a < pointer + 4],
            [a - pointer for a in sorted(writes)], callbacks,
            [a - (STACK - 0x10000) for a in sorted(stack_reads)],
            [a - (STACK - 0x10000) for a in sorted(stack_writes)],
            [f"{a-bias:08x}" for a in trace],
            [f"{a-bias:08x}" for a in sorted(reads) if not pointer <= a < pointer+4])


def main(args):
    data = args.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    image = Image(data)
    text, symbols = lift.read_elf(data)
    fdes, _ = fde_batch.fde_extents(data, text, symbols)
    args.out.mkdir(parents=True, exist_ok=False)
    evidence = {"elf_sha256": lift.SHA, "fpcr": 0,
        "input_domain": "finite normal binary32 and signed zero on the listed bounded grid; fmod divisor is finite nonzero",
        "max_trace": 4096, "import_bindings": [], "methods": []}
    count = 0
    fixture_path = args.out / "angle-normalize-fixtures.tsv"
    with fixture_path.open("w") as f:
        f.write("gt403-angle-normalize-v1\n")
        for va, (name, size) in METHODS.items():
            raw, words, ops, literals, targets = decode_function(data, image, va, name, size)
            assert len(targets) == 1, (hex(va), [f"{t:08x}" for t in targets])
            import_info = target_identity(data, image, text, symbols, fdes, targets[0])
            assert (import_info["identity"], import_info.get("import_identity"),
                    import_info.get("relocation_symbol"), import_info.get("relocation_type"),
                    import_info.get("relocation_addend")) == ("plt_stub", "undefined_import", "fmod", 1026, 0), import_info
            stub_va = int(import_info["target_va"], 16)
            stub_raw = image.file_bytes(stub_va, 16)
            assert stub_raw is not None and hashlib.sha256(stub_raw).hexdigest() == import_info["stub_sha256"]
            stub_words = struct.unpack("<IIII", stub_raw)
            assert stub_words[3] == 0xd61f0220
            assert all(decode_word(w) is not None for w in stub_words[:3])
            got_slot = int(import_info["got_slot_va"], 16)
            evidence["import_bindings"].append({
                "import": "fmod", "symbol_index": import_info["relocation_symbol_index"],
                "relocation_type": 1026, "addend": 0, "got_slot_va": f"{got_slot:08x}",
                "plt_va": f"{stub_va:08x}", "plt_extent_bytes": 16,
                "plt_words": import_info["words"], "plt_sha256": import_info["stub_sha256"],
                "binding": "synthetic callback after exact JUMP_SLOT identity proof"})
            sha = hashlib.sha256(raw).hexdigest()
            item = {"elf_va": f"{va:08x}", "name": name, "extent_bytes": size,
                    "exact_words_sha256": sha, "cases": 0,
                    "fmod_call_target_va": f"{stub_va:08x}", "fmod_call_target_sha256": import_info["stub_sha256"],
                    "literal_bytes": {f"{a:08x}": v.hex() for a, v in sorted(literals.items())},
                    "case_evidence": []}
            for value, seed in itertools.product(ANGLES, range(2)):
                input_bits = bits(value)
                result, return_x0, return_s0, fpsr, trace_count, reads, writes, callbacks, stack_reads, stack_writes, trace, image_reads = run_one(
                    va, raw, ops, literals, input_bits, seed, stub_va, stub_raw, got_slot)
                assert len(callbacks) <= 1, (name, value, seed, callbacks)
                f.write(f"{name} {input_bits:x} {result:x} {fpsr:x} {seed:x} {trace_count:x} "
                        f"{len(reads):x} {' '.join(f'{x:x}' for x in reads)} "
                        f"{len(writes):x} {' '.join(f'{x:x}' for x in writes)}\n")
                item["case_evidence"].append(dict(seed=seed, input_bits=f"{input_bits:08x}",
                    result_bits=f"{result:08x}", return_x0=f"{return_x0:016x}",
                    return_s0=f"{return_s0:08x}", fpsr=f"{fpsr:x}", trace_count=trace_count,
                    trace=trace, image_reads=image_reads, object_reads=reads, object_writes=writes,
                    stack_reads=stack_reads, stack_writes=stack_writes,
                    fmod=callbacks[0] if callbacks else None))
                item["cases"] += 1
                count += 1
            evidence["methods"].append(item)
    evidence["cases"] = count
    (args.out / "angle-normalize-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--inspect-targets", action="store_true")
    parsed = parser.parse_args()
    inspect_targets(parsed) if parsed.inspect_targets else main(parsed)
