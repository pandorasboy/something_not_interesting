#!/usr/bin/env python3
"""Validate six exact CL_Vec2 integer const-source normalize bodies."""
import argparse
import csv
from dataclasses import dataclass
import hashlib
import itertools
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "leaf"), str(ROOT / "elf_data")]
import lift
from elf_image import Image

CATALOG_RUN = 48595108415
CATALOG_ARTIFACT = 16429247575
SQRT_PLT = 0x99EFE0
SOURCE = 0x200100
RESULT = 0x220100
SP = 0x70000800
STOP = 0x71000000
IXC = 0x10
FP_DOMAIN = "FPCR=0; 32-bit modular sum, nonnegative interpretation, binary32 conversion, binary64 sqrt/add-half, cumulative IXC"


@dataclass(frozen=True)
class Method:
    code: str
    bits: int
    signed: bool
    size: int
    digest: str
    sqrt_call: int
    zero_branch: int
    zero_target: int

    @property
    def symbol(self):
        return f"_ZN7CL_Vec2I{self.code}E9normalizeERKS0_"

    @property
    def indirect(self):
        return self.code == "i"

    @property
    def trace_stack(self):
        return 48 if self.code in "is" else 32


METHODS = {
    0xA015D0: Method("h", 8, False, 108, "ac0b11b91f52c5959588e38af6f0392ee36a51d7da9ba1c62562b5634b4f95be", 14, 18, 22),
    0xA01E2C: Method("c", 8, False, 108, "a1c9bb978ace892ac8fce244e6280576f895ee36a12b6100a5c166144525f7bf", 14, 18, 22),
    0xA02688: Method("t", 16, False, 108, "1a209167abb7cc6305e10e8c6eb033d013d335c494edb36901ffd64a8f5f1808", 14, 18, 22),
    0xA02F04: Method("s", 16, True, 120, "d8cb07a1abe9ec7ad20b325b174c10126140da6a8b94e312606f681e625a8b6f", 15, 19, 23),
    0xA037B8: Method("j", 32, False, 96, "c0d22ebce4f48b2adb62496c599e7e7c04efbc80891352372f845167e0b9f6fa", 12, 16, 19),
    0xA03ED0: Method("i", 32, True, 108, "f829d17318388a625a78a76316ddf4ec6021b7b2ea39be06ada89e694a7aa925", 15, 19, 23),
}

COMMON = ((0, 0), (0, 1), (1, 0), (1, 1), (3, 4), (4, 3),
          (7, 2), (127, 1), (1, 127), (127, 127))
BOUNDARIES = {
    "h": ((255, 0), (0, 255), (255, 255), (128, 129), (254, 9), (15, 250)),
    "c": ((255, 0), (0, 255), (255, 255), (128, 129), (254, 9), (15, 250)),
    "t": ((32767, 32768), (4096, 1), (46340, 0), (65535, 4096), (65535, 512), (32768, 32768 + 32767)),
    "s": ((-32768, 0), (0, -32768), (-32768, 32767), (-4096, 1), (-3, -4), (4, -3)),
    "j": ((0xFFFFFFFF, 0), (0xFFFFFFFF, 0xFFFFFFFF), (65536, 0), (0, 65536),
          (65535, 0), (4096, 1)),
    "i": ((-0x80000000, 0), (0, 0x7FFFFFFF), (-65536, 0), (0, 65536),
          (-46340, 0), (4096, -1)),
}


def wrapped_sum(x, y):
    return (x * x + y * y) & 0xFFFFFFFF


def code_and_binding(elf):
    image = Image(elf)
    text, symbols = lift.read_elf(elf)
    bodies = {}
    for va, method in METHODS.items():
        aliases = symbols[va]
        raw = image.file_bytes(va, method.size)
        if ({n for n, _ in aliases} != {method.size}
                or (method.size, method.symbol) not in aliases
                or not text[3] <= va < va + method.size <= text[3] + text[5]
                or any(va < other < va + method.size for other in symbols)
                or raw is None or hashlib.sha256(raw).hexdigest() != method.digest):
            raise ValueError(f"exact symbol/body mismatch at {va:#x}")
        displacement, = struct.unpack_from("<I", raw, 4 * method.sqrt_call)
        if displacement >> 26 != 0b100101:
            raise ValueError(f"missing sqrt BL at {va:#x}")
        immediate = displacement & 0x3FFFFFF
        target = va + 4 * (method.sqrt_call + ((immediate ^ 0x2000000) - 0x2000000))
        if target != SQRT_PLT:
            raise ValueError(f"unexpected sqrt target {target:#x}")
        bodies[va] = raw
    stub = image.file_bytes(SQRT_PLT, 16)
    if image.names[image.section(SQRT_PLT, 16)] != ".plt" or stub is None:
        raise ValueError("sqrt target is outside PLT")
    words = struct.unpack("<4I", stub)
    adrp, load, add = (lift.decode(word) for word in words[:3])
    if not (adrp and load and adrp[:3] == ("pcaddr", 16, 0) and adrp[4:] == (64, True)
            and load[:3] == ("load", 17, 16) and load[4:] == (64,)
            and add == ("add", 16, 16, load[3], 64) and words[3] == 0xD61F0220):
        raise ValueError("unexpected sqrt PLT form")
    slot = (SQRT_PLT & ~0xFFF) + adrp[3] + load[3]
    relocs = [record for record in image.reloc_by_offset.get(slot, ()) if record.kind == 1026]
    if len(relocs) != 1:
        raise ValueError("sqrt JUMP_SLOT is missing or ambiguous")
    reloc = relocs[0]
    symbol = image.symbols[reloc.symbol]
    if (symbol["name"], symbol["section"], reloc.addend) != ("sqrt", 0, 0):
        raise ValueError("unexpected sqrt import identity")
    binding = dict(va=f"{SQRT_PLT:08x}", sha256=hashlib.sha256(stub).hexdigest(),
                   slot=f"{slot:08x}", relocation_type=reloc.kind, symbol_index=reloc.symbol,
                   symbol="sqrt", reached=False)
    return bodies, binding


def fixture_rows(va, method, body):
    for (x, y), seed in itertools.product(COMMON + BOUNDARIES[method.code], range(2)):
        yield native_case(va, method, body, x, y, seed)


def native_case(va, method, body, x, y, seed):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
    from unicorn import arm64_const as ac

    total = wrapped_sum(x, y)
    if method.code != "j" and total >= 0x80000000:
        raise ValueError(f"fixture would enter the NaN fallback: {method.code}/{x}/{y}")
    width = method.bits // 8
    data = x.to_bytes(width, "little", signed=method.signed) + y.to_bytes(width, "little", signed=method.signed)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    start = va & -4096
    end = (va + len(body) + 4095) & -4096
    uc.mem_map(start, end - start)
    uc.mem_write(va, body)
    for address in (SOURCE, RESULT, SP, STOP):
        uc.mem_map(address & -4096, 4096)
    guard = bytes([0xA5]) * 16
    for address, contents in ((SOURCE, data), (RESULT, b"\x5a" * len(data)),
                              (SP - method.trace_stack, b"\x6b" * method.trace_stack)):
        uc.mem_write(address - 16, guard + contents + guard)
    initial = [0x1111000000000000 + i * 0x10101 + seed * 0x1000003 for i in range(31)]
    initial[0], initial[8], initial[30] = SOURCE, RESULT, STOP
    registers = [getattr(ac, f"UC_ARM64_REG_X{i}") for i in range(31)]
    for register, value in zip(registers, initial):
        uc.reg_write(register, value)
    initial_fpsr = IXC if seed else 0
    uc.reg_write(ac.UC_ARM64_REG_SP, SP)
    uc.reg_write(ac.UC_ARM64_REG_NZCV, (2 + 7 * seed) << 28)
    uc.reg_write(ac.UC_ARM64_REG_FPCR, 0)
    uc.reg_write(ac.UC_ARM64_REG_FPSR, initial_fpsr)
    access = {False: set(), True: set()}
    trace = []

    def memory(_uc, kind, address, size, _value, _user):
        access[kind == UC_MEM_WRITE].update(range(address, address + size))

    def instruction(emulator, pc, size, _user):
        if size != 4 or not va <= pc < va + len(body) or (pc - va) % 4:
            raise AssertionError(f"out-of-body instruction {pc:#x}")
        trace.append((pc - va) // 4)

    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.emu_start(va, STOP, count=method.size // 4)

    skipped = {method.sqrt_call - 1, method.sqrt_call}
    if total == 0:
        skipped.update(range(method.zero_branch + 1, method.zero_target))
    elif method.code == "s":
        skipped.add(method.zero_target)
    if trace != [i for i in range(method.size // 4) if i not in skipped]:
        raise AssertionError(f"unexpected guarded trace for {method.code}/{x}/{y}: {trace}")
    stack = set(range(SP - method.trace_stack, SP))
    if method.trace_stack == 48:
        stack.difference_update(range(SP - 40, SP - 32))
    result_addresses = set(range(RESULT, RESULT + len(data))) if method.indirect else set()
    if access[False] != stack | set(range(SOURCE, SOURCE + len(data))) or access[True] != stack | result_addresses:
        raise AssertionError(f"unexpected data access for {method.code}/{x}/{y}")
    if uc.mem_read(SOURCE, len(data)) != data:
        raise AssertionError("const source was modified")
    if any(uc.reg_read(registers[i]) != initial[i] for i in range(19, 31)):
        raise AssertionError("preserved register changed")
    if (uc.reg_read(ac.UC_ARM64_REG_PC), uc.reg_read(ac.UC_ARM64_REG_SP),
            uc.reg_read(ac.UC_ARM64_REG_FPCR)) != (STOP, SP, 0):
        raise AssertionError("return/stack/FPCR mismatch")
    fpsr = uc.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr & ~IXC or fpsr & initial_fpsr != initial_fpsr:
        raise AssertionError(f"unexpected FPSR {fpsr:#x}")
    returned = uc.reg_read(ac.UC_ARM64_REG_X0)
    if method.indirect:
        if returned != SOURCE:
            raise AssertionError("indirect result changed X0")
        output = bytes(uc.mem_read(RESULT, len(data)))
    else:
        output = returned.to_bytes(8, "little")
        if any(output[len(data):]):
            raise AssertionError("upper bits of the packed result are nonzero")
    return (f"{va:08x}", method.code, seed, x, y,
            int.from_bytes(output[:width], "little", signed=method.signed),
            int.from_bytes(output[width:2 * width], "little", signed=method.signed),
            initial_fpsr, fpsr)


FIXTURE_HEADER = ("elf_va", "kind", "seed", "x", "y", "result_x", "result_y", "initial_fpsr", "fpsr")


def generate(elf_path, catalog, out):
    elf = elf_path.read_bytes()
    digest = hashlib.sha256(elf).hexdigest()
    summary = json.loads((catalog / "catalog-summary.json").read_text())
    if (len(elf), digest, summary["elf_sha256"], summary["unique_modeled_dynamic_starts"]) != (
            31_481_784, lift.SHA, lift.SHA, 17071):
        raise ValueError("exact ELF or catalog 86 provenance mismatch")
    with (catalog / "native-functions.tsv").open(newline="") as stream:
        rows = {int(row["elf_va"], 16): row for row in csv.DictReader(stream, delimiter="\t")
                if int(row["elf_va"], 16) in METHODS}
    bodies, binding = code_and_binding(elf)
    out.mkdir(parents=True, exist_ok=False)
    evidence = []
    fixture_path = out / "integer-normalize-copy-fixtures.tsv"
    with fixture_path.open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(FIXTURE_HEADER)
        for va, method in METHODS.items():
            row = rows[va]
            if (row["defined_symbol"], int(row["symbol_extent_bytes"]), row["machine_lift"],
                    row["semantic_model"]) != ("1", method.size, "", ""):
                raise ValueError(f"unexpected catalog 86 root at {va:#x}")
            fixtures = list(fixture_rows(va, method, bodies[va]))
            writer.writerows(fixtures)
            evidence.append(dict(elf_va=f"{va:08x}", symbol=method.symbol, kind=method.code,
                                 extent_bytes=method.size, body_sha256=method.digest,
                                 result="x8_memory" if method.indirect else "x0_packed",
                                 native_cases=len(fixtures)))
    fixture_sha = hashlib.sha256(fixture_path.read_bytes()).hexdigest()
    report = dict(elf_sha256=digest, catalog_run=CATALOG_RUN, catalog_artifact=CATALOG_ARTIFACT,
                  domain=FP_DOMAIN, sqrt_fallback=binding, methods=evidence,
                  fixture_sha256=fixture_sha, native_cases=sum(row["native_cases"] for row in evidence))
    (out / "integer-normalize-copy-evidence.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", required=True, type=pathlib.Path)
    parser.add_argument("--catalog", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    generate(args.elf, args.catalog, args.out)
