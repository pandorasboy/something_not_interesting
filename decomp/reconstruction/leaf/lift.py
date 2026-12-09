#!/usr/bin/env python3
"""Lift exact straight-line AArch64 leaf bodies, not Ghidra guesses.

Input is the authorized original ELF. Reject every instruction outside a small
whitelist. Output models integer registers and successful little-endian memory
accesses, not native C++ declarations, exception behavior or the original ABI.
"""
import argparse
import bisect
import collections
import hashlib
import json
import pathlib
import struct

SHA = "594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
MASK = (1 << 64) - 1
RET = 0xd65f03c0

def logical_immediate(word, width):
    n = (word >> 22) & 1
    r = (word >> 16) & 63
    s = (word >> 10) & 63
    length = ((n << 6) | ((~s) & 63)).bit_length() - 1
    if length < 1:
        return None
    size = 1 << length
    if size > width or (s & (size - 1)) == size - 1:
        return None
    ones = (1 << ((s & (size - 1)) + 1)) - 1
    shift = r & (size - 1)
    element = ((ones >> shift) | (ones << (size - shift))) & ((1 << size) - 1)
    return sum(element << i for i in range(0, width, size))

def decode(word):
    # Tuple: opcode, destination/source register, base/source, immediate, width.
    # x0..x17 only; x31 allowed solely where ISA encodes the zero register.
    rd = word & 31
    rn = (word >> 5) & 31
    width = 64 if word >> 31 else 32
    if word & 0x7f800000 in (0x12800000, 0x52800000, 0x72800000):
        if rd > 17:
            return None
        shift = ((word >> 21) & 3) * 16
        if shift >= width:
            return None
        imm = ((word >> 5) & 65535) << shift
        op = word & 0x7f800000
        if op == 0x72800000:
            return ("keep", rd, rd, imm, width, shift)
        if op == 0x12800000:
            imm = (~imm) & ((1 << width) - 1)
        return ("const", rd, 0, imm, width)
    if word & 0x7fe0ffe0 == 0x2a0003e0:
        # ORR Rd, ZR, Rm, LSL #0 (MOV alias).
        rm = (word >> 16) & 31
        if rd <= 17 and (rm <= 17 or rm == 31):
            return ("move", rd, rm, 0, width)
    if word & 0x7f800000 == 0x32000000 and rn == 31 and rd <= 17:
        # ORR immediate with zero register (MOV bitmask immediate alias).
        value = logical_immediate(word, width)
        if value is not None:
            return ("const", rd, 0, value, width)
    if word & 0x7f800000 in (0x11000000, 0x51000000) and rd <= 17 and rn <= 17:
        imm = ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)
        return ("sub" if word & (1 << 30) else "add", rd, rn, imm, width)
    mem = {
        0x39400000: ("load", 1), 0x79400000: ("load", 2),
        0xb9400000: ("load", 4), 0xf9400000: ("load", 8),
        0x39000000: ("store", 1), 0x79000000: ("store", 2),
        0xb9000000: ("store", 4), 0xf9000000: ("store", 8),
    }.get(word & 0xffc00000)
    if mem and rn <= 17 and (rd <= 17 or (rd == 31 and mem[0] == "store")):
        op, size = mem
        return (op, rd, rn, ((word >> 10) & 4095) * size, size * 8)
    return None

def read_elf(data):
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 183:
        raise ValueError("not a little-endian ELF64 AArch64 input")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, names_index = struct.unpack_from("<HHH", data, 58)
    if entsize != 64 or not count or names_index >= count:
        raise ValueError("unsupported section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize)
                for i in range(count)]
    def payload(s):
        return data[s[4]:s[4] + s[5]]
    def string(table, offset):
        end = table.index(b"\0", offset)
        return table[offset:end].decode("utf-8", errors="replace")
    names = payload(sections[names_index])
    text_index, text = next((i, s) for i, s in enumerate(sections)
                           if string(names, s[0]) == ".text")
    sym = next(s for s in sections if s[1] == 11)  # SHT_DYNSYM
    strings = payload(sections[sym[6]])
    if sym[9] != 24:
        raise ValueError("unexpected dynsym entry size")
    symbols = collections.defaultdict(list)
    for off in range(sym[4], sym[4] + sym[5], 24):
        name, info, other, shndx, va, size = struct.unpack_from("<IBBHQQ", data, off)
        if info & 15 == 2 and shndx == text_index and size:
            symbols[va].append((size, string(strings, name)))
    return text, symbols

def select(data):
    text, symbols = read_elf(data)
    starts = sorted(symbols)
    results, reasons = [], collections.Counter()
    for i, va in enumerate(starts):
        aliases = symbols[va]
        sizes = {size for size, name in aliases}
        if len(sizes) != 1:
            reasons["alias_extent_conflict"] += 1
            continue
        size = sizes.pop()
        if size < 4 or size > 24 or size % 4 or va % 4:
            reasons["outside_small_aligned_extent"] += 1
            continue
        if not (text[3] <= va and va + size <= text[3] + text[5]):
            reasons["outside_text"] += 1
            continue
        if i + 1 < len(starts) and starts[i + 1] < va + size:
            reasons["interior_dynamic_symbol"] += 1
            continue
        off = text[4] + va - text[3]
        words = struct.unpack_from("<" + "I" * (size // 4), data, off)
        if words[-1] != RET:
            reasons["no_terminal_ret_x30"] += 1
            continue
        ops = [decode(w) for w in words[:-1]]
        if any(op is None for op in ops):
            reasons["unsupported_instruction"] += 1
            continue
        results.append({"va": va, "size": size,
                        "aliases": sorted({name for _, name in aliases}),
                        "words": [f"{w:08x}" for w in words], "ops": ops})
    assert len(results) + sum(reasons.values()) == len(starts)
    return results, {"distinct_text_dynamic_starts": len(starts),
                     "lifted": len(results), "rejected": dict(reasons)}

def expr_reg(r):
    return "0ULL" if r == 31 else f"r.x[{r}]"

def emit_op(op):
    kind, rd, rn, imm, width, *extra = op
    src = expr_reg(rn)
    dst = f"r.x[{rd}]"
    mask = " & 0xffffffffULL" if width == 32 else ""
    if kind == "store":
        return f"m.store({src} + {imm}ULL, {width // 8}, {expr_reg(rd)});"
    if kind == "load":
        return f"{dst} = m.load({src} + {imm}ULL, {width // 8});"
    if kind == "const":
        value = f"{imm}ULL"
    elif kind == "move":
        value = src
    elif kind == "add":
        value = f"{src} + {imm}ULL"
    elif kind == "sub":
        value = f"{src} - {imm}ULL"
    elif kind == "keep":
        shift = extra[0]
        value = f"({src} & ~{65535 << shift}ULL) | {imm}ULL"
    else:
        raise AssertionError(op)
    return f"{dst} = ({value}){mask};"

def simulate(ops, seed):
    r = [(seed * 0x9e3779b97f4a7c15 + i * 0x100000007) & MASK for i in range(18)]
    mem = {}
    def reg(i):
        return 0 if i == 31 else r[i]
    for op in ops:
        kind, rd, rn, imm, width, *extra = op
        x = reg(rn)
        address = (x + imm) & MASK
        if kind == "store":
            for j in range(width // 8):
                mem[(address + j) & MASK] = (reg(rd) >> (8 * j)) & 255
            continue
        if kind == "load":
            v = 0
            for j in range(width // 8):
                a = (address + j) & MASK
                v |= mem.get(a, (a ^ (a >> 8) ^ 0x5a) & 255) << (8 * j)
        elif kind == "const": v = imm
        elif kind == "move": v = x
        elif kind == "add": v = x + imm
        elif kind == "sub": v = x - imm
        elif kind == "keep": v = (x & ~(65535 << extra[0])) | imm
        else: raise AssertionError(op)
        r[rd] = v & ((1 << width) - 1)
    # Digest the exact written bytes in sorted address order, including address.
    h = 14695981039346656037
    for a, b in sorted(mem.items()):
        h = ((h ^ a) * 1099511628211) & MASK
        h = ((h ^ b) * 1099511628211) & MASK
    return r, h, len(mem)

HEADER = """#pragma once
#include <array>
#include <cstdint>
#include <map>
namespace gt403::leaf {
struct Registers { std::array<std::uint64_t,18> x{}; };
struct Memory {
    virtual ~Memory() = default;
    virtual std::uint64_t load(std::uint64_t address, unsigned bytes) = 0;
    virtual void store(std::uint64_t address, unsigned bytes, std::uint64_t value) = 0;
};
using Function = void(*)(Registers&,Memory&);
struct Fixture {
    std::uint64_t va;
    Function function;
    std::uint64_t seed;
    std::array<std::uint64_t,18> expected;
    std::uint64_t write_digest;
    unsigned written_bytes;
};
"""
TEST = """#include "leaf.hpp"
#include <iostream>
using namespace gt403::leaf;
struct TestMemory final : Memory {
    std::map<std::uint64_t,std::uint8_t> data;
    std::uint64_t load(std::uint64_t a,unsigned n) override {
        std::uint64_t v=0;
        for(unsigned j=0;j<n;++j) {
            const auto addr=a+j;
            const auto it=data.find(addr);
            const auto b=it==data.end()?static_cast<std::uint8_t>(addr^(addr>>8)^0x5a):it->second;
            v|=static_cast<std::uint64_t>(b)<<(8*j);
        }
        return v;
    }
    void store(std::uint64_t a,unsigned n,std::uint64_t v) override {
        for(unsigned j=0;j<n;++j) data[a+j]=static_cast<std::uint8_t>(v>>(8*j));
    }
    std::uint64_t digest() const {
        std::uint64_t h=14695981039346656037ULL;
        for(const auto& [a,b]:data) { h=(h^a)*1099511628211ULL; h=(h^b)*1099511628211ULL; }
        return h;
    }
};
int main() {
    unsigned passed=0;
    for(const auto& f:fixtures) {
        Registers r;
        for(unsigned i=0;i<r.x.size();++i)
            r.x[i]=f.seed*0x9e3779b97f4a7c15ULL+i*0x100000007ULL;
        TestMemory m;
        f.function(r,m);
        if(r.x!=f.expected || m.digest()!=f.write_digest || m.data.size()!=f.written_bytes) {
            std::cerr<<"fixture failure at "<<std::hex<<f.va<<" seed "<<f.seed<<"\\n";
            return 1;
        }
        ++passed;
    }
    std::cout<<passed<<" generated leaf fixtures passed\\n";
    return passed==0;
}
"""

def generate(data, out):
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("original ELF SHA-256 mismatch")
    rows, report = select(data)
    if not rows:
        raise ValueError("no eligible functions")
    out.mkdir(parents=True, exist_ok=False)
    report["elf_sha256"] = SHA
    report["lifted_instruction_bytes"] = sum(row["size"] for row in rows)
    report["fixtures"] = 2 * len(rows)
    report["classification"] = "machine_effect_model_not_native_cpp_ABI_or_differential_validation"
    header = HEADER
    chunks = []
    for start in range(0, len(rows), 256):
        name = f"leaf_{start // 256:03d}.cpp"
        chunks.append(name)
        cpp = ['#include "leaf.hpp"', 'namespace gt403::leaf {']
        for row in rows[start:start+256]:
            fn = f"fn_{row['va']:08x}"
            header += f"void {fn}(Registers&,Memory&);\n"
            cpp.append(f"void {fn}(Registers& r,Memory& m) {{")
            cpp.append("    (void)r; (void)m;")
            cpp.extend("    " + emit_op(op) for op in row["ops"])
            cpp.append("}")
        cpp.append("}")
        (out/name).write_text("\n".join(cpp)+"\n")
    header += f"extern const std::array<Fixture,{2*len(rows)}> fixtures;\n}}\n"
    (out/"leaf.hpp").write_text(header)
    with (out/"fixtures.cpp").open("w") as f:
        f.write('#include "leaf.hpp"\nnamespace gt403::leaf {\n')
        f.write(f"const std::array<Fixture,{2*len(rows)}> fixtures = {{{{\n")
        for row in rows:
            va = row["va"]
            for seed in (1, 0xffffffffffffffff):
                expected, digest, count = simulate(row["ops"], seed)
                regs = ",".join(str(v)+"ULL" for v in expected)
                f.write(f"    {{0x{va:x}ULL,fn_{va:08x},{seed}ULL,{{{regs}}},{digest}ULL,{count}}},\n")
        f.write("}};\n}\n")
    (out/"test.cpp").write_text(TEST)
    (out/"CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\nproject(gt403_leaf LANGUAGES CXX)\n"
        "set(CMAKE_CXX_STANDARD 17)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\n"
        "add_library(gt403_leaf STATIC " + " ".join(chunks) + ")\n"
        "add_executable(leaf_tests test.cpp fixtures.cpp)\n"
        "target_link_libraries(leaf_tests PRIVATE gt403_leaf)\n"
        "enable_testing()\nadd_test(NAME leaf_models COMMAND leaf_tests)\n")
    (out/"manifest.json").write_text(json.dumps(rows, indent=2)+"\n")
    (out/"coverage.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report, indent=2))

def self_test():
    assert decode(0x320003e0) == ("const",0,0,1,32)
    assert decode(0x2a1f03e0) == ("move",0,31,0,32)
    assert decode(0xf9401000) == ("load",0,0,32,64)
    assert decode(0xf9000401) == ("store",1,0,8,64)
    assert decode(0xf9400408) == ("load",8,0,8,64)
    assert decode(0x9101e100) == ("add",0,8,120,64)
    assert decode(0xd65f03c0) is None
    assert decode(0x14000000) is None
    assert decode(0x910003e0) is None  # ADD x0,SP,#0
    assert decode(0xaa0103e0) == ("move",0,1,0,64)
    assert decode(0xd2800020) == ("const",0,0,1,64)
    assert decode(0x12800000) == ("const",0,0,0xffffffff,32)
    print("decoder fixtures passed")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--elf", type=pathlib.Path)
    p.add_argument("--out", type=pathlib.Path)
    args = p.parse_args()
    self_test()
    if args.self_test and args.elf is None and args.out is None:
        raise SystemExit(0)
    if args.elf is None or args.out is None:
        p.error("--elf and --out are required")
    generate(args.elf.read_bytes(), args.out)
