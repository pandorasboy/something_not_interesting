#!/usr/bin/env python3
"""Lift exact bounded AArch64 leaf bodies, not Ghidra guesses.

Input is the authorized original ELF. Reject every instruction outside a small
whitelist. Output models integer registers, NZCV and successful little-endian memory
accesses, not native C++ declarations, exception behavior or the original ABI.
"""
import argparse
import bisect
import collections
import hashlib
import json
import pathlib
import struct
import simd_lift as simd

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
    # X0..X30, ZR=31, SP=32. Register 31 interpretation is instruction-specific.
    rd = word & 31
    rn = (word >> 5) & 31
    width = 64 if word >> 31 else 32
    if word & 0x7f800000 in (0x12800000, 0x52800000, 0x72800000):
        if rd > 30:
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
        if rd <= 30 and (rm <= 30 or rm == 31):
            return ("move", rd, rm, 0, width)
    if word & 0x7f800000 == 0x32000000 and rn == 31 and rd <= 30:
        # ORR immediate with zero register (MOV bitmask immediate alias).
        value = logical_immediate(word, width)
        if value is not None:
            return ("const", rd, 0, value, width)
    if word & 0x7f800000 in (0x11000000, 0x51000000):
        imm = ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)
        return ("sub" if word & (1 << 30) else "add", 32 if rd==31 else rd, 32 if rn==31 else rn, imm, width)
    mem = {
        0x39400000: ("load", 1), 0x79400000: ("load", 2),
        0xb9400000: ("load", 4), 0xf9400000: ("load", 8),
        0x39000000: ("store", 1), 0x79000000: ("store", 2),
        0xb9000000: ("store", 4), 0xf9000000: ("store", 8),
    }.get(word & 0xffc00000)
    if mem and (rd <= 30 or (rd == 31 and mem[0] == "store")):
        op, size = mem
        return (op, rd, 32 if rn==31 else rn, ((word >> 10) & 4095) * size, size * 8)
    # Non-flag-setting register arithmetic and logical operations.
    rm = (word >> 16) & 31
    def reg_ok(r):
        return r <= 30 or r == 31
    shift_kind = (word >> 22) & 3
    amount = (word >> 10) & 63
    arithmetic = {0x0b000000: "add", 0x4b000000: "sub"}
    logical = {0x0a000000: "and", 0x2a000000: "or", 0x4a000000: "xor",
               0x0a200000: "bic", 0x2a200000: "orn", 0x4a200000: "eon"}
    key = word & 0x7f200000
    if key in arithmetic or key in logical:
        if rd <= 30 and reg_ok(rn) and reg_ok(rm) and amount < width and (
                key in logical or shift_kind != 3):
            return ("regop", rd, rn, rm, width,
                    (arithmetic | logical)[key], shift_kind, amount)
    immediate = {0x12000000: "and", 0x32000000: "or", 0x52000000: "xor"}
    key = word & 0x7f800000
    if key in immediate and rd <= 30 and reg_ok(rn):
        value = logical_immediate(word, width)
        if value is not None:
            return ("logicimm", rd, rn, value, width, immediate[key])
    # Flag-setting immediate interprets Rn=31 as SP, Rd=31 as ZR.
    if key in (0x31000000, 0x71000000) and reg_ok(rd):
        value = ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)
        return ("flagimm", rd, 32 if rn==31 else rn, value, width, "sub" if word & (1 << 30) else "add")
    if key == 0x72000000 and reg_ok(rd) and reg_ok(rn):
        value = logical_immediate(word, width)
        if value is not None:
            return ("flagimm", rd, rn, value, width, "and")
    flag_reg = {0x2b000000: "add", 0x6b000000: "sub",
                0x6a000000: "and", 0x6a200000: "bic"}
    flag_key = word & 0x7f200000
    if flag_key in flag_reg and reg_ok(rd) and reg_ok(rn) and reg_ok(rm) and amount < width:
        name = flag_reg[flag_key]
        if name in ("and", "bic") or shift_kind != 3:
            return ("flagreg", rd, rn, rm, width, name, shift_kind, amount)
    # Conditional select and its increment/invert/negate forms.
    if word & 0x3fe00800 == 0x1a800000 and reg_ok(rd) and reg_ok(rn) and reg_ok(rm):
        cond = (word >> 12) & 15
        if cond < 15:
            mode = ((word >> 30) & 1)*2 + ((word >> 10) & 1)
            return ("select", rd, rn, rm, width, cond, mode)
    # UBFM/SBFM aliases: extraction, sign extension and immediate shifts.
    if key in (0x53000000, 0x13000000) and rd <= 30 and reg_ok(rn):
        r = (word >> 16) & 63
        s = (word >> 10) & 63
        if ((word >> 22) & 1) == (width == 64) and r < width and s < width:
            return ("bitfield", rd, rn, r, width, s, key == 0x13000000)
    if word & 0x7fe00000 == 0x1b000000:
        ra = (word >> 10) & 31
        if rd <= 30 and reg_ok(rn) and reg_ok(rm) and reg_ok(ra):
            return ("madd", rd, rn, rm, width, ra, bool(word & 0x8000))
    key = word & 0x7fe0fc00
    if rd <= 30 and reg_ok(rn) and reg_ok(rm):
        if key in (0x1ac00800, 0x1ac00c00):
            return ("divide", rd, rn, rm, width, key == 0x1ac00c00)
        if key in (0x1ac02000, 0x1ac02400, 0x1ac02800, 0x1ac02c00):
            return ("varshift", rd, rn, rm, width, (key - 0x1ac02000) >> 10)
    # Acquire loads preserve transfer width. Exclusive loads establish a local
    # reservation consumed by STXR/STLXR.
    # STXR/STLXR, including byte, halfword, word and doubleword variants.
    exclusive_store_key=word & 0x3fe0fc00
    if exclusive_store_key in (0x08007c00,0x0800fc00):
        status=(word>>16)&31
        size=1<<((word>>30)&3)
        if status!=rn: # constrained-unpredictable status/base overlap
            return ("exclusive_store",status,32 if rn==31 else rn,rd,size*8)
    if word & 0xfffff0ff == 0xd503305f:
        return ("clear_exclusive",0,0,0,64)
    acquire_loads={
        0x08dffc00:(8,32,False),0x48dffc00:(16,32,False),
        0x88dffc00:(32,32,False),0xc8dffc00:(64,64,False),
        0x085f7c00:(8,32,True),0x485f7c00:(16,32,True),
        0x885f7c00:(32,32,True),0xc85f7c00:(64,64,True),
        0x085ffc00:(8,32,True),0x485ffc00:(16,32,True),
        0x885ffc00:(32,32,True),0xc85ffc00:(64,64,True),
    }.get(word & 0xfffffc00)
    if acquire_loads and rd<=30:
        bits,dest,exclusive=acquire_loads
        return ("acquireload",rd,32 if rn==31 else rn,0,dest,bits,exclusive)
    # Sign-extending unsigned-offset loads, to W or X as encoded.
    signed_mem = {0x39800000: (8,64), 0x39c00000: (8,32),
                  0x79800000: (16,64), 0x79c00000: (16,32),
                  0xb9800000: (32,64)}.get(word & 0xffc00000)
    if signed_mem and rd <= 30:
        bits, dest = signed_mem
        return ("loads", rd, 32 if rn==31 else rn, ((word >> 10) & 4095) * (bits // 8), dest, bits)
    # Sign-extending LDURSB/LDURSH/LDURSW variants.
    signed_unscaled={
        0x38800000:(8,64),0x38c00000:(8,32),
        0x78800000:(16,64),0x78c00000:(16,32),
        0xb8800000:(32,64),
    }.get(word & 0xffe00000)
    if signed_unscaled and rd<=30:
        bits,dest=signed_unscaled
        offset=sign_value((word>>12)&511,9)
        return ("loads",rd,32 if rn==31 else rn,offset,dest,bits)
    # LDUR/STUR and immediate pre/post-index forms.
    unscaled = {
        0x38400000: ("load", 8), 0x78400000: ("load", 16),
        0xb8400000: ("load", 32), 0xf8400000: ("load", 64),
        0x38000000: ("store", 8), 0x78000000: ("store", 16),
        0xb8000000: ("store", 32), 0xf8000000: ("store", 64),
    }.get(word & 0xffe00000)
    mode=(word>>10)&3
    if unscaled and mode in (0,1,3) and (rd <= 30 or (rd == 31 and unscaled[0] == "store")):
        offset = (word >> 12) & 511
        if offset & 256:
            offset -= 512
        base=32 if rn==31 else rn
        if mode==0:
            return (unscaled[0],rd,base,offset,unscaled[1])
        if rn==rd and rn!=31:
            return None # constrained-unpredictable writeback overlap
        return ("writeback",rd,base,offset,unscaled[1],unscaled[0],mode==3)
    pair = {0x29000000: ("storepair", 32,0), 0x29400000: ("loadpair",32,0),
            0xa9000000: ("storepair", 64,0), 0xa9400000: ("loadpair",64,0),
            0x28800000: ("storepair",32,1), 0x28c00000: ("loadpair",32,1),
            0xa8800000: ("storepair",64,1), 0xa8c00000: ("loadpair",64,1),
            0x29800000: ("storepair",32,3), 0x29c00000: ("loadpair",32,3),
            0xa9800000: ("storepair",64,3), 0xa9c00000: ("loadpair",64,3),
            }.get(word & 0xffc00000)
    if pair:
        rt2 = (word >> 10) & 31
        if ((pair[0] == "storepair" and reg_ok(rd) and reg_ok(rt2)) or
                (pair[0] == "loadpair" and rd <= 30 and rt2 <= 30 and rd != rt2)):
            offset = (word >> 15) & 127
            if offset & 64:
                offset -= 128
            base=32 if rn==31 else rn
            offset*=pair[1]//8
            if pair[2]==0:
                return (pair[0],rd,base,offset,pair[1],rt2)
            if rn!=31 and rn in (rd,rt2):
                return None # constrained-unpredictable writeback overlap
            return ("pairwriteback",rd,base,offset,pair[1],rt2,pair[0],pair[2]==3)
    # Register-offset integer memory access: UXTW, LSL/UXTX, SXTW, SXTX.
    # No SIMD, writeback, or constrained-unpredictable encodings.
    reg_mem = {
        0x38200800: ("store",8,8), 0x38600800: ("load",8,8),
        0x78200800: ("store",16,16), 0x78600800: ("load",16,16),
        0xb8200800: ("store",32,32), 0xb8600800: ("load",32,32),
        0xf8200800: ("store",64,64), 0xf8600800: ("load",64,64),
        0x38a00800: ("loads",8,64), 0x38e00800: ("loads",8,32),
        0x78a00800: ("loads",16,64), 0x78e00800: ("loads",16,32),
        0xb8a00800: ("loads",32,64),
    }.get(word & 0xffe00c00)
    if reg_mem and reg_ok(rm) and reg_ok(rd):
        name, bits, dest = reg_mem
        option = (word >> 13) & 7
        if option in (2,3,6,7):
            shift = (bits//8).bit_length()-1 if word & (1<<12) else 0
            return ("indexed",rd,32 if rn==31 else rn,rm,dest,name,bits,option,shift)
    # ADD/SUB (extended register), including flag-setting aliases.
    # Rn=31 is SP; Rd=31 is SP unless setting flags (then ZR).
    ext_key = word & 0x7fe00000
    if ext_key in (0x0b200000,0x4b200000,0x2b200000,0x6b200000):
        flags = bool(word & (1<<29))
        option, shift = (word>>13)&7, (word>>10)&7
        if reg_ok(rm) and shift<=4:
            if width==64 or option not in (3,7):
                return ("extended",32 if rd==31 and not flags else rd,32 if rn==31 else rn,rm,width,"sub" if word & (1<<30) else "add",flags,option,shift)
    # Integer one-source bit operations (no pointer-authentication variants).
    one = {0x5ac00000:"rbit",0x5ac00400:"rev16",0x5ac00800:"rev32",
           0x5ac00c00:"rev64",0x5ac01000:"clz",0x5ac01400:"cls"}.get(word & 0x7ffffc00)
    if one and rd<=30 and reg_ok(rn) and (one!="rev64" or width==64):
        return ("unary",rd,rn,0,width,one)
    # SMADDL/SMSUBL/UMADDL/UMSUBL. Both multiplicands are W registers.
    long_key = word & 0xffe00000
    if long_key in (0x9b200000,0x9ba00000):
        ra = (word>>10)&31
        if rd<=30 and reg_ok(rn) and reg_ok(rm) and reg_ok(ra):
            return ("maddlong",rd,rn,rm,64,ra,bool(word&0x8000),long_key==0x9b200000)
    if word & 0xffe0fc00 in (0x9b407c00,0x9bc07c00) and rd<=30 and reg_ok(rn) and reg_ok(rm):
        return ("mulhigh",rd,rn,rm,64,(word & 0xffe0fc00)==0x9b407c00)
    # Conditional compare immediate/register, retaining explicit fallback flags.
    cc_key = word & 0x3fe00c10
    if cc_key in (0x3a400000,0x3a400800) and reg_ok(rn):
        cond = (word >> 12)&15
        immediate = bool(word & 0x800)
        if cond<15 and (immediate or reg_ok(rm)):
            return ("ccmp",0,rn,rm,width,"sub" if word & (1<<30) else "add",immediate,cond,word&15)
    if word == 0xd503201f:
        return ("nop",0,0,0,64)
    # BFM preserves unaffected destination bits (BFI/BFXIL aliases).
    if word & 0x7f800000 == 0x33000000 and rd <= 30 and reg_ok(rn):
        r, s = (word >> 16) & 63, (word >> 10) & 63
        if ((word >> 22) & 1) == (width == 64) and r < width and s < width:
            return ("insert", rd, rn, r, width, s)
    # EXTR (including ROR immediate alias). The immediate is not masked.
    if word & 0x7fa00000 == 0x13800000 and rd <= 30 and reg_ok(rn) and reg_ok(rm):
        if ((word >> 22) & 1) == (width == 64) and amount < width:
            return ("extract", rd, rn, rm, width, amount)
    # CBZ/CBNZ and TBZ/TBNZ: branches independent of NZCV.
    if word & 0x7e000000 == 0x34000000 and reg_ok(rd):
        delta = sign_value((word >> 5) & 0x7ffff, 19)
        return ("comparebranch", rd, 0, delta, width, bool(word & (1 << 24)))
    if word & 0x7e000000 == 0x36000000 and reg_ok(rd):
        delta = sign_value((word >> 5) & 0x3fff, 14)
        bit = ((word >> 31) << 5) | ((word >> 19) & 31)
        return ("testbranch", rd, 0, delta, width, bool(word & (1 << 24)), bit)
    if word & 0xff000010 == 0x54000000 and (word & 15) < 15:
        return ("flagbranch", 0, 0, sign_value((word >> 5) & 0x7ffff,19), 64, word & 15)
    if word & 0xfc000000 == 0x14000000:
        return ("branch", 0, 0, sign_value(word & 0x3ffffff,26), 64)
    if word & 0x9f000000 in (0x10000000,0x90000000):
        page=bool(word & (1<<31))
        imm=sign_value((((word>>5)&0x7ffff)<<2)|((word>>29)&3),21)
        return ("pcaddr",rd,0,imm*(4096 if page else 1),64,page)
    literal={0x18000000:(32,False,False),0x58000000:(64,False,False),
             0x98000000:(32,True,False),0x1c000000:(32,False,True),
             0x5c000000:(64,False,True),0x9c000000:(128,False,True)}
    literal_key=word&0xff000000
    if literal_key in literal:
        bits,signed,vector=literal[literal_key]
        return ("pcload",rd,0,4*sign_value((word>>5)&0x7ffff,19),bits,signed,vector)
    # Read-only MRS TPIDR_EL0. Index 33 is a fixture-only system-register
    # snapshot, separate from x0-x30, ZR and SP.
    if word & 0xffffffe0 == 0xd53bd040:
        return ("sysread", rd, 33, 0, 64)
    if word == RET:
        return ("return", 0, 0, 0, 64)
    return simd.decode(word)

BRANCHES = {"branch", "comparebranch", "testbranch", "flagbranch"}

EXECUTION_BUDGET = 512
# Up to 256 original instructions; retain the existing 512-step loop bound.
MAX_LEAF_EXTENT = 1024
CODE_BIAS = 0x40000000
PC_OPERATIONS = {"pcaddr","pcload"}

def has_pc_relative(ops):
    return any(op[0] in PC_OPERATIONS for op in ops)

def has_back_edge(ops):
    return any(op[0] in BRANCHES and op[3]<=0 for op in ops)

def decode_body(words):
    # Internal control flow only. Every reachable node in a cyclic graph
    # must have a structural route to RET. This is not a termination proof.
    if not words or words[-1] != RET:
        return None, "no_terminal_ret_x30"
    ops = [decode(w) for w in words]
    if any(op is None for op in ops):
        return None, "unsupported_instruction"
    for i, op in enumerate(ops):
        if op[0] in BRANCHES and not 0 <= i + op[3] < len(ops):
            return None, "external_branch"
    if has_back_edge(ops):
        edges={}
        reverse=collections.defaultdict(set)
        returns=set()
        for i,op in enumerate(ops):
            if op[0]=="return":
                edges[i]=set()
                returns.add(i)
            elif op[0]=="branch":edges[i]={i+op[3]}
            elif op[0] in BRANCHES:edges[i]={i+1,i+op[3]}
            else:edges[i]={i+1}
            for dst in edges[i]:reverse[dst].add(i)
        def reachable(starts,graph):
            seen=set(starts); pending=list(starts)
            while pending:
                for dst in graph.get(pending.pop(),()):
                    if dst not in seen:seen.add(dst);pending.append(dst)
            return seen
        if not reachable({0},edges)<=reachable(returns,reverse):
            return None,"no_structural_route_to_return"
    return ops, None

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
        if size < 4 or size > MAX_LEAF_EXTENT or size % 4 or va % 4:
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
        ops, reason = decode_body(words)
        if reason:
            reasons[reason] += 1
            continue
        results.append({"va": va, "size": size,
                        "aliases": sorted({name for _, name in aliases}),
                        "words": [f"{w:08x}" for w in words], "ops": ops})
    assert len(results) + sum(reasons.values()) == len(starts)
    return results, {"distinct_text_dynamic_starts": len(starts),
                     "lifted": len(results), "rejected": dict(reasons)}

def expr_reg(r):
    return "0ULL" if r == 31 else f"r.x[{r}]"

def emit_op(op,index=0):
    kind, rd, rn, imm, width, *extra = op
    if kind.startswith("v_"):return simd.emit(op)
    if kind=="sysread":return f"read_tpidr(r,{rd});"
    if kind=="clear_exclusive":return "m.clear_exclusive();"
    if kind=="pcaddr":
        if rd==31:return ";"
        origin=f"(r.code_base+{4*index}ULL)"
        if extra[0]:origin=f"({origin}&~4095ULL)"
        return f"r.x[{rd}]={origin}+{imm}ULL;"
    if kind=="pcload":
        address=f"(r.code_base+{4*index}ULL+{imm}ULL)"
        if extra[1]:return f"r.v[{rd}]=vload(m,{address},{width});"
        value=f"m.load({address},{width//8})"
        if extra[0]:value=f"sext({value},{width})"
        return f"(void){value};" if rd==31 else f"r.x[{rd}]={value};"
    src = expr_reg(rn)
    dst = f"r.x[{rd}]"
    mask = " & 0xffffffffULL" if width == 32 else ""
    if kind in ("writeback","pairwriteback"):
        if kind=="writeback":
            name,pre=extra
            rt2=None
        else:
            rt2,name,pre=extra
        address=f"{src}+{imm}ULL" if pre else src
        stmts=[f"const auto base={src};",f"const auto a={'base+'+str(imm)+'ULL' if pre else 'base'};"]
        if name in ("load","loadpair"):
            stmts.append(f"const auto first=m.load(a,{width//8}) & bitmask({width});")
            if rt2 is not None:stmts.append(f"const auto second=m.load(a+{width//8},{width//8}) & bitmask({width});")
            stmts.append(f"{dst}=first;")
            if rt2 is not None:stmts.append(f"r.x[{rt2}]=second;")
        else:
            stmts.append(f"m.write(a,{width//8},{expr_reg(rd)});")
            if rt2 is not None:stmts.append(f"m.write(a+{width//8},{width//8},{expr_reg(rt2)});")
        stmts.append(f"r.x[{rn}]=base+{imm}ULL;")
        return "{ "+" ".join(stmts)+" }"
    if kind == "indexed":
        name,bits,option,shift = extra
        address=f"({src}+extended({expr_reg(imm)},{option},{shift}))"
        if name=="store":
            return f"m.write({address},{bits//8},{expr_reg(rd)});"
        value=f"m.load({address},{bits//8})"
        if name=="loads":
            value=f"sext({value},{bits})"
        return f"(void){value};" if rd==31 else f"{dst} = ({value}) & bitmask({width});"
    if kind == "extended":
        name,flags,option,shift=extra
        value=f"extended({expr_reg(imm)},{option},{shift})"
        if flags:
            call=f"flagged(r.nzcv,{src},{value},{width},{int(name=='sub')})"
            return f"(void){call};" if rd==31 else f"{dst} = {call};"
        operator="-" if name=="sub" else "+"
        return f"{dst} = ({src} {operator} {value}) & bitmask({width});"
    if kind == "unary":
        return f"{dst} = unary({src},{width},{['rbit','rev16','rev32','rev64','clz','cls'].index(extra[0])});"
    if kind == "maddlong":
        ra,sub,sign=extra
        return f"{dst} = {expr_reg(ra)} {'-' if sub else '+'} extend32({src},{str(sign).lower()}) * extend32({expr_reg(imm)},{str(sign).lower()});"
    if kind == "mulhigh":
        return f"{dst} = mulhigh({src},{expr_reg(imm)},{str(extra[0]).lower()});"
    if kind == "ccmp":
        name,immediate,cond,flags=extra
        value=f"{imm}ULL" if immediate else expr_reg(imm)
        return f"if (condition(r.nzcv,{cond})) (void)flagged(r.nzcv,{src},{value},{width},{int(name=='sub')}); else r.nzcv={flags};"
    if kind == "nop":
        return ";"
    if kind == "store":
        return f"m.write({src} + {imm}ULL, {width // 8}, {expr_reg(rd)});"
    if kind == "exclusive_store":
        result=f"m.store_exclusive({src},{width // 8},{expr_reg(imm)})"
        return f"{dst} = {result};" if rd!=31 else f"(void){result};"
    if kind == "acquireload":
        load=f"m.load({src} + {imm}ULL,{extra[0] // 8})"
        if extra[1]:load=f"m.load_exclusive({src} + {imm}ULL,{extra[0] // 8})"
        return f"{dst} = ({load}) & bitmask({width});"
    if kind == "load":
        return f"{dst} = m.load({src} + {imm}ULL, {width // 8}) & bitmask({width});"
    if kind == "loads":
        bits = extra[0]
        return f"{dst} = sext(m.load({src} + {imm}ULL,{bits // 8}),{bits}) & bitmask({width});"
    if kind == "loadpair":
        return (f"{{ const auto a={src}+{imm}ULL; const auto first=m.load(a,{width // 8}) & bitmask({width}); "
                f"const auto second=m.load(a+{width // 8},{width // 8}) & bitmask({width}); "
                f"{dst}=first; r.x[{extra[0]}]=second; }}")
    if kind == "storepair":
        return (f"{{ const auto a={src}+{imm}ULL; m.write(a,{width // 8},{expr_reg(rd)}); "
                f"m.write(a+{width // 8},{width // 8},{expr_reg(extra[0])}); }}")
    if kind == "regop":
        name, sk, amount = extra
        value = f"shifted({expr_reg(imm)},{width},{sk},{amount})"
        if name in ("bic","orn","eon"):
            value = "~" + value
        operator = {"add":"+","sub":"-","and":"&","or":"|","xor":"^",
                    "bic":"&","orn":"|","eon":"^"}[name]
        return f"{dst} = ({src} {operator} ({value})) & bitmask({width});"
    if kind == "logicimm":
        operator = {"and":"&","or":"|","xor":"^"}[extra[0]]
        return f"{dst} = ({src} {operator} {imm}ULL) & bitmask({width});"
    if kind in ("flagreg", "flagimm"):
        mode = {"add":0, "sub":1, "and":2, "bic":3}[extra[0]]
        value = f"{imm}ULL" if kind == "flagimm" else f"shifted({expr_reg(imm)},{width},{extra[1]},{extra[2]})"
        call = f"flagged(r.nzcv,{src},{value},{width},{mode})"
        return f"(void){call};" if rd == 31 else f"{dst} = {call};"
    if kind == "select":
        call = f"select_value(r.nzcv,{src},{expr_reg(imm)},{width},{extra[0]},{extra[1]})"
        return f"(void){call};" if rd == 31 else f"{dst} = {call};"
    if kind == "insert":
        return f"{dst} = insert_bits({dst},{src},{width},{imm},{extra[0]});"
    if kind == "extract":
        return f"{dst} = extract_bits({src},{expr_reg(imm)},{width},{extra[0]});"
    if kind == "bitfield":
        s, signed = extra
        return f"{dst} = bitfield({src},{width},{imm},{s},{str(signed).lower()});"
    if kind == "madd":
        ra, sub = extra
        return f"{dst} = ({expr_reg(ra)} {'-' if sub else '+'} {src} * {expr_reg(imm)}) & bitmask({width});"
    if kind == "divide":
        return f"{dst} = divide({src},{expr_reg(imm)},{width},{str(extra[0]).lower()});"
    if kind == "varshift":
        return f"{dst} = shifted({src},{width},{extra[0]},static_cast<unsigned>({expr_reg(imm)} & {width - 1}));"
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

def emit_body(ops):
    cyclic=has_back_edge(ops)
    if cyclic:yield "    unsigned remaining = execution_budget;"
    targets = {i + op[3] for i, op in enumerate(ops) if op[0] in BRANCHES}
    for i, op in enumerate(ops):
        kind, rd, rn, delta, width, *extra = op
        if i in targets:
            yield f"L{i}:"
        if cyclic:yield "    if (!remaining) throw ExecutionBudgetExceeded{}; else --remaining;"
        if kind == "return":
            yield "    return;"
        elif kind == "branch":
            yield f"    goto L{i + delta};"
        elif kind == "flagbranch":
            yield f"    if (condition(r.nzcv,{extra[0]})) goto L{i + delta};"
        elif kind in ("comparebranch", "testbranch"):
            value = f"({expr_reg(rd)} & bitmask({width}))"
            if kind == "testbranch":
                value = f"({value} & (1ULL << {extra[1]}))"
            relation = "!=" if extra[0] else "=="
            yield f"    if ({value} {relation} 0) goto L{i + delta};"
        else:
            yield "    " + emit_op(op,i)

def shift_value(x, width, kind, amount):
    x &= (1 << width) - 1
    if kind == 0:
        return x << amount
    if kind == 1:
        return x >> amount
    if kind == 2:
        if x & (1 << (width - 1)):
            x -= 1 << width
        return x >> amount
    return (x >> amount) | (x << (width - amount))

def sign_value(x, bits):
    x &= (1 << bits) - 1
    return x - (1 << bits) if x & (1 << (bits - 1)) else x

def logic(name, x, y):
    if name in ("bic","orn","eon"):
        y = ~y
    if name == "add": return x + y
    if name == "sub": return x - y
    if name in ("and","bic"): return x & y
    if name in ("or","orn"): return x | y
    if name in ("xor","eon"): return x ^ y
    raise AssertionError(name)

def condition(flags, cond):
    n, z, c, v = (bool(flags & bit) for bit in (8,4,2,1))
    take = (z, c, n, v, c and not z, n == v, n == v and not z, True)[cond >> 1]
    return not take if (cond & 1) and cond != 15 else take

def flagged(a, b, width, mode):
    mask = (1 << width)-1
    sign = 1 << (width-1)
    a, b = a & mask, b & mask
    result = logic(mode,a,b) & mask
    carry = overflow = False
    if mode == "add":
        carry = a + b > mask
        overflow = bool((~(a ^ b) & (a ^ result)) & sign)
    elif mode == "sub":
        carry = a >= b
        overflow = bool(((a ^ b) & (a ^ result)) & sign)
    flags = (8 if result & sign else 0) | (4 if result == 0 else 0) | (2 if carry else 0) | int(overflow)
    return result, flags

def extended(value, option, shift):
    bits = 8 << (option&3)
    v = sign_value(value,bits) if option&4 else value&((1<<bits)-1)
    return (v << shift)&MASK

def unary(value,width,op):
    x = value&((1<<width)-1)
    if op=="rbit":
        return int(f"{x:0{width}b}"[::-1],2)
    if op in ("rev16","rev32","rev64"):
        n=int(op[3:])//8
        data=x.to_bytes(width//8,"little")
        return int.from_bytes(b"".join(data[i:i+n][::-1] for i in range(0,len(data),n)),"little")
    if op=="cls":
        if x & (1<<(width-1)):x ^= (1<<width)-1
        return width-x.bit_length()-1
    return width-x.bit_length()

class ExecutionBudgetExceeded(Exception):
    def __init__(self,state):
        super().__init__("bounded instruction budget exhausted")
        self.state=state

def simulate(ops, seed, initial=None, nzcv=0, trace=None, vectors=None, code_base=0):
    r = list(initial) if initial is not None else [
        (seed * 0x9e3779b97f4a7c15 + i * 0x100000007) & MASK for i in range(34)]
    if len(r)==18: # historical decoder unit fixtures
        r += [0]*16
        r[32]=0x70000000
    elif len(r)==33: # older callers without the explicit TPIDR_EL0 fixture state
        r.append(0)
    if initial is None:
        r[31]=0
        r[32]=0x70000000
    assert len(r)==34 and r[31]==0
    vector_regs=list(vectors) if vectors is not None else simd.seed_vectors(seed)
    assert len(vector_regs)==32 and all(0<=x<=simd.VMASK for x in vector_regs)
    mem = {}
    def reg(i):
        return 0 if i == 31 else r[i]
    reservation=None
    pc = 0
    remaining=EXECUTION_BUDGET if has_back_edge(ops) else len(ops)
    def state():
        h=14695981039346656037
        for a,b in sorted(mem.items()):
            h=((h^a)*1099511628211)&MASK
            h=((h^b)*1099511628211)&MASK
        return r,h,len(mem),nzcv,vector_regs
    while pc < len(ops):
        if not remaining:raise ExecutionBudgetExceeded(state())
        remaining-=1
        i = pc
        op = ops[pc]
        if trace is not None:
            trace.append(pc)
        pc += 1
        kind, rd, rn, imm, width, *extra = op
        if kind == "return":
            break
        if kind == "branch":
            pc = i + imm
            continue
        if kind == "flagbranch":
            if condition(nzcv, extra[0]):
                pc = i + imm
            continue
        if kind in ("comparebranch", "testbranch"):
            value = reg(rd) & ((1 << width) - 1)
            if kind == "testbranch":
                value &= 1 << extra[1]
            if bool(value) == extra[0]:
                pc = i + imm
            continue
        x = reg(rn)
        address = (x + (0 if kind=="exclusive_store" else imm)) & MASK
        def store_value(a, bits, value):
            nonlocal reservation
            size=bits//8
            if reservation is not None:
                granule=reservation[0]&~15
                if a<granule+16 and a+size>granule:reservation=None
            for j in range(size):
                mem[(a + j) & MASK] = (value >> (8 * j)) & 255
        def load_value(a, bits):
            v = 0
            for j in range(bits // 8):
                addr = (a + j) & MASK
                v |= mem.get(addr, (addr ^ (addr >> 8) ^ 0x5a) & 255) << (8 * j)
            return v
        if kind=="pcaddr":
            origin=(code_base+4*i)&MASK
            if extra[0]:origin&=~4095
            if rd!=31:r[rd]=(origin+imm)&MASK
            continue
        if kind=="pcload":
            value=load_value((code_base+4*i+imm)&MASK,width)
            if extra[1]:vector_regs[rd]=value
            elif rd!=31:r[rd]=(sign_value(value,width)&MASK) if extra[0] else value
            continue
        if kind=="sysread":
            if rd!=31:r[rd]=r[33]
            continue
        if kind=="clear_exclusive":
            reservation=None
            continue
        if kind.startswith("v_"):
            simd.execute(op,r,vector_regs,load_value,store_value,extended)
            continue
        if kind in ("writeback","pairwriteback"):
            if kind=="writeback":
                name,pre=extra
                rt2=None
            else:
                rt2,name,pre=extra
            a=address if pre else x
            if name in ("load","loadpair"):
                first=load_value(a,width)
                second=load_value(a+width//8,width) if rt2 is not None else None
                r[rd]=first
                if rt2 is not None:r[rt2]=second
            else:
                store_value(a,width,reg(rd))
                if rt2 is not None:store_value(a+width//8,width,reg(rt2))
            r[rn]=address
            continue
        if kind=="nop":
            continue
        if kind=="indexed":
            name,bits,option,shift=extra
            address=(x+extended(reg(imm),option,shift))&MASK
            if name=="store":
                store_value(address,bits,reg(rd))
                continue
            v=load_value(address,bits)
            if name=="loads":v=sign_value(v,bits)
            if rd!=31:r[rd]=v&((1<<width)-1)
            continue
        if kind=="ccmp":
            name,immediate,cond,flags=extra
            if condition(nzcv,cond):
                _,nzcv=flagged(x,imm if immediate else reg(imm),width,name)
            else:nzcv=flags
            continue
        if kind in ("store","storepair"):
            store_value(address,width,reg(rd))
            if kind == "storepair":
                store_value(address+width//8,width,reg(extra[0]))
            continue
        if kind == "loadpair":
            a, b = load_value(address,width), load_value(address+width//8,width)
            r[rd], r[extra[0]] = a, b
            continue
        if kind == "acquireload":
            v = load_value(address,extra[0])
            if extra[1]:reservation=(address,extra[0]//8)
        elif kind == "exclusive_store":
            success=reservation==(address,width//8)
            reservation=None
            if success:store_value(address,width,reg(imm))
            v=0 if success else 1
        elif kind == "load":
            v = load_value(address,width)
        elif kind == "loads":
            v = sign_value(load_value(address,extra[0]),extra[0])
        elif kind == "regop":
            name, sk, amount = extra
            v = logic(name,x,shift_value(reg(imm),width,sk,amount))
        elif kind == "logicimm":
            v = logic(extra[0],x,imm)
        elif kind in ("flagreg", "flagimm"):
            b = imm if kind == "flagimm" else shift_value(reg(imm),width,extra[1],extra[2])
            v, nzcv = flagged(x,b,width,extra[0])
        elif kind == "select":
            cond, mode = extra
            b = reg(imm)
            v = x if condition(nzcv,cond) else (b, b+1, ~b, -b)[mode]
        elif kind == "insert":
            s = extra[0]
            if imm <= s:
                mask = (1 << (s-imm+1))-1
                bits = (x >> imm) & mask
            else:
                mask = ((1 << (s+1))-1) << (width-imm)
                bits = (x << (width-imm)) & mask
            v = (reg(rd) & ~mask) | bits
        elif kind == "extract":
            shift = extra[0]
            v = ((x << width) | (reg(imm) & ((1 << width)-1))) >> shift
        elif kind == "bitfield":
            s, signed = extra
            if imm <= s:
                bits = s-imm+1
                v = (x >> imm) & ((1 << bits)-1)
            else:
                bits = width-imm+s+1
                v = (x & ((1 << (s+1))-1)) << (width-imm)
            if signed:
                v = sign_value(v,bits)
        elif kind=="extended":
            name,flags,option,shift=extra
            b=extended(reg(imm),option,shift)
            if flags:v,nzcv=flagged(x,b,width,name)
            else:v=logic(name,x,b)
        elif kind=="unary":v=unary(x,width,extra[0])
        elif kind=="maddlong":
            ra,sub,signed=extra
            a,b=(sign_value(x,32),sign_value(reg(imm),32)) if signed else (x&0xffffffff,reg(imm)&0xffffffff)
            v=reg(ra)+(-1 if sub else 1)*a*b
        elif kind=="mulhigh":
            a,b=(sign_value(x,64),sign_value(reg(imm),64)) if extra[0] else (x,reg(imm))
            v=(a*b)>>64
        elif kind == "madd":
            ra, sub = extra
            v = reg(ra) + (-1 if sub else 1)*x*reg(imm)
        elif kind == "divide":
            a, b = x & ((1 << width)-1), reg(imm) & ((1 << width)-1)
            if extra[0]:
                a, b = sign_value(a,width), sign_value(b,width)
            v = 0 if b == 0 else (abs(a)//abs(b)) * (-1 if (a<0)!=(b<0) else 1)
        elif kind == "varshift":
            v = shift_value(x,width,extra[0],reg(imm)&(width-1))
        elif kind == "const": v = imm
        elif kind == "move": v = x
        elif kind == "add": v = x + imm
        elif kind == "sub": v = x - imm
        elif kind == "keep": v = (x & ~(65535 << extra[0])) | imm
        else: raise AssertionError(op)
        if rd != 31:
            r[rd] = v & ((1 << (32 if kind=="exclusive_store" else width)) - 1)
    return state()

HEADER = """#pragma once
#include <array>
#include <cstdint>
#include <map>
namespace gt403::leaf {
using V128=std::array<std::uint64_t,2>;
struct Registers { std::array<std::uint64_t,34> x{}; std::uint32_t nzcv{}; std::array<V128,32> v{}; std::uint64_t code_base{}; };
inline void read_tpidr(Registers& r,unsigned rd) { if(rd!=31) r.x[rd]=r.x[33]; }
struct Memory {
    bool exclusive_valid{};
    std::uint64_t exclusive_address{};
    unsigned exclusive_bytes{};
    virtual ~Memory() = default;
    virtual std::uint64_t load(std::uint64_t address, unsigned bytes) = 0;
    virtual void store(std::uint64_t address, unsigned bytes, std::uint64_t value) = 0;
    std::uint64_t load_exclusive(std::uint64_t address,unsigned bytes) {
        const auto value=load(address,bytes);
        exclusive_address=address;exclusive_bytes=bytes;exclusive_valid=true;
        return value;
    }
    std::uint32_t store_exclusive(std::uint64_t address,unsigned bytes,std::uint64_t value) {
        const bool success=exclusive_valid&&exclusive_address==address&&exclusive_bytes==bytes;
        exclusive_valid=false;
        if(success)store(address,bytes,value);
        return success?0U:1U;
    }
    void clear_exclusive() { exclusive_valid=false; }
    void write(std::uint64_t address,unsigned bytes,std::uint64_t value) {
        if(exclusive_valid) {
            const auto first=exclusive_address&~15ULL;
            if(address<first+16&&address+bytes>first)exclusive_valid=false;
        }
        store(address,bytes,value);
    }
};
inline std::uint64_t bitmask(unsigned width) {
    return width==64 ? ~0ULL : (1ULL<<width)-1;
}
inline std::uint64_t sext(std::uint64_t x,unsigned bits) {
    x &= bitmask(bits);
    const auto sign=1ULL<<(bits-1);
    return (x^sign)-sign;
}
inline std::uint64_t shifted(std::uint64_t x,unsigned width,unsigned kind,unsigned amount) {
    x &= bitmask(width);
    if(!amount) return x;
    if(kind==0) return (x<<amount)&bitmask(width);
    if(kind==1) return x>>amount;
    if(kind==2) {
        const auto high=(x & (1ULL<<(width-1))) ? (bitmask(width)^bitmask(width-amount)) : 0ULL;
        return (x>>amount)|high;
    }
    return ((x>>amount)|(x<<(width-amount)))&bitmask(width);
}
inline std::uint64_t bitfield(std::uint64_t x,unsigned width,unsigned r,unsigned s,bool sign) {
    unsigned bits;
    std::uint64_t v;
    if(r<=s) { bits=s-r+1; v=(x>>r)&bitmask(bits); }
    else { bits=width-r+s+1; v=(x&bitmask(s+1))<<(width-r); }
    return (sign?sext(v,bits):v)&bitmask(width);
}
inline bool condition(std::uint32_t flags,unsigned cond) {
    const bool n=flags&8, z=flags&4, c=flags&2, v=flags&1;
    const bool base[]={z,c,n,v,c&&!z,n==v,n==v&&!z,true};
    return ((cond&1) && cond!=15) ? !base[cond>>1] : base[cond>>1];
}
inline std::uint64_t flagged(std::uint32_t& flags,std::uint64_t a,std::uint64_t b,unsigned width,unsigned mode) {
    const std::uint64_t mask=bitmask(width), sign=1ULL<<(width-1);
    a&=mask; b&=mask;
    const auto result=(mode==0?a+b:mode==1?a-b:mode==2?a&b:a&~b)&mask;
    bool carry=false, overflow=false;
    if(mode==0) { carry=result<a; overflow=(~(a^b)&(a^result)&sign)!=0; }
    else if(mode==1) { carry=a>=b; overflow=((a^b)&(a^result)&sign)!=0; }
    flags=(result&sign?8U:0U)|(result==0?4U:0U)|(carry?2U:0U)|(overflow?1U:0U);
    return result;
}
inline std::uint64_t select_value(std::uint32_t flags,std::uint64_t a,std::uint64_t b,unsigned width,unsigned cond,unsigned mode) {
    return (condition(flags,cond)?a:mode==0?b:mode==1?b+1:mode==2?~b:0ULL-b)&bitmask(width);
}
inline std::uint64_t extended(std::uint64_t x,unsigned option,unsigned shift) {
    const unsigned bits=8U<<(option&3);
    return ((option&4)?sext(x,bits):(x&bitmask(bits)))<<shift;
}
inline std::uint64_t extend32(std::uint64_t x,bool sign) {
    return sign?sext(x,32):(x&0xffffffffULL);
}
inline std::uint64_t unary(std::uint64_t x,unsigned width,unsigned mode) {
    x&=bitmask(width);
    if(mode==0) {
        std::uint64_t out=0;
        for(unsigned i=0;i<width;++i)out=(out<<1)|((x>>i)&1);
        return out;
    }
    if(mode<=3) {
        const unsigned n=1U<<mode;
        std::uint64_t out=0;
        for(unsigned i=0;i<width/8;++i) {
            const unsigned j=i/n*n+n-1-i%n;
            out|=((x>>(8*i))&255ULL)<<(8*j);
        }
        return out;
    }
    if(mode==5 && (x&(1ULL<<(width-1)))) x^=bitmask(width);
    unsigned count=0;
    for(unsigned i=width;i && !(x&(1ULL<<(i-1)));--i)++count;
    return mode==5?count-1:count;
}
inline std::uint64_t mulhigh(std::uint64_t a,std::uint64_t b,bool sign) {
    // Portable 32-bit partial products; no implementation-defined signed shifts.
    const std::uint64_t lo=0xffffffffULL;
    const auto a0=a&lo,a1=a>>32,b0=b&lo,b1=b>>32;
    const auto p=a0*b0, q=a1*b0+(p>>32);
    const auto t=a0*b1+(q&lo);
    auto high=a1*b1+(q>>32)+(t>>32);
    if(sign && (a>>63))high-=b;
    if(sign && (b>>63))high-=a;
    return high;
}
inline std::uint64_t insert_bits(std::uint64_t dst,std::uint64_t src,unsigned width,unsigned r,unsigned s) {
    std::uint64_t mask, bits;
    if(r<=s) { mask=bitmask(s-r+1); bits=(src>>r)&mask; }
    else { mask=bitmask(s+1)<<(width-r); bits=(src<<(width-r))&mask; }
    return ((dst&~mask)|bits)&bitmask(width);
}
inline std::uint64_t extract_bits(std::uint64_t hi,std::uint64_t lo,unsigned width,unsigned shift) {
    lo&=bitmask(width);
    if(!shift) return lo;
    return ((hi<<(width-shift))|(lo>>shift))&bitmask(width);
}
inline std::uint64_t divide(std::uint64_t a,std::uint64_t b,unsigned width,bool sign) {
    const std::uint64_t mask=bitmask(width), high=1ULL<<(width-1);
    a&=mask; b&=mask;
    if(!b) return 0;
    if(!sign) return a/b;
    const bool na=(a&high)!=0, nb=(b&high)!=0;
    if(na) a=(0ULL-a)&mask;
    if(nb) b=(0ULL-b)&mask;
    auto q=a/b;
    return (na!=nb?0ULL-q:q)&mask;
}
""" + simd.CPP + """
inline constexpr unsigned execution_budget=512;
struct ExecutionBudgetExceeded {};
using Function = void(*)(Registers&,Memory&);
struct Fixture {
    std::uint64_t va;
    Function function;
    std::uint64_t seed;
    std::array<std::uint64_t,34> expected;
    std::uint64_t write_digest;
    unsigned written_bytes;
    std::uint32_t expected_nzcv;
    bool expected_budget_exhaustion;
    std::uint64_t expected_vector_digest;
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
    Registers system_state; system_state.x[33]=0x60000000ULL;
    read_tpidr(system_state,8);
    if(system_state.x[8]!=0x60000000ULL)return 1;
    system_state.x[8]=0x1234ULL; read_tpidr(system_state,31);
    if(system_state.x[8]!=0x1234ULL)return 1;
    unsigned passed=0;
    for(const auto& f:fixtures) {
        Registers r;
        for(unsigned i=0;i<r.x.size();++i)
            r.x[i]=f.seed*0x9e3779b97f4a7c15ULL+i*0x100000007ULL;
        r.x[31]=0; r.x[32]=0x70000000ULL;
        r.nzcv=static_cast<std::uint32_t>(f.seed&15);
        seed_vectors(r,f.seed);
        r.code_base=0x40000000ULL+f.va;
        TestMemory m;
        bool exhausted=false;
        try { f.function(r,m); }
        catch(const ExecutionBudgetExceeded&) { exhausted=true; }
        if(exhausted!=f.expected_budget_exhaustion || r.x!=f.expected || r.nzcv!=f.expected_nzcv || digest_vectors(r)!=f.expected_vector_digest || m.digest()!=f.write_digest || m.data.size()!=f.written_bytes) {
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
    report["cyclic_models"]=sum(has_back_edge(row["ops"]) for row in rows)
    report["simd_models"]=sum(any(op[0].startswith("v_") for op in row["ops"]) for row in rows)
    report["pc_relative_models"]=sum(has_pc_relative(row["ops"]) for row in rows)
    report["execution_budget"]=EXECUTION_BUDGET
    report["max_extent_bytes"]=MAX_LEAF_EXTENT
    report["roots_over_256_bytes"]=sum(row["size"]>256 for row in rows)
    report["generated_budget_exhaustions"]=0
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
            cpp.extend(emit_body(row["ops"]))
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
                exhausted=False
                try:
                    expected, digest, count, nzcv, vectors = simulate(row["ops"], seed, nzcv=seed&15,code_base=CODE_BIAS+va)
                except ExecutionBudgetExceeded as e:
                    expected,digest,count,nzcv,vectors=e.state
                    exhausted=True
                    report["generated_budget_exhaustions"]+=1
                regs = ",".join(str(v)+"ULL" for v in expected)
                f.write(f"    {{0x{va:x}ULL,fn_{va:08x},{seed}ULL,{{{regs}}},{digest}ULL,{count},{nzcv},{str(exhausted).lower()},{simd.digest_vectors(vectors)}ULL}},\n")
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
    simd.self_test()
    assert decode(0x10000040)==("pcaddr",0,0,8,64,False)
    assert decode(0x10ffffe1)==("pcaddr",1,0,-4,64,False)
    assert decode(0xb0000002)==("pcaddr",2,0,4096,64,True)
    assert decode(0x98000065)==("pcload",5,0,12,32,True,False)
    assert decode(0x9c000088)==("pcload",8,0,16,128,False,True)
    ops,reason=decode_body([0x10000040,0xb0000002,RET])
    assert reason is None
    result=simulate(ops,0,code_base=0x1234ffc)
    assert result[0][0]==0x1235004 and result[0][2]==0x1236000
    # Mixed integer/SIMD execution must retain independent vector state.
    mixed,reason=decode_body([0x91000400,0x9e670000,0x9e660001,RET])
    assert reason is None
    result=simulate(mixed,0,[41]+[0]*17)
    assert result[0][1]==42 and result[4][0]==42
    assert decode(0x320003e0) == ("const",0,0,1,32)
    assert decode(0x2a1f03e0) == ("move",0,31,0,32)
    assert decode(0xf9401000) == ("load",0,0,32,64)
    assert decode(0xf9000401) == ("store",1,0,8,64)
    assert decode(0xf9400408) == ("load",8,0,8,64)
    assert decode(0x9101e100) == ("add",0,8,120,64)
    assert decode(RET)[0] == "return"
    assert decode(0xd53bd048) == ("sysread",8,33,0,64)  # MRS x8,TPIDR_EL0
    assert decode(0xd51bd048) is None  # MSR TPIDR_EL0 remains unsupported
    assert decode(0xc85ffd00) == ("acquireload",0,8,0,64,64,True)
    assert decode(0x885f7d09) == ("acquireload",9,8,0,32,32,True)
    assert decode(0xc85f7d09) == ("acquireload",9,8,0,64,64,True)
    assert decode(0x78c04f2b) == ("loads",11,25,4,32,16)
    assert decode(0x78c2ae68) == ("loads",8,19,42,32,16)
    assert decode(0x08dffc00) == ("acquireload",0,0,0,32,8,False)
    assert decode(0xc8007c00) is None  # constrained-unpredictable status/base overlap
    assert decode(0xc809fd1f) == ("exclusive_store",9,8,31,64)
    assert decode(0x880bfd0a) == ("exclusive_store",11,8,10,32)
    assert decode(0xd5033f5f) == ("clear_exclusive",0,0,0,64)
    assert emit_op(decode(0x880bfd0a)) == "r.x[11] = m.store_exclusive(r.x[8],4,r.x[10]);"
    initial=[0]*34;initial[8]=0x1000;initial[10]=0x12345678
    success=simulate([decode(0x885ffd09),decode(0x880bfd0a),decode(RET)],0,initial)
    assert success[0][11]==0 and success[2]>0
    failed=simulate([decode(0x885ffd09),decode(0xb900010a),decode(0x880bfd0a),decode(RET)],0,initial)
    assert failed[0][11]==1
    assert decode(0xd53bd05f) == ("sysread",31,33,0,64)
    tls=[0]*34;tls[33]=0x60000000
    assert simulate([decode(0xd53bd048)],0,tls)[0][8]==0x60000000
    assert emit_op(decode(0xd53bd048)) == "read_tpidr(r,8);"
    assert decode_body([0x14000000,RET])[0] is None
    assert decode_body([0x14000002,RET])[0] is None
    assert decode_body([0x17ffffff,RET])[0] is None
    ops, reason = decode_body([0x34000040,0x52800020,RET])
    assert reason is None
    assert simulate(ops,0,[0]*18)[0][0] == 0
    assert simulate(ops,0,[2]+[0]*17)[0][0] == 1
    assert "goto L2" in "\n".join(emit_body(ops))
    assert decode(0xb3607d00) == ("insert",0,8,32,64,31)
    init = [0x1122334455667788]+[0]*7+[0xaabbccdd]+[0]*9
    assert simulate([decode(0xb3607d00)],0,init)[0][0] == 0xaabbccdd55667788
    assert decode(0x93c22020) == ("extract",0,1,2,64,8)
    assert simulate([decode(0x93c22020)],0,[0,0x11,0x2233]+[0]*15)[0][0] == 0x1100000000000022
    assert decode(0x910003e0) == ("add",0,32,0,64) # ADD x0,SP,#0
    assert decode(0xaa0103e0) == ("move",0,1,0,64)
    assert decode(0xd2800020) == ("const",0,0,1,64)
    assert decode(0x12800000) == ("const",0,0,0xffffffff,32)
    assert decode(0x8b010000) == ("regop",0,0,1,64,"add",0,0)
    assert decode(0x4b010000) == ("regop",0,0,1,32,"sub",0,0)
    assert decode(0x9b017c00) == ("madd",0,0,1,64,31,False)
    assert decode(0x9ac10800) == ("divide",0,0,1,64,False)
    assert decode(0xa9400400) == ("loadpair",0,0,0,64,1)
    assert decode(0xf85f8000) == ("load",0,0,-8,64)
    assert decode(0x7100041f) == ("flagimm",31,0,1,32,"sub")
    assert decode(0xeb01001f) == ("flagreg",31,0,1,64,"sub",0,0)
    assert decode(0xea01001f) == ("flagreg",31,0,1,64,"and",0,0)
    assert decode(0x9a820020) == ("select",0,1,2,64,0,0)
    assert decode(0x1a9f17e0) == ("select",0,31,31,32,1,1)
    assert decode(0x54000040) == ("flagbranch",0,0,2,64,0)
    assert flagged(0x7fffffff,1,32,"add") == (0x80000000,9)
    assert flagged(0xffffffff,1,32,"add") == (0,6)
    assert flagged(0,1,64,"sub") == (MASK,8)
    assert flagged(1,1,64,"sub") == (0,6)
    assert flagged(1,1,32,"bic") == (0,4)
    ops, reason = decode_body([0x7100041f,0x1a9f17e0,RET])
    assert reason is None
    assert simulate(ops,0,[1]+[0]*17)[0][0] == 1
    assert simulate(ops,0,[2]+[0]*17)[0][0] == 0
    trace=[]
    ops, reason = decode_body([0x7100041f,0x54000040,0x52800040,RET])
    assert reason is None
    assert simulate(ops,0,[1]+[0]*17,trace=trace)[0][0] == 1 and trace==[0,1,3]
    assert simulate(ops,0,[2]+[0]*17)[0][0] == 2
    assert decode(0xf8617800)==("indexed",0,0,1,64,"load",64,3,3)
    assert decode(0xb8215800)==("indexed",0,0,1,32,"store",32,2,2)
    assert decode(0x8b21c800)==("extended",0,0,1,64,"add",False,6,2)
    assert decode(0xdac01000)==("unary",0,0,0,64,"clz")
    assert decode(0x9b217c00)==("maddlong",0,0,1,64,31,False,True)
    assert decode(0x9bc17c00)==("mulhigh",0,0,1,64,False)
    assert decode(0xfa410003)==("ccmp",0,0,1,64,"sub",False,0,3)
    assert extended(0xffffffff,6,2)==MASK-3
    assert unary(0x11223344,32,"rev16")==0x22114433
    assert unary(0xffffffff,32,"cls")==31
    assert simulate([decode(0x9bc17c00)],0,[MASK,MASK]+[0]*16)[0][0]==MASK-1
    assert decode(0xd10083ff)==("sub",32,32,32,64)
    assert decode(0xa9bf7bfd)==("pairwriteback",29,32,-16,64,30,"storepair",True)
    assert decode(0xa8c17bfd)==("pairwriteback",29,32,16,64,30,"loadpair",False)
    assert decode(0xf81f0fe0)==("writeback",0,32,-16,64,"store",True)
    assert decode(0xf84107e1)==("writeback",1,32,16,64,"load",False)
    ops,reason=decode_body([0xa9bf7bfd,0x910003fd,0xa8c17bfd,RET])
    assert reason is None
    init=list(range(31))+[0,0x70000000,0]
    final,_,written,_,_=simulate(ops,0,init)
    assert final==init and written==16
    ops,reason=decode_body([0xf81f0fe0,0xf84107e1,RET])
    assert reason is None
    final,_,written,_,_=simulate(ops,0,init)
    assert final[1]==init[0] and final[32]==init[32] and written==8
    # subs w0,w0,#1; b.ne back; ret
    ops,reason=decode_body([0x71000400,0x54ffffe1,RET])
    assert reason is None and has_back_edge(ops)
    trace=[]
    assert simulate(ops,0,[3]+[0]*17,trace=trace)[0][0]==0
    assert trace==[0,1,0,1,0,1,2]
    trace=[]
    try:simulate(ops,0,[10000]+[0]*17,trace=trace)
    except ExecutionBudgetExceeded as e:
        assert len(trace)==EXECUTION_BUDGET and e.state[0][0]==10000-EXECUTION_BUDGET//2
    else:raise AssertionError("loop budget not enforced")
    assert decode_body([0x14000000,RET])[0] is None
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
