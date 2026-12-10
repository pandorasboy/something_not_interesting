#!/usr/bin/env python3
"""Recover a bounded CL_Vec2 FP arithmetic batch from exact native bodies.

This is a named semantic replay, not a general leaf instruction lift. It
extracts exact symbol extents from the authorized ELF, checks the pinned
catalog candidates and instruction words, executes the original AArch64
bodies under Unicorn, and emits fixtures for compiled C++ comparison.
Only default FPCR, finite normal values/signed zero, and cumulative FPSR.IXC
are admitted. Return-register ABI and the unused high half of scalar D0 are
not claimed.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
sys.path.insert(0,str(ROOT/"calls"))
import lift
import fp_lift

SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG_ARTIFACT=16367318513
CODE=0x10000
A=0x200100
B=0x210100
OUT=0x220100
SP=0x70000800
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

# Exact exported extents and words pinned from the run-50 catalog's original
# disassembly. Addresses are ELF virtual addresses, not Ghidra addresses.
TARGETS={
    0x00a04dac:dict(name="CL_Vec2<double>::dot(CL_Vec2<double> const&, CL_Vec2<double> const&)",
        size=24,operation="dot",width=64,
        words=(0x6d400400,0x6d400c22,0x1e620800,0x1e630821,0x1e612800,0xd65f03c0),
        model="VectorArithmeticModel::dot"),
    0x00a05014:dict(name="CL_Vec2<double>::dot(CL_Vec2<double> const&) const",
        size=24,operation="dot",width=64,
        words=(0x6d400400,0x6d400c22,0x1e620800,0x1e630821,0x1e612800,0xd65f03c0),
        model="VectorArithmeticModel::dot"),
    0x00a0521c:dict(name="CL_Vec2<double>::operator*(CL_Vec2<double> const&) const",
        size=24,operation="multiply",width=64,
        words=(0x6d400420,0x6d400c02,0x1e620800,0x1e630821,0x6d000500,0xd65f03c0),
        model="VectorArithmeticModel::componentwise_multiply"),
    0x00a04b10:dict(name="CL_Vec2<float>::operator*=(CL_Vec2<float> const&)",
        size=32,operation="multiply_assign",width=32,
        words=(0xbd400020,0x2d400801,0x1e210800,0xbd000000,
               0xbd400420,0x1e220800,0xbd000400,0xd65f03c0),
        model="VectorArithmeticModel::multiply_assign"),
    0x00a051ec:dict(name="CL_Vec2<double>::operator*=(CL_Vec2<double> const&)",
        size=32,operation="multiply_assign",width=64,
        words=(0xfd400020,0x6d400801,0x1e610800,0xfd000000,
               0xfd400420,0x1e620800,0xfd000400,0xd65f03c0),
        model="VectorArithmeticModel::multiply_assign"),
}

VALUES32=(0x00000000,0x80000000,0x3f000000,0xbf800000,0x3fc00000,
          0x41200000,0x3dcccccd,0xc1200000,0x40000000,0x3f99999a,
          0x40400000,0xc0400000,0x3eaaaaab,0x41700000,0xbf19999a,0x3f400000)
VALUES64=(0x0000000000000000,0x8000000000000000,0x3fe0000000000000,
          0xbff4000000000000,0x3ff8000000000000,0xc024000000000000,
          0x3fb999999999999a,0xc024000000000000,0x4000000000000000,
          0x3ff999999999999a,0x4008000000000000,0xc008000000000000,
          0x3fd5555555555555,0x403e000000000000,0xbfd3333333333333,
          0x3fe8000000000000)


def read_tsv(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream,delimiter="\t"))


def ordinary(bits,width):
    frac=23 if width==32 else 52
    expbits=8 if width==32 else 11
    exponent=(bits>>frac)&((1<<expbits)-1)
    fraction=bits&((1<<frac)-1)
    return exponent not in (0,(1<<expbits)-1) or (exponent==0 and fraction==0)


def value_pair(width,seed):
    values=VALUES32 if width==32 else VALUES64
    # Deterministic mixed exact/inexact products, signed zeros and cancellation.
    a=(values[(seed*3+2)%len(values)],values[(seed*5+7)%len(values)])
    b=(values[(seed*7+4)%len(values)],values[(seed*11+9)%len(values)])
    return a,b


def check_fp_decoder(target):
    width=target["width"]
    expected={"mul":"mul","add":"add"}
    decoded=[]
    for word in target["words"]:
        op=fp_lift.decode(word)
        if word&0x1f000000==0x1e000000:
            if op is None or op[0]!="fp_bin" or op[4]!=width:
                raise ValueError(f"scalar FP decode mismatch for {word:08x}")
            if op[5] not in expected:
                raise ValueError(f"unexpected scalar FP operation {word:08x}: {op}")
            decoded.append(op[5])
    if target["operation"]=="dot" and decoded!=["mul","mul","add"]:
        raise ValueError(f"dot FP instruction sequence changed: {decoded}")
    if target["operation"] in ("multiply","multiply_assign") and decoded!=["mul","mul"]:
        raise ValueError(f"componentwise FP instruction sequence changed: {decoded}")


def native_case(row,target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac

    width=target["width"]
    nbytes=width//8
    vector_bytes=2*nbytes
    a,b=value_pair(width,seed)
    if not all(ordinary(x,width) for x in (*a,*b)):
        raise AssertionError("test input outside ordinary FP domain")
    pack=lambda pair:b"".join(int(x).to_bytes(nbytes,"little") for x in pair)

    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    for base in (A&-4096,B&-4096,OUT&-4096):u.mem_map(base,4096)
    for base in (A,B,OUT):
        u.mem_write(base-16,GUARD)
        u.mem_write(base+vector_bytes,GUARD)
    u.mem_write(A,pack(a));u.mem_write(B,pack(b));u.mem_write(OUT,bytes([0x5a])*vector_bytes)

    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A
    initial[1]=B
    if target["operation"]=="multiply":initial[8]=OUT
    initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28
    initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)

    regions={"a":(A,vector_bytes),"b":(B,vector_bytes),"out":(OUT,vector_bytes)}
    reads={name:set() for name in regions}
    writes={name:set() for name in regions}
    trace=[];bad=[]
    def access(uc,kind,address,size,value,_):
        for name,(base,length) in regions.items():
            if base<=address and address+size<=base+length:
                target_set=writes[name] if kind==UC_MEM_WRITE else reads[name]
                target_set.update(range(address-base,address-base+size))
                return
        bad.append(("write" if kind==UC_MEM_WRITE else "read",address,size))
        uc.emu_stop()
    def step(uc,address,size,_):
        if size!=4 or address<CODE or address>=CODE+len(code) or (address-CODE)%4:
            bad.append(("pc",address,size));uc.emu_stop();return
        trace.append((address-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(target["words"]))

    full=set(range(vector_bytes))
    expected_reads={"a":full,"b":full,"out":set()}
    expected_writes={"a":full if target["operation"]=="multiply_assign" else set(),
                     "b":set(),"out":full if target["operation"]=="multiply" else set()}
    if bad or trace!=list(range(len(target["words"]))) or reads!=expected_reads or writes!=expected_writes:
        raise AssertionError(f"native access/trace mismatch {row['elf_va']}/{seed}: bad={bad} reads={reads} writes={writes} trace={trace}")
    if any(u.mem_read(base-16,16)!=GUARD or u.mem_read(base+vector_bytes,16)!=GUARD for base,_ in regions.values()):
        raise AssertionError("native arithmetic changed a guard region")

    for reg,value in zip(gpr_ids,initial):
        if u.reg_read(reg)!=value:raise AssertionError(f"unexpected GPR write {row['elf_va']}/{seed}")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=nzcv:
        raise AssertionError("unexpected SP/NZCV change")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code):
        raise AssertionError("native body did not return at exact extent")
    if u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("native body changed FPCR")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported native FPSR flags: {fpsr:x}")
    expected_fpsr=fpsr&IXC

    if target["operation"]=="dot":
        q0=u.reg_read(ac.UC_ARM64_REG_Q0)
        expected0=q0&((1<<width)-1)
        expected1=0
    elif target["operation"]=="multiply":
        result=u.mem_read(OUT,vector_bytes)
        expected0=int.from_bytes(result[:nbytes],"little")
        expected1=int.from_bytes(result[nbytes:],"little")
    else:
        result=u.mem_read(A,vector_bytes)
        expected0=int.from_bytes(result[:nbytes],"little")
        expected1=int.from_bytes(result[nbytes:],"little")
    if not ordinary(expected0,width) or (target["operation"]!="dot" and not ordinary(expected1,width)):
        raise AssertionError(f"native output outside ordinary FP domain {row['elf_va']}/{seed}")
    return dict(a=a,b=b,expected=(expected0,expected1),initial_fpsr=initial_fpsr,
                expected_fpsr=expected_fpsr,reads=reads,writes=writes)


def self_test():
    for va,target in TARGETS.items():
        if len(target["words"])*4!=target["size"]:raise AssertionError(f"extent mismatch {va:x}")
        check_fp_decoder(target)
    assert fp_lift.decode(0x1e620800)[0:6]==("fp_bin",0,0,2,64,"mul")
    assert fp_lift.decode(0x1e612800)[0:6]==("fp_bin",0,0,1,64,"add")
    assert fp_lift.decode(0x1e210800)[0:6]==("fp_bin",0,0,1,32,"mul")
    assert fp_lift.decode(0x1e220800)[0:6]==("fp_bin",0,0,2,32,"mul")


def generate(elf_path,catalog,out):
    self_test()
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:
        raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA:
        raise ValueError("catalog ELF provenance mismatch")
    if int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("unexpected catalog inventory population")
    if (catalog/"next-evidence-batch.tsv").is_file():
        candidates=read_tsv(catalog/"next-evidence-batch.tsv")
    else:raise ValueError("missing pinned next-evidence-batch.tsv")
    by_va={int(row["elf_va"],16):row for row in candidates}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    fixture_path=out/"vector-arithmetic-fixtures.tsv"
    evidence=[];native_cases=0
    with fixture_path.open("w") as fixtures:
        fixtures.write("elf_va\toperation\twidth\tseed\ta0\ta1\tb0\tb1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\n")
        for va,target in sorted(TARGETS.items()):
            row=by_va.get(va)
            if row is None:raise ValueError(f"target missing from exact catalog next batch: {va:08x}")
            if row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"catalog symbol evidence mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"catalog extent/model status mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]}:
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            if not any(name for _,name in aliases):raise ValueError("missing exact dynamic symbol name")
            offset=text[4]+va-text[3]
            code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:
                raise ValueError(f"original instruction words changed at {va:08x}: {[f'{w:08x}' for w in words]}")
            check_fp_decoder(target)
            for seed in range(16):
                result=native_case(row,target,seed,code)
                width=target["width"]
                fmt=("08x" if width==32 else "016x")
                fields=(f"{va:08x}",target["operation"],str(width),str(seed),
                    format(result["a"][0],fmt),format(result["a"][1],fmt),
                    format(result["b"][0],fmt),format(result["b"][1],fmt),
                    format(result["expected"][0],fmt),format(result["expected"][1],fmt),
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}")
                fixtures.write("\t".join(fields)+"\n")
                native_cases+=1
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],
                operation=target["operation"],width=target["width"],extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; finite normal/signed-zero inputs and outputs; FPSR.IXC only",
                machine_lift="not_claimed",semantic_model=target["model"]))

    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):stream.write(f"{va:08x}\t{target['model']}\n")
    with (out/"vector-arithmetic-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,
        candidate_functions=len(evidence),native_cases=native_cases,
        functions=evidence,classification="candidate_until_compiled_semantic_replay_pass",
        machine_lift_coverage_credit=0,abi_claim=False,
        semantic_scope="CL_Vec2 dot, componentwise multiply and multiply-assign; ordinary FP domain")
    (out/"vector-arithmetic-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
