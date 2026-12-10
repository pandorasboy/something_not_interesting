#!/usr/bin/env python3
"""Replay six exact CL_Vec2 integer length bodies under AArch64 emulation."""
import argparse
import csv
import hashlib
import json
import math
import pathlib
import struct
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift

SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG_ARTIFACT=16383900691
CATALOG_RUN=48505306152
CODE=0x10000
A=0x200100
SP=0x70000800
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

TARGETS={
 0x00a03aec:dict(name="CL_Vec2<unsigned int>::length() const",kind="u32",width=32,size=68,
  words=(0x29402408,0x1b087d08,0x1b092128,0x1e230100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6d32,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e710000,0xd65f03c0),branch=7,tail=13),
 0x00a0421c:dict(name="CL_Vec2<int>::length() const",kind="i32",width=32,size=68,
  words=(0x29402408,0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6b66,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=7,tail=13),
 0x00a01954:dict(name="CL_Vec2<unsigned char>::length() const",kind="u8",width=8,size=72,
  words=(0x39400008,0x39400409,0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe7597,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=8,tail=14),
 0x00a021b0:dict(name="CL_Vec2<char>::length() const",kind="u8",width=8,size=72,
  words=(0x39400008,0x39400409,0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe7380,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=8,tail=14),
 0x00a02a28:dict(name="CL_Vec2<unsigned short>::length() const",kind="u16",width=16,size=72,
  words=(0x79400008,0x79400409,0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe7162,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=8,tail=14),
 0x00a032e0:dict(name="CL_Vec2<short>::length() const",kind="i16",width=16,size=72,
  words=(0x79c00008,0x79c00409,0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6f34,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=8,tail=14),
}

SIGNED_VALUES=(-2048,-1024,-100,-12,-5,-3,-1,0,1,2,3,4,5,12,100,2048)
UNSIGNED32_VALUES=(0,1,2,3,4,5,12,100,256,512,1024,2048,16,32,64,128)
UNSIGNED16_VALUES=(0,1,2,3,4,5,12,100,256,512,1024,2048,16,32,64,128)
UNSIGNED8_VALUES=(0,1,2,3,4,5,12,100,128,200,250,255,16,32,64,127)

def lane_bits(value,width):
    return int(value)&((1<<width)-1)

def pair_for(target,seed):
    kind=target["kind"]
    if kind in ("i32","i16"):values=SIGNED_VALUES
    elif kind=="u32":values=UNSIGNED32_VALUES
    elif kind=="u16":values=UNSIGNED16_VALUES
    else:values=UNSIGNED8_VALUES
    return (lane_bits(values[(seed*3+2)%len(values)],target["width"]),
            lane_bits(values[(seed*5+7)%len(values)],target["width"]))

def signed_value(word,width):
    sign=1<<(width-1)
    return word-(1<<width) if word&sign else word

def expected_length(target,a0,a1):
    kind=target["kind"];width=target["width"]
    x=signed_value(a0,width) if kind in ("i32","i16") else a0
    y=signed_value(a1,width) if kind in ("i32","i16") else a1
    total=x*x+y*y
    if total<0 or total>0x7fffffff or total>(1<<24):
        raise AssertionError("integer length fixture outside bounded 32-bit/exact-float domain")
    single=struct.unpack("<f",struct.pack("<f",float(total)))[0]
    result=math.floor(math.sqrt(float(single))+0.5)
    if result>0x7fffffff:raise AssertionError("integer length result outside int32")
    return total,result

def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    width=target["width"];nbytes=width//8
    a0,a1=pair_for(target,seed)
    total,expected=expected_length(target,a0,a1)
    data=a0.to_bytes(nbytes,"little")+a1.to_bytes(nbytes,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+len(data),GUARD);u.mem_write(A,data)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28
    initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    reads=set();writes=set();trace=[];bad=[]
    def access(uc,kind,address,size,value,_):
        if A<=address and address+size<=A+len(data):
            target_set=writes if kind==UC_MEM_WRITE else reads
            target_set.update(range(address-A,address-A+size));return
        bad.append(("write" if kind==UC_MEM_WRITE else "read",address,size));uc.emu_stop()
    def step(uc,address,size,_):
        if size!=4 or address<CODE or address>=CODE+len(code) or (address-CODE)%4:
            bad.append(("pc",address,size));uc.emu_stop();return
        trace.append((address-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(target["words"]))
    expected_trace=list(range(target["branch"]+1))+list(range(target["tail"],len(target["words"])))
    if bad or trace!=expected_trace:
        raise AssertionError(f"integer length trace mismatch {target['kind']}/{seed}: {bad} {trace} != {expected_trace}")
    if reads!=set(range(len(data))) or writes:
        raise AssertionError(f"integer length memory access mismatch {target['kind']}/{seed}: {reads}/{writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+len(data),16)!=GUARD:
        raise AssertionError("integer length guard bytes changed")
    result=u.reg_read(ac.UC_ARM64_REG_X0)
    if result!=expected:raise AssertionError(f"integer length output mismatch {target['kind']}/{seed}: {result} != {expected}")
    if u.reg_read(ac.UC_ARM64_REG_X8)!=total:
        raise AssertionError("integer length W8 square sum mismatch")
    y=signed_value(a1,width) if target["kind"] in ("i32","i16") else a1
    if u.reg_read(ac.UC_ARM64_REG_X9)!=(y&0xffffffff):
        raise AssertionError("integer length W9 lane load mismatch")
    for i,reg in enumerate(gpr_ids):
        if i in (0,8,9):continue
        if u.reg_read(reg)!=initial[i]:
            raise AssertionError(f"unexpected X{i} write in integer length")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=0x60000000:
        raise AssertionError("integer length SP/NZCV mismatch")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("integer length return/FPCR mismatch")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported integer length FPSR flags: {fpsr:x}")
    return dict(a=(a0,a1),expected=expected,total=total,
        initial_fpsr=initial_fpsr,expected_fpsr=fpsr&IXC)

def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-54 catalog provenance mismatch")
    with (catalog/"next-evidence-batch.tsv").open(newline="") as stream:
        candidates={int(r["elf_va"],16):r for r in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    evidence=[]
    with (out/"vector-integer-length-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\tkind\tseed\ta0\ta1\texpected\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None or row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"run-54 catalog candidate mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"run-54 candidate extent/model mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]} or not any(name for _,name in aliases):
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:
                raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code)
                width=target["width"];fmt={8:"02x",16:"04x",32:"08x"}[width]
                fields=(f"{va:08x}",target["kind"],str(seed),format(result["a"][0],fmt),
                    format(result["a"][1],fmt),f"{result['expected']:08x}",
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}","0")
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],
                kind=target["kind"],input_width=width,extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; integer lanes; 32-bit wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; FPSR.IXC only",
                fpsr_compiled_comparison="not_claimed_for_integer_conversion",
                machine_lift="not_claimed",semantic_model=f"VectorIntegerGeometryModel::length_{target['kind']}"))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):
            stream.write(f"{va:08x}\tVectorIntegerGeometryModel::length_{target['kind']}\n")
    with (out/"vector-integer-length-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="six CL_Vec2 integer/byte/short length overloads",
        exclusions=["32-bit integer overflow cases","sum values above 2^24 (binary32 rounding)",
                    "NaN/infinity/subnormal floating intermediates","native sqrt PLT fallback",
                    "non-default FPCR modes","original class layout and ABI"])
    (out/"vector-integer-length-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
