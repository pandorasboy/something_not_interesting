#!/usr/bin/env python3
"""Replay signed/unsigned CL_Vec2 integer in-place normalize bodies."""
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
CATALOG_ARTIFACT=16383744445
CATALOG_RUN=48509167061
CODE=0x10000
A=0x200100
SP=0x70000800
STACK=SP-32
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

SIGNED_VALUES=(-2048,-1024,-100,-12,-5,-3,-1,0,1,2,3,4,5,12,100,2048)
UNSIGNED_VALUES=(0,1,2,3,4,5,12,100,256,512,1024,2048,16,32,64,128)

TARGETS={
 0x00a03818:dict(name="CL_Vec2<unsigned int>::normalize()",kind="u32",size=104,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x29402668,0x1b087d08,
         0x1b092128,0x1e230100,0x1e22c001,0x1e61c020,0x1e602000,0x54000067,
         0x4ea11c20,0x97fe6de5,0x1e6c1001,0x1e612800,0x1e710008,0x340000a8,
         0x29402a69,0x1ac80929,0x1ac80948,0x29002269,0xa9417bfd,0xaa1303e0,
         0xf84207f3,0xd65f03c0),branch=11,tail=14,zero_tail=22),
 0x00a03f3c:dict(name="CL_Vec2<int>::normalize()",kind="i32",size=104,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x29402668,0x1b087d08,
         0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,0x54000067,
         0x4ea11c20,0x97fe6c1c,0x1e6c1001,0x1e612800,0x1e700008,0x340000a8,
         0x29402a69,0x1ac80d29,0x1ac80d48,0x29002269,0xa9417bfd,0xaa1303e0,
         0xf84207f3,0xd65f03c0),branch=11,tail=14,zero_tail=22)
}

def pair_for(target,seed):
    values=UNSIGNED_VALUES if target["kind"]=="u32" else SIGNED_VALUES
    return (values[(seed*3+2)%len(values)],values[(seed*5+7)%len(values)])

def bits32(value):
    return int(value)&0xffffffff

def expected_normalize(target,x,y):
    total=x*x+y*y
    if total<0 or total>0x7fffffff or total>(1<<24):
        raise AssertionError("integer normalize fixture outside bounded square/sum domain")
    single=struct.unpack("<f",struct.pack("<f",float(total)))[0]
    divisor=math.floor(math.sqrt(float(single))+0.5)
    if divisor==0:return (x,y),0
    if target["kind"]=="u32":
        return (x//divisor,y//divisor),divisor
    return (int(x/divisor),int(y/divisor)),divisor

def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    x,y=pair_for(target,seed)
    expected,divisor=expected_normalize(target,x,y)
    data=bits32(x).to_bytes(4,"little")+bits32(y).to_bytes(4,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(SP&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+8,GUARD);u.mem_write(A,data)
    u.mem_write(STACK-16,GUARD);u.mem_write(STACK,bytes([0x5a])*32);u.mem_write(STACK+32,GUARD)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28;initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv);u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    regions={"a":(A,8),"stack":(STACK,32)}
    reads={name:set() for name in regions};writes={name:set() for name in regions}
    trace=[];bad=[]
    def access(uc,kind,address,size,value,_):
        for name,(base,length) in regions.items():
            if base<=address and address+size<=base+length:
                target_set=writes[name] if kind==UC_MEM_WRITE else reads[name]
                target_set.update(range(address-base,address-base+size));return
        bad.append(("write" if kind==UC_MEM_WRITE else "read",address,size));uc.emu_stop()
    def step(uc,address,size,_):
        if size!=4 or address<CODE or address>=CODE+len(code) or (address-CODE)%4:
            bad.append(("pc",address,size));uc.emu_stop();return
        trace.append((address-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(target["words"]))
    if divisor==0:
        expected_trace=list(range(12))+list(range(14,18))+list(range(22,26))
        expected_input_writes=set()
    else:
        expected_trace=list(range(12))+list(range(14,26))
        expected_input_writes=set(range(8))
    expected_stack_access=set(range(8))|set(range(16,32))
    if bad or trace!=expected_trace:
        raise AssertionError(f"integer normalize trace mismatch {target['kind']}/{seed}: {bad} {trace} != {expected_trace}")
    if reads!={"a":set(range(8)),"stack":expected_stack_access}:
        raise AssertionError(f"integer normalize memory reads mismatch: {reads}")
    if writes!={"a":expected_input_writes,"stack":expected_stack_access}:
        raise AssertionError(f"integer normalize memory writes mismatch: {writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+8,16)!=GUARD:
        raise AssertionError("integer normalize input guard changed")
    if u.mem_read(STACK-16,16)!=GUARD or u.mem_read(STACK+32,16)!=GUARD:
        raise AssertionError("integer normalize stack guard changed")
    output=u.mem_read(A,8)
    expected_bytes=bits32(expected[0]).to_bytes(4,"little")+bits32(expected[1]).to_bytes(4,"little")
    if output!=expected_bytes:raise AssertionError("integer normalize output bytes mismatch")
    if u.reg_read(ac.UC_ARM64_REG_X0)!=A:raise AssertionError("integer normalize return pointer mismatch")
    if divisor==0:
        expected_x8=0;expected_x9=bits32(y);expected_x10=initial[10]
    else:
        expected_x8=bits32(expected[1]);expected_x9=bits32(expected[0]);expected_x10=bits32(y)
    if u.reg_read(ac.UC_ARM64_REG_X8)!=expected_x8 or u.reg_read(ac.UC_ARM64_REG_X9)!=expected_x9 or u.reg_read(ac.UC_ARM64_REG_X10)!=expected_x10:
        raise AssertionError("integer normalize working register mismatch")
    for i,reg in enumerate(gpr_ids):
        if i in (8,9,10):continue
        if u.reg_read(reg)!=initial[i]:raise AssertionError(f"unexpected X{i} write in integer normalize")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=0x60000000:
        raise AssertionError("integer normalize SP/NZCV mismatch")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("integer normalize return/FPCR mismatch")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported integer normalize FPSR flags: {fpsr:x}")
    return dict(input=(bits32(x),bits32(y)),expected=(bits32(expected[0]),bits32(expected[1])),
        initial_fpsr=initial_fpsr,expected_fpsr=fpsr&IXC)

def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-59 catalog provenance mismatch")
    with (catalog/"next-evidence-batch.tsv").open(newline="") as stream:
        candidates={int(r["elf_va"],16):r for r in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    evidence=[]
    with (out/"vector-integer-normalize-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\tkind\tseed\ta0\ta1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None or row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"run-59 catalog candidate mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"run-59 candidate extent/model mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]} or not any(name for _,name in aliases):
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code)
                fields=(f"{va:08x}",target["kind"],str(seed),f"{result['input'][0]:08x}",
                    f"{result['input'][1]:08x}",f"{result['expected'][0]:08x}",f"{result['expected'][1]:08x}",
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}","0")
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],kind=target["kind"],
                input_width=32,output_width=32,extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; integer lanes; wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; signed/unsigned integer division",
                fpsr_compiled_comparison="not_claimed_for_integer_normalize",
                machine_lift="not_claimed",semantic_model=f"VectorIntegerNormalizeModel::normalize_{target['kind']}"))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):
            stream.write(f"{va:08x}\tVectorIntegerNormalizeModel::normalize_{target['kind']}\n")
    with (out/"vector-integer-normalize-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=16383744445,catalog_run_id=48509167061,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="signed and unsigned 32-bit CL_Vec2 in-place normalize",
        exclusions=["32-bit square/sum overflow","sum values above 2^24","NaN/infinity/subnormal floating intermediates",
                    "native sqrt PLT fallback","non-default FPCR modes","original class layout and ABI"])
    (out/"vector-integer-normalize-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
