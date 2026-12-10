#!/usr/bin/env python3
"""Replay float/double const-source CL_Vec2 normalize bodies."""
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
CATALOG_ARTIFACT=16387550089
CATALOG_RUN=48510110886
CODE=0x10000
A=0x200100
OUT=0x220100
SP=0x70000800
STACK=SP-48
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16
PAIRS=((0.0,0.0),(-0.0,0.0),(3.0,4.0),(-3.0,4.0),(1.25,-2.5),
       (0.5,0.75),(-7.5,-2.5),(2.0,1.0),(-1.0,3.0),(5.0,-12.0),
       (0.0,2.0),(-4.0,-3.0),(10.0,0.0),(0.0,-5.0),(8.0,15.0),(-8.0,15.0))

TARGETS={
 0x00a04650:dict(name="CL_Vec2<float>::normalize(CL_Vec2<float> const&)",width=32,size=116,
  words=(0x6dbd23e9,0xf9000bf3,0xa9027bfd,0x910083fd,0xaa0803f3,0x29402408,
         0x1e270108,0x1e270129,0x1e280900,0x1e290921,0x1e212801,0x1e21c020,
         0x1e202000,0x29002668,0x54000146,0x1e202008,0x54000080,0x1e201901,
         0x1e201920,0x2d000261,0xa9427bfd,0xf9400bf3,0x6cc323e9,0xd65f03c0,
         0x4ea11c20,0x97fe33fb,0x1e202008,0x54fffec1,0x17fffff8),branch=14,zero_branch=16,zero_tail=20),
 0x00a04cd0:dict(name="CL_Vec2<double>::normalize(CL_Vec2<double> const&)",width=64,size=116,
  words=(0x6dbd23e9,0xf9000bf3,0xa9027bfd,0x910083fd,0xaa0803f3,0xa9402408,
         0x9e670108,0x9e670129,0x1e680900,0x1e690921,0x1e612801,0x1e61c020,
         0x1e602000,0xa9002668,0x54000146,0x1e602008,0x54000080,0x1e601901,
         0x1e601920,0x6d000261,0xa9427bfd,0xf9400bf3,0x6cc323e9,0xd65f03c0,
         0x4ea11c20,0x97fe68ab,0x1e602008,0x54fffec1,0x17fffff8),branch=14,zero_branch=16,zero_tail=20)
}

def bits(value,width):
    return struct.unpack("<I" if width==32 else "<Q",
        struct.pack("<f" if width==32 else "<d",value))[0]
def unpack(word,width):
    return struct.unpack("<f" if width==32 else "<d",word.to_bytes(width//8,"little"))[0]
def f32(value):
    return struct.unpack("<f",struct.pack("<f",float(value)))[0]
def expected_normalize(target,a0,a1):
    width=target["width"];x=unpack(a0,width);y=unpack(a1,width)
    if width==32:
        xx=f32(x*x);yy=f32(y*y);total=f32(xx+yy);length=f32(math.sqrt(total))
        if length==0.0:return a0,a1,True
        return bits(f32(x/length),width),bits(f32(y/length),width),False
    total=x*x+y*y;length=math.sqrt(total)
    if length==0.0:return a0,a1,True
    return bits(x/length,width),bits(y/length,width),False

def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    width=target["width"];nbytes=width//8
    a0=bits(PAIRS[seed][0],width);a1=bits(PAIRS[seed][1],width)
    expected0,expected1,is_zero=expected_normalize(target,a0,a1)
    data=a0.to_bytes(nbytes,"little")+a1.to_bytes(nbytes,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(OUT&-4096,4096);u.mem_map(SP&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+len(data),GUARD);u.mem_write(A,data)
    u.mem_write(OUT-16,GUARD);u.mem_write(OUT,bytes([0x5a])*len(data));u.mem_write(OUT+len(data),GUARD)
    u.mem_write(STACK-16,GUARD);u.mem_write(STACK,bytes([0x6b])*48);u.mem_write(STACK+48,GUARD)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A;initial[8]=OUT;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    initial_nzcv=(seed%16)<<28;initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,initial_nzcv);u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    regions={"a":(A,len(data)),"out":(OUT,len(data)),"stack":(STACK,48)}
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
    if is_zero:
        expected_trace=list(range(17))+list(range(20,24));expected_nzcv=0x60000000
        expected_out_reads=set()
    else:
        expected_trace=list(range(24));expected_nzcv=0x20000000
        expected_out_reads=set(range(len(data)))
    stack_access=set(range(16))|set(range(16,24))|set(range(32,48))
    stack_access=set(range(48))
    if bad or trace!=expected_trace:raise AssertionError(f"normalize-copy trace mismatch {width}/{seed}: {bad} {trace} != {expected_trace}")
    if reads!={"a":set(range(len(data))),"out":expected_out_reads,"stack":stack_access}:
        raise AssertionError(f"normalize-copy memory reads mismatch: {reads}")
    if writes!={"a":set(),"out":set(range(len(data))),"stack":stack_access}:
        raise AssertionError(f"normalize-copy memory writes mismatch: {writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+len(data),16)!=GUARD:
        raise AssertionError("normalize-copy input guard changed")
    if u.mem_read(OUT-16,16)!=GUARD or u.mem_read(OUT+len(data),16)!=GUARD:
        raise AssertionError("normalize-copy output guard changed")
    if u.mem_read(STACK-16,16)!=GUARD or u.mem_read(STACK+48,16)!=GUARD:
        raise AssertionError("normalize-copy stack guard changed")
    expected_bytes=expected0.to_bytes(nbytes,"little")+expected1.to_bytes(nbytes,"little")
    if u.mem_read(OUT,len(data))!=expected_bytes:raise AssertionError("normalize-copy output bytes mismatch")
    for i,reg in enumerate(gpr_ids):
        if i in (8,9):continue
        if u.reg_read(reg)!=initial[i]:raise AssertionError(f"unexpected X{i} write in normalize-copy")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=expected_nzcv:
        raise AssertionError("normalize-copy SP/NZCV mismatch")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("normalize-copy return/FPCR mismatch")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported normalize-copy FPSR flags: {fpsr:x}")
    return dict(a=(a0,a1),expected=(expected0,expected1),initial_fpsr=initial_fpsr,expected_fpsr=fpsr&IXC)

def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-61 catalog provenance mismatch")
    with (catalog/"next-evidence-batch.tsv").open(newline="") as stream:
        candidates={int(r["elf_va"],16):r for r in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    evidence=[]
    with (out/"vector-normalize-copy-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\twidth\tseed\ta0\ta1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None or row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"run-61 normalize-copy candidate mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"run-61 normalize-copy candidate extent/model mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]} or not any(name for _,name in aliases):
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code);fmt="08x" if target["width"]==32 else "016x"
                fields=(f"{va:08x}",str(target["width"]),str(seed),format(result["a"][0],fmt),
                    format(result["a"][1],fmt),format(result["expected"][0],fmt),format(result["expected"][1],fmt),
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}","0")
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],
                input_width=target["width"],output_width=target["width"],extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; finite normal/signed-zero input, squared intermediates, magnitude and normalized output; FPSR.IXC only",
                fpsr_compiled_comparison="not_claimed_for_normalize",
                machine_lift="not_claimed",semantic_model="VectorNormalizeCopyModel::normalize"))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va in sorted(TARGETS):
            stream.write(f"{va:08x}\tVectorNormalizeCopyModel::normalize\n")
    with (out/"vector-normalize-copy-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="float and double const-source CL_Vec2 normalize overloads",
        exclusions=["NaN sqrt/sqrtf PLT fallback","infinities","subnormal inputs/intermediates/outputs",
                    "overflow/underflow","non-default FPCR modes","original hidden-result ABI and class layout"])
    (out/"vector-normalize-copy-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
