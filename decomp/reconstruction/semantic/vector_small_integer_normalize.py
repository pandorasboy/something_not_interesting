#!/usr/bin/env python3
"""Replay char/byte/short CL_Vec2 in-place normalize bodies."""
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
SP=0x70000800
STACK=SP-32
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

SIGNED16=(-2048,-1024,-100,-12,-5,-3,-1,0,1,2,3,4,5,12,100,2048)
UNSIGNED16=(0,1,2,3,4,5,12,100,256,512,1024,2048,16,32,64,128)
UNSIGNED8=(0,1,2,3,4,5,12,100,128,200,250,255,16,32,64,127)

TARGETS={
 0x00a0163c:dict(name="CL_Vec2<unsigned char>::normalize()",kind="u8",width=8,size=116,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x39400268,0x39400669,
         0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,
         0x54000067,0x4ea11c20,0x97fe765b,0x1e6c1001,0x1e612800,0x1e700008,
         0x340000e8,0x39400269,0x3940066a,0x1ac80929,0x1ac80948,0x39000269,
         0x39000668,0xa9417bfd,0xaa1303e0,0xf84207f3,0xd65f03c0),branch=12,tail=15,zero_tail=25),
 0x00a01e98:dict(name="CL_Vec2<char>::normalize()",kind="u8",width=8,size=116,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x39400268,0x39400669,
         0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,
         0x54000067,0x4ea11c20,0x97fe7444,0x1e6c1001,0x1e612800,0x1e700008,
         0x340000e8,0x39400269,0x3940066a,0x1ac80929,0x1ac80948,0x39000269,
         0x39000668,0xa9417bfd,0xaa1303e0,0xf84207f3,0xd65f03c0),branch=12,tail=15,zero_tail=25),
 0x00a026f4:dict(name="CL_Vec2<unsigned short>::normalize()",kind="u16",width=16,size=116,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x79400268,0x79400669,
         0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,
         0x54000067,0x4ea11c20,0x97fe722d,0x1e6c1001,0x1e612800,0x1e700008,
         0x340000e8,0x79400269,0x7940066a,0x1ac80929,0x1ac80948,0x79000269,
         0x79000668,0xa9417bfd,0xaa1303e0,0xf84207f3,0xd65f03c0),branch=12,tail=15,zero_tail=25),
 0x00a02f7c:dict(name="CL_Vec2<short>::normalize()",kind="i16",width=16,size=116,
  words=(0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0x79c00268,0x79c00669,
         0x1b087d08,0x1b092128,0x1e220100,0x1e22c001,0x1e61c020,0x1e602000,
         0x54000067,0x4ea11c20,0x97fe700b,0x1e6c1001,0x1e612800,0x1e700008,
         0x340000e8,0x79c00269,0x1ac80d29,0x79000269,0x79c00669,0x1ac80d28,
         0x79000668,0xa9417bfd,0xaa1303e0,0xf84207f3,0xd65f03c0),branch=12,tail=15,zero_tail=25)
}

def pair_for(target,seed):
    kind=target["kind"]
    values=SIGNED16 if kind=="i16" else UNSIGNED16 if kind=="u16" else UNSIGNED8
    return values[(seed*3+2)%len(values)],values[(seed*5+7)%len(values)]

def lane_bits(value,width):
    return int(value)&((1<<width)-1)

def signed_value(word,width):
    sign=1<<(width-1)
    return word-(1<<width) if word&sign else word

def expected_normalize(target,x,y):
    if target["kind"]=="i16":
        sx,sy=x,y
    else:
        sx,sy=x,y
    total=sx*sx+sy*sy
    if total<0 or total>0x7fffffff or total>(1<<24):
        raise AssertionError("small integer normalize fixture outside bounded square/sum domain")
    single=struct.unpack("<f",struct.pack("<f",float(total)))[0]
    divisor=math.floor(math.sqrt(float(single))+0.5)
    if divisor==0:return (x,y),0
    if target["kind"]=="i16":
        return (int(x/divisor),int(y/divisor)),divisor
    return (x//divisor,y//divisor),divisor

def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    x,y=pair_for(target,seed);width=target["width"];nbytes=width//8
    expected,divisor=expected_normalize(target,x,y)
    data=lane_bits(x,width).to_bytes(nbytes,"little")+lane_bits(y,width).to_bytes(nbytes,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(SP&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+len(data),GUARD);u.mem_write(A,data)
    u.mem_write(STACK-16,GUARD);u.mem_write(STACK,bytes([0x5a])*32);u.mem_write(STACK+32,GUARD)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28;initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv);u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    regions={"a":(A,len(data)),"stack":(STACK,32)}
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
        expected_trace=list(range(13))+list(range(15,19))+list(range(25,29))
        expected_input_writes=set()
    else:
        expected_trace=list(range(13))+list(range(15,29))
        expected_input_writes=set(range(len(data)))
    stack_access=set(range(8))|set(range(16,32))
    if bad or trace!=expected_trace:raise AssertionError(f"small normalize trace mismatch {target['kind']}/{seed}: {bad} {trace} != {expected_trace}")
    if reads!={"a":set(range(len(data))),"stack":stack_access}:raise AssertionError(f"small normalize reads mismatch: {reads}")
    if writes!={"a":expected_input_writes,"stack":stack_access}:raise AssertionError(f"small normalize writes mismatch: {writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+len(data),16)!=GUARD:raise AssertionError("small normalize input guard changed")
    if u.mem_read(STACK-16,16)!=GUARD or u.mem_read(STACK+32,16)!=GUARD:raise AssertionError("small normalize stack guard changed")
    output=u.mem_read(A,len(data))
    expected_bytes=lane_bits(expected[0],width).to_bytes(nbytes,"little")+lane_bits(expected[1],width).to_bytes(nbytes,"little")
    if output!=expected_bytes:raise AssertionError("small normalize output mismatch")
    if u.reg_read(ac.UC_ARM64_REG_X0)!=A:raise AssertionError("small normalize return pointer mismatch")
    for i,reg in enumerate(gpr_ids):
        if i in (8,9,10):continue
        if u.reg_read(reg)!=initial[i]:raise AssertionError(f"unexpected X{i} write in small normalize")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=0x60000000:
        raise AssertionError("small normalize SP/NZCV mismatch")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("small normalize return/FPCR mismatch")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported small normalize FPSR flags: {fpsr:x}")
    return dict(input=(lane_bits(x,width),lane_bits(y,width)),
        expected=(lane_bits(expected[0],width),lane_bits(expected[1],width)),
        initial_fpsr=initial_fpsr,expected_fpsr=fpsr&IXC)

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
    with (out/"vector-small-integer-normalize-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\tkind\twidth\tseed\ta0\ta1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None or row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"run-61 candidate mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"run-61 candidate extent/model mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]} or not any(name for _,name in aliases):
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code);fmt={8:"02x",16:"04x"}[target["width"]]
                fields=(f"{va:08x}",target["kind"],str(target["width"]),str(seed),
                    format(result["input"][0],fmt),format(result["input"][1],fmt),
                    format(result["expected"][0],fmt),format(result["expected"][1],fmt),
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}","0")
                fixtures.write("\t".join(fields)+"\n")
            model=f"VectorSmallIntegerNormalizeModel::normalize_{target['kind']}"
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],kind=target["kind"],
                input_width=target["width"],output_width=target["width"],extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; byte/short integer lanes; wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; signed/unsigned integer division",
                fpsr_compiled_comparison="not_claimed_for_integer_normalize",
                machine_lift="not_claimed",semantic_model=model))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):
            stream.write(f"{va:08x}\tVectorSmallIntegerNormalizeModel::normalize_{target['kind']}\n")
    with (out/"vector-small-integer-normalize-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="char/unsigned-char, short/unsigned-short CL_Vec2 in-place normalize",
        exclusions=["32-bit square/sum overflow","sum values above 2^24","NaN/infinity/subnormal floating intermediates",
                    "native sqrt PLT fallback","non-default FPCR modes","original class layout and ABI"])
    (out/"vector-small-integer-normalize-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
