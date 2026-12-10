#!/usr/bin/env python3
"""Replay six exact CL_Vec2 integer distance bodies under AArch64 emulation."""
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
CATALOG_ARTIFACT=16384846038
CATALOG_RUN=48506800020
CODE=0x10000
A=0x200100
B=0x210100
SP=0x70000800
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

TARGETS={
 0x00a03c30:dict(name="CL_Vec2<unsigned int>::distance(CL_Vec2<unsigned int> const&) const",kind="u32",width=32,size=76,
  words=(0xfd400000,0xfd400021,0x2ea18400,0x2e21d800,0x2e20dc00,0x7e30d800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6cdf,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e710000,0xd65f03c0),branch=9,tail=15),
 0x00a04360:dict(name="CL_Vec2<int>::distance(CL_Vec2<int> const&) const",kind="i32",width=32,size=76,
  words=(0xfd400000,0xfd400021,0x2ea18400,0x0e21d800,0x2e20dc00,0x7e30d800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6b13,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=9,tail=15),
 0x00a01aac:dict(name="CL_Vec2<unsigned char>::distance(CL_Vec2<unsigned char> const&) const",kind="u8",width=8,size=96,
  words=(0x39400008,0x39400029,0x3940040a,0x3940042b,0x4b090108,0x1e220100,0x4b0b0149,0x1e220121,0x1e200800,0x1e210821,0x1e212800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe753b,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=14,tail=20),
 0x00a02308:dict(name="CL_Vec2<char>::distance(CL_Vec2<char> const&) const",kind="u8",width=8,size=96,
  words=(0x39400008,0x39400029,0x3940040a,0x3940042b,0x4b090108,0x1e220100,0x4b0b0149,0x1e220121,0x1e200800,0x1e210821,0x1e212800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe7324,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=14,tail=20),
 0x00a02b9c:dict(name="CL_Vec2<unsigned short>::distance(CL_Vec2<unsigned short> const&) const",kind="u16",width=16,size=100,
  words=(0x79400008,0x79400029,0x7940040a,0x7940042b,0x1e270100,0x1e270121,0x4e0c1d40,0x4e0c1d61,0x2ea18400,0x0e21d800,0x2e20dc00,0x7e30d800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe70fe,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=15,tail=21),
 0x00a03454:dict(name="CL_Vec2<short>::distance(CL_Vec2<short> const&) const",kind="i16",width=16,size=100,
  words=(0x79c00008,0x79c00029,0x79c0040a,0x79c0042b,0x1e270100,0x1e270121,0x4e0c1d40,0x4e0c1d61,0x2ea18400,0x0e21d800,0x2e20dc00,0x7e30d800,0x1e22c001,0x1e61c020,0x1e602000,0x540000c7,0xa9bf7bfd,0x910003fd,0x4ea11c20,0x97fe6ed0,0xa8c17bfd,0x1e6c1001,0x1e612800,0x1e700000,0xd65f03c0),branch=15,tail=21),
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
    lhs=[values[(seed*3+2)%len(values)],values[(seed*5+7)%len(values)]]
    rhs=[values[(seed*7+5)%len(values)],values[(seed*11+3)%len(values)]]
    if kind=="u32":
        lhs=[max(x,y) for x,y in zip(lhs,rhs)]
        rhs=[min(x,y) for x,y in zip(lhs,rhs)]
    width=target["width"]
    return tuple(lane_bits(x,width) for x in lhs),tuple(lane_bits(x,width) for x in rhs)

def signed_value(word,width):
    sign=1<<(width-1)
    return word-(1<<width) if word&sign else word

def f32(value):
    return struct.unpack("<f",struct.pack("<f",float(value)))[0]

def expected_distance(target,a,b):
    kind=target["kind"];width=target["width"]
    if kind=="u32":
        dx=(a[0]-b[0])&0xffffffff
        dy=(a[1]-b[1])&0xffffffff
        if dx>46340 or dy>46340:raise AssertionError("unsigned 32-bit delta outside bounded range")
    elif kind in ("i32","i16"):
        dx=signed_value(a[0],width)-signed_value(b[0],width)
        dy=signed_value(a[1],width)-signed_value(b[1],width)
    else:
        dx=a[0]-b[0];dy=a[1]-b[1]
    if abs(dx)>46340 or abs(dy)>46340:raise AssertionError("integer distance delta outside bounded range")
    fx=f32(dx);fy=f32(dy)
    xx=f32(fx*fx);yy=f32(fy*fy)
    total=f32(xx+yy)
    result=math.floor(math.sqrt(float(total))+0.5)
    if result>0x7fffffff:raise AssertionError("distance output outside bounded int range")
    return (dx,dy),result

def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    width=target["width"];nbytes=width//8;kind=target["kind"]
    a,b=pair_for(target,seed)
    delta,expected=expected_distance(target,a,b)
    data_a=a[0].to_bytes(nbytes,"little")+a[1].to_bytes(nbytes,"little")
    data_b=b[0].to_bytes(nbytes,"little")+b[1].to_bytes(nbytes,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(B&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+len(data_a),GUARD);u.mem_write(A,data_a)
    u.mem_write(B-16,GUARD);u.mem_write(B+len(data_b),GUARD);u.mem_write(B,data_b)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=A;initial[1]=B;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28
    initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv);u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    regions={"a":(A,len(data_a)),"b":(B,len(data_b))}
    reads={name:set() for name in regions};writes={name:set() for name in regions}
    trace=[];bad=[]
    def access(uc,access_kind,address,size,value,_):
        for name,(base,length) in regions.items():
            if base<=address and address+size<=base+length:
                target_set=writes[name] if access_kind==UC_MEM_WRITE else reads[name]
                target_set.update(range(address-base,address-base+size));return
        bad.append(("write" if access_kind==UC_MEM_WRITE else "read",address,size));uc.emu_stop()
    def step(uc,address,size,_):
        if size!=4 or address<CODE or address>=CODE+len(code) or (address-CODE)%4:
            bad.append(("pc",address,size));uc.emu_stop();return
        trace.append((address-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(target["words"]))
    expected_trace=list(range(target["branch"]+1))+list(range(target["tail"],len(target["words"])))
    if bad or trace!=expected_trace:
        raise AssertionError(f"integer distance trace mismatch {kind}/{seed}: {bad} {trace} != {expected_trace}")
    if reads!={"a":set(range(len(data_a))),"b":set(range(len(data_b)))} or writes!={"a":set(),"b":set()}:
        raise AssertionError(f"integer distance memory mismatch {kind}/{seed}: {reads}/{writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+len(data_a),16)!=GUARD:
        raise AssertionError("integer distance LHS guard changed")
    if u.mem_read(B-16,16)!=GUARD or u.mem_read(B+len(data_b),16)!=GUARD:
        raise AssertionError("integer distance RHS guard changed")
    result=u.reg_read(ac.UC_ARM64_REG_X0)
    if result!=expected:raise AssertionError(f"integer distance output mismatch {kind}/{seed}: {result} != {expected}")
    allowed={0}
    if width in (8,16):allowed.update((8,9,10,11))
    for i,reg in enumerate(gpr_ids):
        if i in allowed:continue
        if u.reg_read(reg)!=initial[i]:raise AssertionError(f"unexpected X{i} write in integer distance")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=0x60000000:
        raise AssertionError("integer distance SP/NZCV mismatch")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("integer distance return/FPCR mismatch")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported integer distance FPSR flags: {fpsr:x}")
    return dict(a=a,b=b,expected=expected,initial_fpsr=initial_fpsr,expected_fpsr=fpsr&IXC,delta=delta)

def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-56 catalog provenance mismatch")
    with (catalog/"next-evidence-batch.tsv").open(newline="") as stream:
        candidates={int(r["elf_va"],16):r for r in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    evidence=[]
    with (out/"vector-integer-distance-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\tkind\tseed\ta0\ta1\tb0\tb1\texpected\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None or row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"run-56 catalog candidate mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"run-56 candidate extent/model mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]} or not any(name for _,name in aliases):
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code);fmt={8:"02x",16:"04x",32:"08x"}[target["width"]]
                fields=(f"{va:08x}",target["kind"],str(seed),format(result["a"][0],fmt),format(result["a"][1],fmt),
                    format(result["b"][0],fmt),format(result["b"][1],fmt),f"{result['expected']:08x}",
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}","0")
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],kind=target["kind"],
                input_width=target["width"],extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; integer lane deltas bounded to +/-2048; binary32 subtract/convert/square/sum then binary64 sqrt/add-half; FPSR.IXC only",
                fpsr_compiled_comparison="not_claimed_for_integer_conversion",
                machine_lift="not_claimed",semantic_model=f"VectorIntegerDistanceModel::distance_{target['kind']}"))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):
            stream.write(f"{va:08x}\tVectorIntegerDistanceModel::distance_{target['kind']}\n")
    with (out/"vector-integer-distance-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="six CL_Vec2 integer/byte/short distance overloads",
        exclusions=["32-bit integer delta wrap cases","unsigned 32-bit subtract-underflow cases",
                    "delta magnitudes above 2048","NaN/infinity/subnormal floating intermediates",
                    "native sqrt PLT fallback","non-default FPCR modes","original class layout and ABI"])
    (out/"vector-integer-distance-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
