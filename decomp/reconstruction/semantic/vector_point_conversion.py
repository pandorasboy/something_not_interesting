#!/usr/bin/env python3
"""Replay twelve exact CL_Vec2 point-conversion constructors.

The native bodies add 0.5 in source precision, then FCVTMS/FCVTMU and store
the selected low-width result. Inputs are kept inside each destination range;
the model does not claim saturation, NaN, infinity, subnormal or ABI behavior.
"""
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
CATALOG_ARTIFACT=16380423565
CATALOG_RUN=48501902653
CODE=0x10000
A=0x200100
OUT=0x220100
SP=0x70000800
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

FLOAT_WORDS=(0xbd400020,0x1e2c1001,0x1e212800,0x1e300008,0xb9000008,
             0xbd400420,0x1e212800,0x1e300008,0xb9000408,0xd65f03c0)
FLOAT_UINT_WORDS=(0xbd400020,0x1e2c1001,0x1e212800,0x1e310008,0xb9000008,
                  0xbd400420,0x1e212800,0x1e310008,0xb9000408,0xd65f03c0)
DOUBLE_WORDS=(0xfd400020,0x1e6c1001,0x1e612800,0x1e700008,0xb9000008,
              0xfd400420,0x1e612800,0x1e700008,0xb9000408,0xd65f03c0)
DOUBLE_UINT_WORDS=(0xfd400020,0x1e6c1001,0x1e612800,0x1e710008,0xb9000008,
                   0xfd400420,0x1e612800,0x1e710008,0xb9000408,0xd65f03c0)

TARGETS={}
def add(va,name,kind,width,store,words):
    TARGETS[va]=dict(name=name,kind=kind,input_width=width,output_width=store,
        size=40,words=words,operation="point_to_"+kind)

add(0x00a01228,"CL_Vec2<int>::CL_Vec2(CL_Pointx<float> const&)","i32",32,32,FLOAT_WORDS)
add(0x00a01250,"CL_Vec2<int>::CL_Vec2(CL_Pointx<double> const&)","i32",64,32,DOUBLE_WORDS)
add(0x00a0128c,"CL_Vec2<unsigned int>::CL_Vec2(CL_Pointx<float> const&)","u32",32,32,FLOAT_UINT_WORDS)
add(0x00a012b4,"CL_Vec2<unsigned int>::CL_Vec2(CL_Pointx<double> const&)","u32",64,32,DOUBLE_UINT_WORDS)
add(0x00a012f0,"CL_Vec2<short>::CL_Vec2(CL_Pointx<float> const&)","i16",32,16,
    tuple(FLOAT_WORDS[i] for i in (0,1,2,3,4,5,6,7,8,9)))
add(0x00a01318,"CL_Vec2<short>::CL_Vec2(CL_Pointx<double> const&)","i16",64,16,
    tuple(DOUBLE_WORDS[i] for i in range(10)))
add(0x00a01354,"CL_Vec2<unsigned short>::CL_Vec2(CL_Pointx<float> const&)","u16",32,16,
    (0xbd400020,0x1e2c1001,0x1e212800,0x1e300008,0x79000008,
     0xbd400420,0x1e212800,0x1e300008,0x79000408,0xd65f03c0))
add(0x00a0137c,"CL_Vec2<unsigned short>::CL_Vec2(CL_Pointx<double> const&)","u16",64,16,
    (0xfd400020,0x1e6c1001,0x1e612800,0x1e700008,0x79000008,
     0xfd400420,0x1e612800,0x1e700008,0x79000408,0xd65f03c0))
add(0x00a013b8,"CL_Vec2<char>::CL_Vec2(CL_Pointx<float> const&)","i8",32,8,
    (0xbd400020,0x1e2c1001,0x1e212800,0x1e300008,0x39000008,
     0xbd400420,0x1e212800,0x1e300008,0x39000408,0xd65f03c0))
add(0x00a013e0,"CL_Vec2<char>::CL_Vec2(CL_Pointx<double> const&)","i8",64,8,
    (0xfd400020,0x1e6c1001,0x1e612800,0x1e700008,0x39000008,
     0xfd400420,0x1e612800,0x1e700008,0x39000408,0xd65f03c0))
add(0x00a0141c,"CL_Vec2<unsigned char>::CL_Vec2(CL_Pointx<float> const&)","u8",32,8,
    (0xbd400020,0x1e2c1001,0x1e212800,0x1e300008,0x39000008,
     0xbd400420,0x1e212800,0x1e300008,0x1e300008,0x39000408,0xd65f03c0))
add(0x00a01444,"CL_Vec2<unsigned char>::CL_Vec2(CL_Pointx<double> const&)","u8",64,8,
    (0xfd400020,0x1e6c1001,0x1e612800,0x1e700008,0x39000008,
     0xfd400420,0x1e612800,0x1e700008,0x39000408,0xd65f03c0))

SIGNED_VALUES=(0.0,-0.0,0.1,-0.1,0.5,-0.5,1.5,-1.5,2.5,-2.5,
               3.75,-3.75,10.1,-10.1,100.25,-100.25)
UNSIGNED_VALUES=(0.0,-0.0,0.1,0.5,1.5,2.5,3.75,10.1,
                 12.25,15.5,31.75,63.1,100.25,127.5,200.25,250.1)


def bits(value,width):
    return struct.unpack("<I" if width==32 else "<Q",
        struct.pack("<f" if width==32 else "<d",value))[0]


def unpack(word,width):
    return struct.unpack("<f" if width==32 else "<d",
        word.to_bytes(width//8,"little"))[0]


def pack(value,width):
    return struct.pack("<f" if width==32 else "<d",value)


def ordinary(word,width):
    frac=23 if width==32 else 52
    expbits=8 if width==32 else 11
    exponent=(word>>frac)&((1<<expbits)-1)
    fraction=word&((1<<frac)-1)
    return exponent not in (0,(1<<expbits)-1) or (exponent==0 and fraction==0)


def pair_for(target,seed):
    values=UNSIGNED_VALUES if target["kind"].startswith("u") else SIGNED_VALUES
    width=target["input_width"]
    return (bits(values[(seed*3+2)%len(values)],width),
            bits(values[(seed*5+7)%len(values)],width))


def biased(word,width):
    value=unpack(word,width)
    result=value+0.5
    if width==32:
        result=struct.unpack("<f",struct.pack("<f",result))[0]
    return result


def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac

    iw=target["input_width"];ow=target["output_width"]
    inbytes=2*(iw//8);outbytes=2*(ow//8)
    a0,a1=pair_for(target,seed)
    if not ordinary(a0,iw) or not ordinary(a1,iw):
        raise AssertionError("point-conversion input outside ordinary FP domain")
    b0=biased(a0,iw);b1=biased(a1,iw)
    if not all(math.isfinite(x) and (math.frexp(x)[0]!=0.0 or x==0.0) for x in (b0,b1)):
        raise AssertionError("biased point component outside finite domain")
    floor0=math.floor(b0);floor1=math.floor(b1)
    kind=target["kind"]
    bounds={"i32":(-(1<<31),(1<<31)-1),"u32":(0,(1<<32)-1),
            "i16":(-(1<<15),(1<<15)-1),"u16":(0,(1<<16)-1),
            "i8":(-(1<<7),(1<<7)-1),"u8":(0,(1<<8)-1)}
    low,high=bounds[kind]
    if not (low<=floor0<=high and low<=floor1<=high):
        raise AssertionError("fixture outside destination integer range")
    w8_expected=floor1&0xffffffff
    input_data=a0.to_bytes(iw//8,"little")+a1.to_bytes(iw//8,"little")

    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(OUT&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+inbytes,GUARD);u.mem_write(A,input_data)
    u.mem_write(OUT-16,GUARD);u.mem_write(OUT+outbytes,GUARD)
    u.mem_write(OUT,bytes([0x5a])*outbytes)

    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    initial[0]=OUT;initial[1]=A;initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28
    initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)

    regions={"a":(A,inbytes),"out":(OUT,outbytes)}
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

    if bad or trace!=list(range(len(target["words"]))):
        raise AssertionError(f"point-conversion trace mismatch {kind}/{seed}: bad={bad} trace={trace}")
    if reads!={"a":set(range(inbytes)),"out":set()} or writes!={"a":set(),"out":set(range(outbytes))}:
        raise AssertionError(f"point-conversion memory access mismatch {kind}/{seed}: {reads}/{writes}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+inbytes,16)!=GUARD:
        raise AssertionError("point-conversion input guard changed")
    if u.mem_read(OUT-16,16)!=GUARD or u.mem_read(OUT+outbytes,16)!=GUARD:
        raise AssertionError("point-conversion output guard changed")

    for i,reg in enumerate(gpr_ids):
        expected=w8_expected if i==8 else initial[i]
        if u.reg_read(reg)!=expected:
            raise AssertionError(f"unexpected X{i} in point conversion {kind}/{seed}")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_NZCV)!=nzcv:
        raise AssertionError("unexpected SP/NZCV in point conversion")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:
        raise AssertionError("point-conversion body did not return or changed FPCR")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:
        raise AssertionError(f"unsupported point-conversion FPSR flags: {fpsr:x}")
    expected_fpsr=fpsr&IXC
    result=u.mem_read(OUT,outbytes)
    nbytes=ow//8
    expected0=int.from_bytes(result[:nbytes],"little")
    expected1=int.from_bytes(result[nbytes:],"little")
    mask=(1<<ow)-1
    if expected0!=(floor0&mask) or expected1!=(floor1&mask):
        raise AssertionError(f"point-conversion output disagrees with floor(x+0.5) {kind}/{seed}")
    return dict(a=(a0,a1),expected=(expected0,expected1),w8_expected=w8_expected,
        initial_fpsr=initial_fpsr,expected_fpsr=expected_fpsr)


def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:
        raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-52 catalog provenance mismatch")
    with (catalog/"next-evidence-batch.tsv").open(newline="") as stream:
        candidates={int(row["elf_va"],16):row for row in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    evidence=[]
    with (out/"vector-point-conversion-fixtures.tsv").open("w") as fixtures:
        fixtures.write("elf_va\tkind\tinput_width\toutput_width\tseed\ta0\ta1\texpected0\texpected1\tw8_expected\tinitial_fpsr\texpected_fpsr\n")
        for va,target in sorted(TARGETS.items()):
            row=candidates.get(va)
            if row is None:raise ValueError(f"target missing from run-52 next batch: {va:08x}")
            if row["name"]!=target["name"] or row["baseline_status"]!="exported" or row["defined_symbol"]!="1":
                raise ValueError(f"catalog symbol evidence mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"] or row["semantic_model"]:
                raise ValueError(f"catalog extent/model status mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]}:
                raise ValueError(f"ELF dynamic symbol extent mismatch at {va:08x}: {aliases}")
            if not any(name for _,name in aliases):raise ValueError(f"missing dynamic symbol at {va:08x}")
            offset=text[4]+va-text[3]
            code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if tuple(words)!=target["words"]:
                raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code)
                iw=target["input_width"];ow=target["output_width"]
                fi="08x" if iw==32 else "016x"
                fo={32:"08x",16:"04x",8:"02x"}[ow]
                fields=(f"{va:08x}",target["kind"],str(iw),str(ow),str(seed),
                    format(result["a"][0],fi),format(result["a"][1],fi),
                    format(result["expected"][0],fo),format(result["expected"][1],fo),
                    f"{result['w8_expected']:08x}",f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}")
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],
                kind=target["kind"],input_width=iw,output_width=ow,extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),native_cases=16,
                fp_domain="FPCR=0; finite normal/signed-zero inputs and biased intermediates; representable destination values; FPSR.IXC only",
                fpsr_compiled_comparison="not_claimed_for_conversion",
                machine_lift="not_claimed",semantic_model=f"VectorPointConversionModel::{target['kind']}"))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):
            stream.write(f"{va:08x}\tVectorPointConversionModel::{target['kind']}\n")
    with (out/"vector-point-conversion-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t")
        writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="12 CL_Vec2 integer-vector constructors from float/double point values",
        exclusions=["source NaN/infinity/subnormal values","biased intermediate subnormals or overflow",
                    "destination values outside the exact target range","non-default FPCR modes",
                    "native saturation edge behavior","original class layout and ABI"])
    (out/"vector-point-conversion-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
