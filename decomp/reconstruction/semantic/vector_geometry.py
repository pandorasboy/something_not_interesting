#!/usr/bin/env python3
"""Replay seven exact CL_Vec2 geometry bodies and emit compiled-C++ fixtures.

The exact authorized ELF and run-53 catalog are pinned. Original AArch64
instructions execute under Unicorn; access traces, registers, FP state, guard
bytes and output bits are checked. This is named semantic evidence only:
no general machine lift, class layout or calling ABI is claimed.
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
import lift

SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG_ARTIFACT=16381820393
CATALOG_RUN=48503037062
CODE=0x10000
A=0x200100
OUT=0x220100
B=0x210100
SP=0x70000800
GUARD=bytes([0xa5])*16
MASK64=(1<<64)-1
IXC=16

TARGETS={
    0x00a04dc4:dict(name="CL_Vec2<double>::round(CL_Vec2<double> const&)",
        size=32,operation="round_return",input_width=64,output_width=64,
        words=(0x3dc00000,0x0f0167e1,0x0e616800,0x0e21d400,
               0x0e219800,0x0e617800,0x3d800100,0xd65f03c0),
        model="VectorGeometryModel::round",preexisting=True),
    0x00a04de4:dict(name="CL_Vec2<double>::round()",
        size=32,operation="round_inplace",input_width=64,output_width=64,
        words=(0x3dc00000,0x0f0167e1,0x0e616800,0x0e21d400,
               0x0e219800,0x0e617800,0x3d800000,0xd65f03c0),
        model="VectorGeometryModel::round_in_place",preexisting=True),
    0x00a0146c:dict(name="CL_Vec2<double>::length() const",
        size=40,operation="length",input_width=64,output_width=64,
        words=(0x6d400400,0x1e600800,0x1e610821,0x1e612800,0x1e61c001,
               0x1e612020,0x54000066,0x4ea11c20,0xd65f03c0,0x17fe76d4),
        model="VectorGeometryModel::length",preexisting=True),
    0x00a01494:dict(name="CL_Vec2<float>::length() const",
        size=40,operation="length",input_width=32,output_width=32,
        words=(0x2d400400,0x1e200800,0x1e210821,0x1e212800,0x1e21c001,
               0x1e212020,0x54000066,0x4ea11c20,0xd65f03c0,0x17fe407a),
        model="VectorGeometryModel::length",preexisting=True),
    0x00a04634:dict(name="CL_Vec2<float>::CL_Vec2(CL_Pointx<double> const&)",
        size=28,operation="point_to_float",input_width=64,output_width=32,
        words=(0xfd400020,0x1e624000,0xbd000000,0xfd400420,
               0x1e624000,0xbd000400,0xd65f03c0),
        model="VectorGeometryModel::from_double_point",preexisting=True),
    0x00a014bc:dict(name="CL_Vec2<float>::distance(CL_Vec2<float> const&) const",
        size=44,operation="distance",input_width=32,output_width=32,
        words=None,model="VectorGeometryModel::distance"),
    0x00a014e8:dict(name="CL_Vec2<double>::distance(CL_Vec2<double> const&) const",
        size=52,operation="distance",input_width=64,output_width=64,
        words=None,model="VectorGeometryModel::distance"),
}

VALUES64=(0.0,-0.0,0.1,-0.1,0.5,-0.5,1.5,-1.5,2.5,-2.5,
          3.75,-3.75,10.1,-10.1,123.456,-123.456)
VALUES32=(0.0,-0.0,0.1,-0.1,0.5,-0.5,1.5,-1.5,2.5,-2.5,
          3.75,-3.75,10.1,-10.1,123.456,-123.456)


def bits(value,width):
    return struct.unpack("<I" if width==32 else "<Q",
        struct.pack("<f" if width==32 else "<d",value))[0]


def ordinary(word,width):
    frac=23 if width==32 else 52
    expbits=8 if width==32 else 11
    exponent=(word>>frac)&((1<<expbits)-1)
    fraction=word&((1<<frac)-1)
    return exponent not in (0,(1<<expbits)-1) or (exponent==0 and fraction==0)


def input_pair(width,seed):
    values=VALUES32 if width==32 else VALUES64
    return (bits(values[(seed*3+2)%len(values)],width),
            bits(values[(seed*5+7)%len(values)],width))


def unpack_pair(word0,word1,width):
    fmt="<ff" if width==32 else "<dd"
    return struct.pack(fmt,
        struct.unpack("<f" if width==32 else "<d",word0.to_bytes(width//8,"little"))[0],
        struct.unpack("<f" if width==32 else "<d",word1.to_bytes(width//8,"little"))[0])


def native_case(target,seed,code):
    from unicorn import (Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE)
    from unicorn import arm64_const as ac
    op=target["operation"];iw=target["input_width"];ow=target["output_width"]
    inbytes=2*(iw//8)
    outbytes=0 if op in ("length","distance","round_inplace") else 2*(ow//8)
    a0,a1=input_pair(iw,seed)
    b0,b1=input_pair(iw,seed+7) if op=="distance" else (0,0)
    if not ordinary(a0,iw) or not ordinary(a1,iw):raise AssertionError("geometry input outside ordinary FP domain")
    if op=="distance" and (not ordinary(b0,iw) or not ordinary(b1,iw)):
        raise AssertionError("distance RHS outside ordinary FP domain")
    input_data=a0.to_bytes(iw//8,"little")+a1.to_bytes(iw//8,"little")
    rhs_data=b0.to_bytes(iw//8,"little")+b1.to_bytes(iw//8,"little")
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    u.mem_map(A&-4096,4096);u.mem_map(OUT&-4096,4096)
    if op=="distance":u.mem_map(B&-4096,4096)
    u.mem_write(A-16,GUARD);u.mem_write(A+inbytes,GUARD);u.mem_write(A,input_data)
    if op=="distance":
        u.mem_write(B-16,GUARD);u.mem_write(B+inbytes,GUARD);u.mem_write(B,rhs_data)
    u.mem_write(OUT-16,GUARD)
    if outbytes:
        u.mem_write(OUT+outbytes,GUARD);u.mem_write(OUT,bytes([0x5a])*outbytes)
    initial=[(0x1111000000000000+i*0x10101+seed*0x1000003)&MASK64 for i in range(31)]
    if op=="point_to_float":initial[0]=OUT;initial[1]=A
    elif op=="distance":initial[0]=A;initial[1]=B
    else:
        initial[0]=A
        if op=="round_return":initial[8]=OUT
    initial[30]=CODE+len(code)
    gpr_ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    for reg,value in zip(gpr_ids,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    nzcv=(seed%16)<<28
    initial_fpsr=IXC if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_NZCV,nzcv);u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,initial_fpsr)
    regions={"a":(A,inbytes)}
    if op=="distance":regions["b"]=(B,inbytes)
    if outbytes:regions["out"]=(OUT,outbytes)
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
    word_count=len(code)//4;executed=word_count-1 if op in ("length","distance") else word_count
    u.emu_start(CODE,CODE+len(code),count=executed)
    full_a=set(range(inbytes));expected_reads={"a":full_a}
    expected_writes={"a":full_a if op=="round_inplace" else set()}
    if op=="distance":expected_reads["b"]=full_a;expected_writes["b"]=set()
    if outbytes:expected_reads["out"]=set();expected_writes["out"]=set(range(outbytes))
    if bad or trace!=list(range(executed)) or reads!=expected_reads or writes!=expected_writes:
        raise AssertionError(f"native geometry access/trace mismatch {op}/{seed}: bad={bad} reads={reads} writes={writes} trace={trace}")
    if u.mem_read(A-16,16)!=GUARD or u.mem_read(A+inbytes,16)!=GUARD:raise AssertionError("input guard changed")
    if op=="distance" and (u.mem_read(B-16,16)!=GUARD or u.mem_read(B+inbytes,16)!=GUARD):raise AssertionError("RHS guard changed")
    if u.mem_read(OUT-16,16)!=GUARD or (outbytes and u.mem_read(OUT+outbytes,16)!=GUARD):raise AssertionError("output guard changed")
    for reg,value in zip(gpr_ids,initial):
        if u.reg_read(reg)!=value:raise AssertionError(f"unexpected GPR write in {op}/{seed}")
    if u.reg_read(ac.UC_ARM64_REG_SP)!=SP:raise AssertionError("unexpected SP change")
    expected_nzcv=0x60000000 if op in ("length","distance") else nzcv
    if u.reg_read(ac.UC_ARM64_REG_NZCV)!=expected_nzcv:raise AssertionError(f"unexpected NZCV in {op}/{seed}")
    if u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code):raise AssertionError("native body did not return at exact extent")
    if u.reg_read(ac.UC_ARM64_REG_FPCR)!=0:raise AssertionError("native body changed FPCR")
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR)
    if fpsr&~IXC:raise AssertionError(f"unsupported native FPSR flags: {fpsr:x}")
    expected_fpsr=fpsr&IXC
    if op in ("length","distance"):
        expected0=u.reg_read(ac.UC_ARM64_REG_Q0)&((1<<ow)-1);expected1=0
    elif op=="round_inplace":
        result=u.mem_read(A,inbytes);nbytes=ow//8
        expected0=int.from_bytes(result[:nbytes],"little");expected1=int.from_bytes(result[nbytes:],"little")
    elif outbytes:
        result=u.mem_read(OUT,outbytes);nbytes=ow//8
        expected0=int.from_bytes(result[:nbytes],"little");expected1=int.from_bytes(result[nbytes:],"little")
    else:raise AssertionError("unhandled geometry result")
    if not ordinary(expected0,ow) or (op not in ("length","distance") and not ordinary(expected1,ow)):
        raise AssertionError(f"native geometry output outside ordinary FP domain {op}/{seed}")
    fpsr_checked=0 if op.startswith("round_") else 1
    return dict(a=(a0,a1),b=(b0,b1),expected=(expected0,expected1),
        initial_fpsr=initial_fpsr,expected_fpsr=expected_fpsr,fpsr_checked=fpsr_checked,
        reads=reads,writes=writes,trace=trace)


def generate(elf_path,catalog,out):
    elf=elf_path.read_bytes()
    if hashlib.sha256(elf).hexdigest()!=SHA:raise ValueError("original ELF SHA-256 mismatch")
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if summary.get("elf_sha256")!=SHA or int(summary.get("native_text_entries",0))!=57572:
        raise ValueError("run-53 catalog provenance mismatch")
    native_path=catalog/"native-functions.tsv";next_path=catalog/"next-evidence-batch.tsv"
    if not native_path.is_file() or not next_path.is_file():raise ValueError("missing run-53 catalog evidence")
    with native_path.open(newline="") as stream:native={int(row["elf_va"],16):row for row in csv.DictReader(stream,delimiter="\t")}
    with next_path.open(newline="") as stream:next_batch={int(row["elf_va"],16):row for row in csv.DictReader(stream,delimiter="\t")}
    text,symbols=lift.read_elf(elf)
    out.mkdir(parents=True,exist_ok=False)
    fixture_path=out/"vector-geometry-fixtures.tsv";evidence=[]
    with fixture_path.open("w") as fixtures:
        fixtures.write("elf_va\toperation\tinput_width\toutput_width\tseed\ta0\ta1\tb0\tb1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked\n")
        for va,target in sorted(TARGETS.items()):
            row=native.get(va)
            if row is None:raise ValueError(f"target missing from run-53 native catalog: {va:08x}")
            if row["name"]!=target["name"] or row["defined_symbol"]!="1":raise ValueError(f"catalog symbol mismatch at {va:08x}")
            if int(row["symbol_extent_bytes"] or 0)!=target["size"] or row["machine_lift"]:
                raise ValueError(f"catalog extent/machine status mismatch at {va:08x}")
            if target.get("preexisting",False):
                if row["semantic_model"]!=target["model"] or va in next_batch:raise ValueError(f"preexisting model status mismatch at {va:08x}")
            else:
                if row["semantic_model"] or va not in next_batch:raise ValueError(f"new distance target status mismatch at {va:08x}")
                if next_batch[va]["name"]!=target["name"] or int(next_batch[va]["symbol_extent_bytes"] or 0)!=target["size"]:
                    raise ValueError(f"next-batch symbol mismatch at {va:08x}")
            aliases=symbols.get(va,[])
            if not aliases or {size for size,_ in aliases}!={target["size"]}:raise ValueError(f"ELF symbol extent mismatch at {va:08x}: {aliases}")
            offset=text[4]+va-text[3];code=elf[offset:offset+target["size"]]
            words=struct.unpack("<"+"I"*(target["size"]//4),code)
            if target.get("words") is not None and tuple(words)!=target["words"]:
                raise ValueError(f"original instruction words changed at {va:08x}")
            for seed in range(16):
                result=native_case(target,seed,code);iw=target["input_width"];ow=target["output_width"]
                fmt_i="08x" if iw==32 else "016x";fmt_o="08x" if ow==32 else "016x"
                fields=(f"{va:08x}",target["operation"],str(iw),str(ow),str(seed),
                    format(result["a"][0],fmt_i),format(result["a"][1],fmt_i),
                    format(result["b"][0],fmt_i),format(result["b"][1],fmt_i),
                    format(result["expected"][0],fmt_o),format(result["expected"][1],fmt_o),
                    f"{result['initial_fpsr']:x}",f"{result['expected_fpsr']:x}",str(result["fpsr_checked"]))
                fixtures.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=target["name"],
                operation=target["operation"],input_width=iw,output_width=ow,extent_bytes=target["size"],
                exact_words_sha256=hashlib.sha256(code).hexdigest(),
                instruction_words=",".join(f"{word:08x}" for word in words),native_cases=16,
                fp_domain="FPCR=0; finite normal/signed-zero inputs, intermediates and outputs; FPSR.IXC only",
                fpsr_compiled_comparison="not_claimed_for_round" if target["operation"].startswith("round_") else "checked",
                machine_lift="not_claimed",semantic_model=target["model"]))
    with (out/"semantic-addresses-candidate.tsv").open("w") as stream:
        stream.write("elf_va\tmodel\n")
        for va,target in sorted(TARGETS.items()):stream.write(f"{va:08x}\t{target['model']}\n")
    with (out/"vector-geometry-evidence.tsv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(evidence[0]),delimiter="\t");writer.writeheader();writer.writerows(evidence)
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG_ARTIFACT,catalog_run_id=CATALOG_RUN,
        candidate_functions=len(evidence),native_cases=16*len(evidence),functions=evidence,
        classification="candidate_until_compiled_semantic_replay_pass",machine_lift_coverage_credit=0,
        semantic_scope="CL_Vec2 round, finite length/distance, and double-point to float-vector conversion",
        exclusions=["NaN sqrt/sqrtf PLT fallback","infinities","subnormal inputs/intermediates/outputs",
                    "overflow/underflow paths","non-default FPCR modes","original class layout and ABI"])
    (out/"vector-geometry-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",required=True,type=pathlib.Path)
    parser.add_argument("--catalog",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    args=parser.parse_args()
    generate(args.elf,args.catalog,args.out)
