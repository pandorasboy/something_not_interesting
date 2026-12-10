#!/usr/bin/env python3
"""Exact native semantic replay of previously machine-lifted geometry.
Raw storage ordering is evidence, not a native C++ ABI declaration.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import local_fp
import extra_fp
import extra_integer_simd
from local_fp import calls,lift,fp
SHA=lift.SHA
CATALOG=16405998156
CODE=0x10000
A=0x200100
B=0x210100
OUT=0x220100
SP=0x70000800
CASES=32
# address: (raw operation, word width, extent, exact original code hash)
TARGETS={
    0x9f2a54:("matrix3",32,292,"7226cc88fcc19d53186c794f827602225c382275aa4f7807df5d94d46cecb37f"),
    0x9f3340:("matrix4",32,300,"1b2abb25fe26e0bda5d9c4f0b1a78ff630f095b8754d511ffd1d08c0c609b0a6"),
    0x9f3aec:("matrix3",64,292,"c6d245eb1bf6d47838c42209a170f5962ac3bf5df410490291e5a3280153dafd"),
    0x9f4444:("matrix4",64,300,"a09781dc079bc80012cbee6768a05c5753128f1461e6443213418629a2106900"),
    0xa00718:("overlap",32,32,"48f61dd2ac626ffcba0bf07d4a51b59b9dfafcacdbc165c05ed2d2f66014a481"),
    0xa00738:("bounds",32,32,"db9a3e3e2720be7972f6e87768f4c6c25678b00f3ba73387fff281b657af8b89"),
    0xa0912c:("dot3",32,40,"5a34d93617e5246d5fe44ee0f10ae35661ead72adbed47646b1aadf6fd5aaef9"),
    0xa0943c:("dot3",32,40,"5a34d93617e5246d5fe44ee0f10ae35661ead72adbed47646b1aadf6fd5aaef9"),
    0xa0f6d0:("dot3",32,40,"5a34d93617e5246d5fe44ee0f10ae35661ead72adbed47646b1aadf6fd5aaef9"),
    0xa0f6f8:("dot4",32,48,"429b84cf568571f88121cb8eeec5e1e8ad3f46bbd09d33398d2ede77caa89978"),
    0xa0f9dc:("dot3",32,40,"5a34d93617e5246d5fe44ee0f10ae35661ead72adbed47646b1aadf6fd5aaef9"),
    0xa0fa04:("dot4",32,48,"429b84cf568571f88121cb8eeec5e1e8ad3f46bbd09d33398d2ede77caa89978"),
    0xa4c704:("rectadd",32,28,"0874aed1adb19b9ac29c9274dd52c641fed2de8540fd64160de07e91b64b2155"),
    0x9ffe3c:("ioverlap",32,24,"ce3a19f97ab4048ae3f56afe6dae0f0485797b9ca112d82216b3281210e897d5"),
    0x9ffe54:("ibounds",32,24,"f74ad4809bc075c3642272c5cbae0a327bde5cc3686933e4716c327984252a44"),
}
MODEL={op:"RecoveredGeometryModel::"+op for op,_,_,_ in TARGETS.values()}
def pack(words,width):
    return b"".join(x.to_bytes(width//8,"little") for x in words)
def unpack(data,width):
    return [int.from_bytes(data[i:i+width//8],"little") for i in range(0,len(data),width//8)]
def case_words(op,width,seed):
    integer=op in ("ioverlap","ibounds")
    if integer:
        pool=[0,1,0xffffffff,0x80000000,0x7fffffff,0x80000001,0xfffffffe,17,0xdeadbeef]
    else:
        fmt="<f" if width==32 else "<d"
        pool=[int.from_bytes(struct.pack(fmt,x),"little") for x in (0.,-0.,1.,-1.,.1,-.1,1.3,-2.7,3.5,-4.25,8.,-16.,.33333333,1.125,2.75,-.625,11.)]
    a=[pool[(seed*3+i*5+i//3)%len(pool)] for i in range(16)]
    b=[pool[(seed*7+i*11+2)%len(pool)] for i in range(16)]
    if seed%8==0:b=a[:]
    if seed%8==1 and not integer:
        a[:4]=[0,1<<(width-1),0,1<<(width-1)]
        b[:4]=[1<<(width-1),0,1<<(width-1),0]
    return a,b

def native_case(code,ops,op,width,seed):
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
    from unicorn import arm64_const as ac
    integer=op in ("ioverlap","ibounds")
    matrix=op.startswith("matrix")
    rect=op in ("overlap","bounds","ioverlap","ibounds")
    count=9 if matrix else 3 if op=="dot3" else 4
    bcount=16 if op=="matrix4" else count
    output_count=9 if matrix else 1 if op.startswith("dot") else 4
    n=width//8
    a,b=case_words(op,width,seed)
    # Identical inputs may alias for the rectangle and dot operations.
    # Matrix output is deliberately disjoint, since original early stores
    # precede some input reads. No matrix aliasing contract is asserted.
    alias=not matrix and seed%8==0
    bp=A if alias else B
    if alias:b=a[:]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for page in (CODE,A&-4096,B&-4096,OUT&-4096,SP&-4096):
        u.mem_map(page,4096)
    u.mem_write(CODE,code)
    u.mem_write(A,pack(a[:count],width))
    if not alias:u.mem_write(B,pack(b[:bcount],width))
    u.mem_write(OUT,bytes([0xa5])*(output_count*n))
    for base,num in ((A,count),(B,bcount),(OUT,output_count)):
        u.mem_write(base-16,bytes([0x5a])*16)
        u.mem_write(base+num*n,bytes([0x5a])*16)
    for i in range(31):u.reg_write(getattr(ac,f"UC_ARM64_REG_X{i}"),0x1111000000000000+i*0x10101)
    for i in range(32):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),0x1122334455667788+i)
    u.reg_write(ac.UC_ARM64_REG_X0,A)
    u.reg_write(ac.UC_ARM64_REG_X1,bp)
    u.reg_write(ac.UC_ARM64_REG_X8,OUT)
    u.reg_write(ac.UC_ARM64_REG_X30,CODE+len(code))
    u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_NZCV,(seed%16)<<28)
    incoming=16 if seed&1 else 0
    u.reg_write(ac.UC_ARM64_REG_FPSR,incoming)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    expected_read=set(range(A,A+count*n))
    if op=="matrix4":
        for i in (0,1,2,4,5,6,8,9,10):expected_read.update(range(bp+i*n,bp+(i+1)*n))
    else:expected_read.update(range(bp,bp+bcount*n))
    expected_write=set(range(OUT,OUT+output_count*n)) if matrix else set(range(A,A+count*n)) if rect else set()
    if matrix:
        expected_read.update(range(SP-32,SP))
        expected_write.update(range(SP-32,SP))
    reads=set();writes=set();trace=[];bad=[];last=None
    def access(uc,kind,address,size,value,_):
        dest=writes if kind==UC_MEM_WRITE else reads
        allowed=expected_write if kind==UC_MEM_WRITE else expected_read
        span=set(range(address,address+size))
        if not span<=allowed:
            bad.append(("access",address,size,kind));uc.emu_stop();return
        dest.update(span)
    def vr(reg):return u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{reg}"))
    def status():return u.reg_read(ac.UC_ARM64_REG_FPSR)
    def step(uc,address,size,_):
        nonlocal last
        if last is not None and not fp.check_output(last,vr,status()):
            bad.append(("fp output",address,last));uc.emu_stop();return
        last=None
        i=(address-CODE)//4
        if size!=4 or address!=CODE+4*len(trace) or not 0<=i<len(ops):
            bad.append(("trace",address,size));uc.emu_stop();return
        trace.append(i)
        current=ops[i]
        if current[0].startswith("fp_"):
            if not fp.check_input(current,vr,(seed%16),lift.condition):
                bad.append(("fp input",address,current));uc.emu_stop();return
            last=current
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(ops))
    assert not bad and trace==list(range(len(ops))),(op,seed,bad,trace)
    assert reads==expected_read and writes==expected_write,(op,seed,reads^expected_read,writes^expected_write)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==CODE+len(code)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed%16)<<28 and status()&~16==0
    for base,num in ((A,count),(B,bcount),(OUT,output_count)):
        assert u.mem_read(base-16,16)==bytes([0x5a])*16 and u.mem_read(base+num*n,16)==bytes([0x5a])*16
    if matrix:result=unpack(u.mem_read(OUT,output_count*n),width)
    elif rect:result=unpack(u.mem_read(A,count*n),width)
    else:result=[vr(i)&((1<<width)-1) for i in range(output_count)]
    if not integer:assert all(fp.finite_normal_or_zero(x,width) for x in result)
    return a,b,result,incoming,status()

def generate(elf,catalog,out):
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==SHA and summary["unique_modeled_dynamic_starts"]==16102
    by_va={int(r["elf_va"],16):r for r in local_fp.read_tsv(catalog/"native-functions.tsv")}
    text,symbols=lift.read_elf(data)
    extra_fp.install()
    extra_integer_simd.install()
    out.mkdir()
    evidence=[]
    with (out/"geometry-fixtures.tsv").open("w") as f:
        f.write("elf_va\toperation\twidth\tseed\tinputs_a\tinputs_b\toutputs\tincoming_fpsr\toutgoing_fpsr\n")
        for va,(op,width,size,digest) in sorted(TARGETS.items()):
            row=by_va[va]
            assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==size and not row["semantic_model"]
            assert {s for s,_ in symbols[va]}=={size}
            assert text[3]<=va<va+size<=text[3]+text[5]
            off=text[4]+va-text[3];code=data[off:off+size]
            assert hashlib.sha256(code).hexdigest()==digest
            decoded,reason=calls.decode_extent(va,struct.unpack("<"+"I"*(size//4),code))
            assert reason is None and not decoded[1]
            ops=decoded[0]
            for seed in range(CASES):
                a,b,result,initial,final=native_case(code,ops,op,width,seed)
                fmt=lambda seq:",".join(f"{x:x}" for x in seq)
                f.write("\t".join((f"{va:08x}",op,str(width),str(seed),fmt(a),fmt(b),fmt(result),f"{initial:x}",f"{final:x}"))+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=row["name"],operation=op,width=width,
                extent_bytes=size,exact_words_sha256=digest,native_cases=CASES,semantic_model=MODEL[op]))
    with (out/"geometry-evidence.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(evidence[0]),delimiter="\t");w.writeheader();w.writerows(evidence)
    with (out/"semantic-addresses-candidate.tsv").open("w") as f:
        f.write("elf_va\tmodel\n")
        for r in evidence:f.write(f'{r["elf_va"]}\t{r["semantic_model"]}\n')
    report=dict(elf_sha256=SHA,catalog_artifact_id=CATALOG,candidate_functions=len(evidence),
        native_cases=CASES*len(evidence),machine_lift_coverage_credit=0,abi_claim=False,
        fp_domain="FPCR=0; finite normal/signed-zero values; cumulative IXC only",
        matrix_aliasing="disjoint output only",classification="candidate_until_compiled_semantic_replay_pass")
    (out/"geometry-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","catalog","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args();generate(a.elf,a.catalog,a.out)
