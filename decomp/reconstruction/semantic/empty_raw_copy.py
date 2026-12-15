#!/usr/bin/env python3
"""Independent direct-entry raw-pointer empty uninitialized_copy_a.
Only equal input pointers and returned output pointer are credited.
No element construction, allocation, unwind, nonempty copy or object lifetime.
"""
import argparse,json,pathlib,struct,traceback
import empty_statcard_copy as prior
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
baseline=prior.baseline
rb=prior.rb
mc=prior.mc
GROUPS={
    "a7944efc2af0a31ba29f91b9fd315e67b6e6debd5b7165da1cae36b6e8583033":(56,{0x164a2e4,0x164ab10,0x164ace0,0x164b030,0x164b690,0x164bf78,0x164c538,0x164cf58,0x165007c,0x1656c04,0x1660498}),
    "9cce41d4ede3ab5db82fc9fbe41dda50c486d28ab3c9f20cc0726092e1fcaa36":(48,{0x15ac994,0x16322cc,0x1633930,0x163ae6c,0x1654258,0x165c22c,0x165c3fc}),
    "e7ce7a6a419e7095db0492b723af677ab38aa8ba9ccd7fd19f505950050e0fcb":(8,{0x1561a48,0x1608340,0x160e89c,0x1610e94,0x16113dc,0x1611e60}),
    "4d0bdb3627af2f988bacfee56b5840daa4e4a249c0301476104d5f40c33d50a0":(16,{0x15a5cfc,0x1612054,0x162f064,0x162f1d0,0x1631ec0}),
    "0d1b15c7e39d98d7299e8c3b86bf73c9eed163e40c97398b17196a5478389c04":(32,{0x16167d8,0x1616f48,0x16176b8,0x162a6c4,0x162f33c}),
    "e016e4af05b23402a11124df00e3ec2e2c350fd2476ab94ca89a2fe618724b40":(64,{0x1616328,0x164a5d0,0x164a8bc,0x164cb7c}),
    "bb83ea57907aa29001c6c00c109abd4252233956c24beaf8a77b1973e479f8f0":(1,{0x160f670,0x1612208,0x1653160}),
    "bfa487e50e2529ae9fbcb69f5163b249bd81cf1014bd69f34ebf70d7017fcf77":(4,{0x160e71c,0x16204a0,0x1624688}),
}
STRIDES={v:stride for stride,vs in GROUPS.values() for v in vs}
ROOTS=set(STRIDES)
DEAD={44,60,116,124,128,144,148}
SRC=0x900100
DST=0xa00100
ALLOC=0xc00100
SIZE=256
read=prior.read
def derive(i):
    current,defined,base,ledger,rank=read(i)
    assert len(ROOTS)==44 and ROOTS<=defined-base-set(ledger) and not ROOTS&(prior.ROOTS|baseline.EXCLUDED)
    data=(i/"libgrowtopia.so").read_bytes()
    assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data)
    proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};rows={}
    for gid,(stride,expected) in GROUPS.items():
        g=proof.groups[gid]
        assert {r["va"] for r in g["members"]}==expected and len(g["members"])==len(expected)
        for r in g["members"]:
            v=r["va"];proof.new(r);body=proof.exact(r)
            assert v in defined and len(body)==164==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and "__uninitialized_copy_a" in r["name"] and len(r["aliases"])==1
            assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(body))
            di=list(dis.disasm(body,v));assert len(di)==41
            # Recheck the whole group skeleton, including relative local branch targets.
            for x,t in zip(di,g["representative_asm"]):
                off=x.address-v
                assert off==t["offset"] and x.mnemonic==t["mnemonic"]
                if off in DEAD:
                    assert x.mnemonic=="bl"
                elif off in (36,100,108):
                    assert x.operands[-1].imm==v+{36:88,100:40,108:152}[off]
                else:
                    assert x.op_str==t["operands"],(hex(v),off,x.op_str,t["operands"])
            assert all(di[o//4].operands[-1].imm==stride for o in (68,80))
            actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(body)}
            assert actual=={e["offset"]:e["target"] for e in r["edges"]} and set(actual)==DEAD
            for e in r["edges"]:
                off=e["offset"];rec=e["binding"]
                assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and e["kind"]=="call"
                w,=struct.unpack_from("<I",body,off)
                assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
                assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
                assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            raw[v]=body;rows[v]=r
    assert set(raw)==ROOTS
    return raw,rows
def fixture(v,seed,body):
    mode=seed//2;stride=STRIDES[v]
    first=(0,SRC,SRC+stride,SRC+2*stride)[mode%4]
    result=(0,DST,DST+stride,DST+2*stride)[mode//4]
    args=[first,first,result,ALLOC]
    regions={p:bytes((j*13+seed*17+k*29+v)&255 for j in range(SIZE)) for k,p in enumerate((SRC,DST,ALLOC))}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,body,seed,args,regions,set(),set(),set(),set(),{},{},{},qargs={})
    expected=[v+o for o in (*range(0,40,4),*range(88,112,4),*range(152,164,4))]
    assert trace==expected and not set(trace)&{v+o for o in DEAD},(hex(v),trace,expected)
    assert not reads and not writes and not imm and not tls and not slot_reads and fpsr==0
    actual=u.reg_read(mc.ac.UC_ARM64_REG_X0);assert actual==result
    after={p:bytes(u.mem_read(p,SIZE)) for p in regions};assert after==regions
    vals=[v,seed,*args,actual,*[x for p in regions for x in regions[p]],*[x for p in after for x in after[p]]]
    return vals,dict(va=v,seed=seed,args=args,result=actual,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads)
def generate(i,out):
    out.mkdir()
    try:
        raw,rows=derive(i);cases=[]
        with (out/"empty_raw_copy_fixtures.txt").open("w") as f:
            f.write("gt403-empty-raw-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw[v]);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=prior.PARENT,source_rank_artifact=baseline.RANK,models=[dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v]),stride=STRIDES[v],inactive_edges=rows[v]["edges"]) for v in sorted(ROOTS)],rejected=[],closure_only=[],cases=cases)
        (out/"empty_raw_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} distinct roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
