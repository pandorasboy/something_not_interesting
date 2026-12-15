#!/usr/bin/env python3
"""Independent direct-entry empty StatCardProfileFields uninitialized copy.
Equal source iterators, null or aligned initialized synthetic storage, no
element construction, allocation, unwind or nonempty-copy claim.
"""
import argparse,csv,json,pathlib,struct,traceback
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
mc=rb.mc
ROOT=0x160419c
CMP=0x1639f08
BASE=0x1661f78
ROOTS={ROOT}
PARENT=16886988731
PARENT_SHA="7d157cc0067694e1b04361f54714dc62e405aa9b2429d6cbef007f1c60820722"
PARENT_SUMMARY="bb92f950a79d67214657b281eb07478ae21a24ab48945f6fce526a62348a1e2d"
INSPECTION=16886476543
INS_SHA="647fc31551163f247898ee71b52a9afdc4445325fbacf5fe39bc11e1cf3bd589"
DEAD={44,56,72,80,132,140,144,160,164}
SRC=0x900100
DST=0xa00100
ALLOC=0xc00100
SIZE=256
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==70 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==2240
    assert summary["verified_union_count"]==30925 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and {CMP,BASE}<=base and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes()
    assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data)
    proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"post188-constructor-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and ins["source_catalog_artifact"]==baseline.CATALOG and ins["source_inventory_sha256"]==baseline.INV_SHA
    rows={r["va"]:r for r in ins["bodies"]}
    assert len(rows)==1090
    raw={}; bindings={}; slots={}; closure={}; dead=[]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    expected={ROOT:{104:CMP},CMP:{24:BASE,36:BASE},BASE:{}}
    for v,n in ((ROOT,180),(CMP,68),(BASE,20)):
        r=rows[v]; body=proof.exact(r);raw[v]=body
        assert v in defined and len(body)==n==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and len(r["aliases"])==1 and not image.overlaps_reloc(v,n)
        if v==ROOT:
            proof.new(r);assert "__uninitialized_copy_a" in r["name"] and "StatCardProfileFields" in r["name"]
        di=list(dis.disasm(body,v))
        assert len(di)*4==n and [[x.mnemonic,x.op_str] for x in di]==r["asm"]
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+n}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"]
            assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            w,=struct.unpack_from("<I",body,off)
            assert di[off//4].mnemonic=="bl" and w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            plt=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            assert plt==image.file_bytes(rec["branch_va"],16) and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            if v==ROOT and off in DEAD:
                dead.append(v+off);continue
            active[off]=rec["target_va"];bindings[v,off]=rec
            assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
            slots[rec["slot_va"]]=rec["target_va"];closure[rec["branch_va"]]=plt
        assert active==expected[v]
        if v!=ROOT:closure[v]=body
    assert set(dead)=={ROOT+o for o in DEAD} and len(slots)==2
    return raw,bindings,slots,closure,dead,rows
def fixture(seed,raw,bindings,slots,closure,dead):
    mode=seed//2
    # Equal iterators at null, begin, or one-past a 120-byte element.
    first=(0,SRC,SRC+120,SRC+240)[mode%4]
    result=(0,DST,DST+120,DST+240)[mode//4]
    args=[first,first,result,ALLOC]
    regions={p:bytes((j*13+seed*17+k*29)&255 for j in range(SIZE)) for k,p in enumerate((SRC,DST,ALLOC))}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(ROOT,raw[ROOT],seed,args,regions,set(),set(),set(),set(),{},closure,slots,qargs={})
    def seq(v,start,end):return list(range(v+start,v+end+4,4))
    def plt(v,o):return seq(bindings[v,o]["branch_va"],0,12)
    expected=seq(ROOT,0,36)+seq(ROOT,96,104)+plt(ROOT,104)+seq(CMP,0,24)+plt(CMP,24)+seq(BASE,0,16)+seq(CMP,28,36)+plt(CMP,36)+seq(BASE,0,16)+seq(CMP,40,64)+seq(ROOT,108,124)+seq(ROOT,168,176)
    assert trace==expected and not set(trace)&set(dead),(trace,expected)
    assert not reads and not writes and not imm and not tls and fpsr==0
    assert slot_reads==sorted(a+j for a in slots for j in range(8))
    # Exact complete PC trace includes every original call, PLT transfer and return.
    actual=u.reg_read(mc.ac.UC_ARM64_REG_X0)
    assert actual==result
    after={p:bytes(u.mem_read(p,SIZE)) for p in regions}
    assert after==regions
    vals=[ROOT,seed,*args,actual,*[x for p in regions for x in regions[p]],*[x for p in after for x in after[p]]]
    return vals,dict(va=ROOT,seed=seed,args=args,result=actual,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads)
def generate(i,out):
    out.mkdir()
    try:
        raw,bindings,slots,closure,dead,rows=derive(i)
        cases=[]
        with (out/"empty_statcard_copy_fixtures.txt").open("w") as f:
            f.write("gt403-empty-statcard-copy-v1\n")
            for seed in range(32):
                vals,e=fixture(seed,raw,bindings,slots,closure,dead);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=[dict(va=ROOT,name=rows[ROOT]["name"],native_cases=32,body_sha256=rb.digest(raw[ROOT]))],rejected=[],closure_only=[],dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(raw[v]),edges=[dict(offset=o,binding=r) for (a,o),r in bindings.items() if a==v]) for v in sorted(raw)],cases=cases)
        (out/"empty_statcard_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print("1 distinct root, 32 native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
