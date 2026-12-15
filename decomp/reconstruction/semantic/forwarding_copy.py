#!/usr/bin/env python3
"""Actual forwarding copy constructors: distinct source and destination,
positive uncontended controls, empty null-storage int vectors. No heap,
unwind, arbitrary layout or concurrency claim. Closure-only helpers not credited."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16870452523
PARENT_SHA="7d4b988d557e047ac0363847dfc0f15e24455d3aef5c39a1d95b386f937aa167"
PARENT_SUMMARY="a15c9b9b2183e0548586cbb67295e6565ae9b71b1cd6037572e1ccdc2aa15d5f"
INSPECTION=16871445324
INS_SHA="1dae48a2c72c0b566972fc92915a8a4ea8460c003e031dd5f2547b604e16c569"
BATCH=0x15113fc
INNER=0x1407a48
ABASE=0x1407a04
EVENT=0x149dbd4
REF=0x1406200
CAS=0x140614c
EVENTS=(0x14a5c4c,0x14a8278,0x14a8c0c)
ROOTS=(BATCH,EVENT,*EVENTS)
SOURCE=0x900100
CTRL=(0xa00100,0xb00100)
SIZE=128
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==216 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6912
    assert summary["verified_union_count"]==30764 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert set(ROOTS)<=defined-base-set(ledger) and not (base|set(ledger)|set(ROOTS))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"forwarding-constructor-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and len(ins["roots"])==29 and len(ins["bodies"])==764
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==764
    assert set(ROOTS)-{EVENT}<=set(ins["roots"])
    group=proof.groups["336248a282a9bce8299934014289c09dc14d4d02a3c176e77a72e7fd244d6d06"]
    assert set(ROOTS)-{EVENT}<={r["va"] for r in group["members"]}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set();points={}
    # Active calls are fixed by typed constructor and empty-vector paths;
    # every other original external edge is verified but not mapped.
    skip={INNER:{88,96},EVENT:{220,240,256,264},0x153f6cc:{152,160},0x15e174c:{36},0x1591720:{44,56,72,80,132,140,144,160,164}}
    spec={BATCH:(INNER,),INNER:(ABASE,0x151138c),ABASE:(0x151131c,),EVENT:(REF,0x1443348,0x1443348,0x149db94),**{v:(EVENT,) for v in EVENTS}}
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"]
        assert [[x.mnemonic,x.op_str] for x in dis.disasm(b,v)]==r["asm"]
        actual={}
        for x in dis.disasm(b,v):
            if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b):
                actual[x.address-v]=x.operands[0].imm
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];all_edges={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert bytes.fromhex("".join(bytes.fromhex(w)[::-1].hex() for w in rec["words"]))==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            all_edges[off]=rec
            if off in skip.get(v,set()):dead.add(v+off)
            else:active.append(rec)
        assert skip.get(v,set())<=set(all_edges)
        if v in spec:assert tuple(e["target_va"] for e in active)==spec[v],(hex(v),active)
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in ROOTS:visit(v)
    # Exact C1/C2 aliases, with a different argument type for BATCH.
    for v in ROOTS+(INNER,ABASE,REF):
        aliases=rows[v]["aliases"];assert len(aliases)==2 and aliases[0].replace("C1E","C2E",1)==aliases[1]
    assert rows[BATCH]["aliases"]==["_ZN11ubiservices16AsyncResultBatchIPNS_6FacadeEPvEC1ERKNS_11AsyncResultINS_3MapIS2_NS5_IS3_EEEEEE","_ZN11ubiservices16AsyncResultBatchIPNS_6FacadeEPvEC2ERKNS_11AsyncResultINS_3MapIS2_NS5_IS3_EEEEEE"]
    assert current[INNER]["semantic_model"]=="AsyncResultCopyFamiliesModel::CopyResult"
    assert 0x1591720 not in base|set(ledger) # closure-only in this batch
    types=rb.unique_defined(image,"_ZTI")
    for v,ao in {BATCH:32,INNER:36,ABASE:20,EVENT:36,REF:16,**{v:32 for v in EVENTS}}.items():
        b=raw[v];w,l=struct.unpack_from("<II",b,ao)
        assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=rb.exact_pointer(image,got,proof.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=proof.vt[sym];at=tab["va"];rt="_ZTI"+sym[4:]
        owner=rows[v]["name"].split("::"+("AsyncResultBatch" if v==BATCH else "AsyncResult" if v==INNER else "AsyncResultBase" if v==ABASE else "RefCountedObject" if v==REF else rows[v]["name"].split("::")[1])+"(",1)[0]
        assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner
        tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tab["size"]>=24 and at%8==0 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and tr and tr["binding"]!="external_symbol_identity" and rt in proof.types
        assert struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        points[v]=dict(got=got,table=at,point=at+16,rtti=rt,owner=owner,relocation=gp,rtti_relocation=tr,store=ao+12)
    paths=[proof.path(points[a]["rtti"],points[b]["rtti"]) for a,b in [(BATCH,INNER),(INNER,ABASE),(EVENT,REF),*((v,EVENT) for v in EVENTS)]]
    assert all(paths)
    return raw,edges,dead,points,paths,rows
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    batch=v==BATCH
    chain=[ABASE,INNER,BATCH] if batch else [REF,EVENT]+([v] if v!=EVENT else [])
    offsets=(8,16) if batch else (32,48)
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));src=bytearray((i*11+seed*7)&255 for i in range(SIZE))
    ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    counts=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31,3,5,11,101,0x10000,0x100000,0x7ffffffd,99)
    ptrs=[CTRL[j] if mode&(1<<j) else 0 for j in range(2)]
    for j,c in enumerate(ctrls):
        sd.put(c,8,max(1,counts[mode]-j),4);sd.put(src,offsets[j],ptrs[j],8)
    sourcepoint=bias+points[INNER if batch else EVENTS[0] if v==EVENT else v]["point"]
    final=bias+points[v]["point"];sd.put(src,0,sourcepoint,8)
    if not batch:
        sd.put(src,8,1+mode,4);sd.put(src,40,mode&1,1);src[56:80]=bytes(24)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls];sd.put(want,0,final,8)
    rd=set();wr=sd.span(base,8)
    for j,ptr in enumerate(ptrs):
        off=offsets[j];sd.put(want,off,ptr,8);rd|=sd.span(SOURCE+off,8)|sd.span(base+off,8);wr|=sd.span(base+off,8)
        if ptr:rd|=sd.span(ptr+8,4);wr|=sd.span(ptr+8,4);sd.put(wc[j],8,sd.get(wc[j],8,4)+1,4)
    if not batch:
        sd.put(want,8,0,4);wr|=sd.span(base+8,4)
        for off,n in ((16,16),(40,1),(44,4)):
            want[off:off+n]=src[off:off+n];rd|=sd.span(SOURCE+off,n);wr|=sd.span(base+off,n)
        want[56:80]=bytes(24);wr|=sd.span(base+56,24);rd|=sd.span(SOURCE+56,16)|sd.span(base+56,8)
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS and not any(ptrs):continue
            plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    for at in chain:
        q=points[at];slots[q["got"]]=q["table"]
    regions={base:bytes(obj),SOURCE:bytes(src),**{p:bytes(c) for p,c in zip(CTRL,ctrls)}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SOURCE,SIZE))==src
    for p,c in zip(CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(CAS)==sum(bool(p) for p in ptrs) and not set(trace)&dead
    stores=[at+points[at]["store"] for at in chain]
    assert [pc for pc in trace if pc in stores]==stores
    assert all(trace.count(at)==1 for at in chain)
    if not batch:
        assert trace.count(0x1443348)==2 and trace.count(0x151cfd0)==2 and trace.count(0x1591720)==trace.count(0x15e174c)==1
    code={at+4*i:(at,w) for at,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[v,seed,sourcepoint,final,*obj,*src,*ctrls[0],*ctrls[1]];out=[*want,*src,*wc[0],*wc[1]]
    return vals+out,dict(va=v,seed=seed,trace=trace,stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,inputs=vals,result=out)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,points,paths,rows=derive(i)
        cases=[];models=[]
        with (out/"forwarding_copy_fixtures.txt").open("w") as f:
            f.write("gt403-forwarding-copy-v1\n")
            for v in ROOTS:
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],points=points,paths=paths,dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"forwarding_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
