#!/usr/bin/env python3
"""Actual String::InternalContent D1/D2, BasicString and custom COW
nonterminal destructor closure. Exact initialized empty storage and positive
surviving COW counts; original plain and exclusive-access paths. Synthetic
pthread presence selector, never invoked; no terminal disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import custom_cow_string_families as cc
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd;mc=rb.mc
PARENT=16869032331
PARENT_SHA="036e2f77456d5d74a1f51e28337e0d377796db156403f19934822172cfeeecbd"
PARENT_SUMMARY="717e8d2c485a6194d0c3031678d9955c41c84bc50a47aa1169951d4b81f0b91f"
INSPECTION=16867470740
INS_SHA="43ee53bd70fbc6e6eb11ad04200ecc61000743cddb4354c6531dcc109e08cc5b"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
INTERNAL=0x16ac7bc;BASIC=0x140b3fc;REF=rb.REF;ROOTS=(INTERNAL,);CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==213 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6816
    assert summary["verified_union_count"]==30761 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert INTERNAL in defined-base-set(ledger) and not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    old=cc.tc.af.load_json(i/"old"/"scale-family-evidence.json",cc.tc.af.INSPECT_SHA)
    dep=cc.tc.af.load_json(i/"dependencies"/"string-surface-dependency-inspection.json",cc.INSPECT_SHA)
    atomic=cc.tc.af.load_json(i/"atomic"/"string-cow-atomic-inspection.json",cc.ATOMIC_SHA)
    _,raw,oldrows,s=cc.derive(data,old,cc.current(i/"cow_catalog"),dep,atomic)
    image,text,symbols=sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"member-teardown-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and INTERNAL in ins["roots"]
    rows={r["va"]:r for r in ins["bodies"]};dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    assert cc.DTOR in base and current[cc.DTOR]["semantic_model"]=="CustomCowStringFamiliesModel::DestroyNonterminal"
    assert BASIC in base and current[BASIC]["semantic_model"]=="FramedDelegationModel::defined_plt"
    assert REF in base and current[REF]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
    row=next(r for r in p.groups[GROUP]["members"] if r["va"]==INTERNAL);p.new(row)
    b=p.exact(row);assert len(b)==112 and rb.normalized(b,20,24,[e["offset"] for e in row["edges"]])==GROUP
    q=p.vptr(row,b,20,24);r=p.deps[REF];br=p.exact(r);qr=p.vptr(r,br,16,20)
    assert q["point"]==s["internal"]["point"] and qr["point"]==s["ref"]["point"]
    path=p.path(q["rtti"],qr["rtti"]);assert path
    es={e["offset"]:p.binding(row,b,e["offset"]) for e in row["edges"]}
    assert set(es)=={44,52,72,88,96} and es[44]["target_va"]==BASIC and es[52]["target_va"]==REF and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
    assert struct.unpack_from("<I",b,40)[0]==0x91004000 and es[44]["symbol"].endswith("D1Ev") and es[52]["symbol"].endswith("D2Ev")
    assert p.binding(r,br,48)["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
    # Cross-check exact inspection bodies and original PLT relocations.
    for v,z in ((INTERNAL,b),(REF,br),(BASIC,p.exact(rows[BASIC])),(cc.DTOR,raw[cc.DTOR])):
        rr=rows[v];assert rb.digest(z)==rr["body_sha256"] and [[x.mnemonic,x.op_str] for x in dis.disasm(z,v)]==rr["asm"]
        raw[v]=z
    rr=rows[BASIC];assert len(raw[BASIC])==28 and [e["offset"] for e in rr["edges"]]==[16] and rr["asm"][3]==["ldr","x0, [x29, #0x18]"]
    rec=p.binding(dict(rr,edges=[dict(e,kind="call") for e in rr["edges"]]),raw[BASIC],16);assert rec["target_va"]==cc.DTOR
    graph={**cc.GRAPH,INTERNAL:{44:BASIC,52:REF},BASIC:{16:cc.DTOR},REF:{}}
    edges=dict(s["edges"]);bindings=dict(s["bindings"])
    for v,off,e in ((INTERNAL,44,es[44]),(INTERNAL,52,es[52]),(BASIC,16,rec)):
        t=e["target_va"];at=e["branch_va"];assert e["symbol"] in [a for _,a in symbols[t]] and words(image.file_bytes(at,16))==e["words"]
        raw[at]=image.file_bytes(at,16);bindings[at]=e;edges[v+off]=dict(target=t,branch=at,record=e)
    dead={**s["dead_edges"],INTERNAL:[dict(offset=x) for x in (72,88,96)],REF:[dict(offset=48)]}
    s.update(edges=edges,bindings=bindings,dead_edges=dead,destructor=q,base_destructor=qr,destructor_rtti_path=path)
    return raw,s,graph
def fixture(seed,raw,s,graph):
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    sent=bias+cc.SENT;empty=mode<4;rp=sent if empty else cc.REP
    data=rp+24;sel=bias+0x25000000 if mode&1 else 0
    count=(1,2,7,29,127,255,0x7ffffffd,0x7ffffffe)[mode%8]
    obj=bytearray((i*13+seed*17)&255 for i in range(32))
    sd.put(obj,0,bias+s["destructor"]["point"],8);sd.put(obj,8,0,4);sd.put(obj,16,data,8)
    rep=bytearray((i*3+seed*19)&255 for i in range(64))
    length=mode+1
    sd.put(rep,0,length,8);sd.put(rep,8,32,8);sd.put(rep,16,count,4);rep[24+length]=0
    sb=bytes(32);eo=bytearray(obj);er=bytearray(rep)
    sd.put(eo,0,bias+s["base_destructor"]["point"],8)
    if not empty:sd.put(er,16,count-1,4)
    regions={cc.OBJ:bytes(obj),cc.REP:bytes(rep),sent:sb,bias+cc.GOT:sel.to_bytes(8,"little")}
    rd=sd.span(cc.OBJ+16,8);wr=sd.span(cc.OBJ,8)
    if not empty:rd|=sd.span(cc.REP+16,4)|sd.span(bias+cc.GOT,8);wr|=sd.span(cc.REP+16,4)
    closure={};slots={cc.SENT_SLOT:cc.SENT};bindings={}
    for q in (s["destructor"],s["base_destructor"]):slots[q["got"]]=q["table"]
    seen=set()
    def visit(v):
        if v in seen:return
        seen.add(v)
        if v!=INTERNAL:closure[v]=raw[v]
        for off,target in graph.get(v,{}).items():
            e=s["edges"][v+off];assert e["target"]==target
            rec=e["record"]
            if rec:
                at=e["branch"];closure[at]=raw[at];bindings[at]=rec
                assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==target
                slots[rec["slot_va"]]=target
            visit(target)
    visit(INTERNAL)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(INTERNAL,raw[INTERNAL],seed,[cc.OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not imm and not tls and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(cc.OBJ,32))==eo and bytes(u.mem_read(cc.REP,64))==er and bytes(u.mem_read(sent,32))==sb and bytes(u.mem_read(bias+cc.GOT,8))==regions[bias+cc.GOT]
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    stores=[INTERNAL+s["destructor"]["store_offset"],REF+s["base_destructor"]["store_offset"]]
    assert [pc for pc in trace if pc in stores]==stores
    events=[INTERNAL,BASIC,cc.DTOR,0x155e70c,0x155e72c,cc.DISPOSE,cc.EMPTY]+([] if empty else [cc.EXCHANGE,cc.SELECTOR,0x14066a8 if sel else 0x1406704])+[REF]
    assert [pc for pc in trace if pc in set(events)]==events
    assert not set(trace)&{v+e["offset"] for v,es in s["dead_edges"].items() for e in es}
    code={v+4*i:(v,w) for v,b in {INTERNAL:raw[INTERNAL],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:
                assert s["edges"][pc]["branch"]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    inputs=[INTERNAL,seed,bias+s["base_destructor"]["point"],sent,cc.REP,int(bool(sel)),*obj,*rep]
    result=[*u.mem_read(cc.OBJ,32),*u.mem_read(cc.REP,64)]
    return dict(va=INTERNAL,seed=seed,empty=empty,selector=int(bool(sel)),trace=trace,events=events,vptr_stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,inputs=inputs,result=result)
def generate(a):
    a.out.mkdir()
    try:
        raw,s,graph=derive(a.inputs)
        cases=[fixture(j,raw,s,graph) for j in range(CASES)]
    except Exception:
        (a.out/"internal_content_failure.txt").write_text(traceback.format_exc());raise
    with (a.out/"internal_content_fixtures.txt").open("w") as f:
        f.write("gt403-internal-content-v1\n")
        for c in cases:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=list(ROOTS),common=s,graph=graph,cases=cases,rejected=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"internal_content_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print("1 root, 32 native cases, 0 rejects")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
