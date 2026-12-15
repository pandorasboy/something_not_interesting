#!/usr/bin/env python3
"""Actual D1-only AsyncResult<void*> destruction including original
AsyncResultBase null-parent closure and both original SmartPtr releases.
Exact same-owner primary slots, nonterminal positive counts; no parent-detach,
terminal release, allocator, unwind or concurrent behavior."""
import argparse,json,pathlib,struct,traceback
import string_member as sm
import async_result_destructors as ad
import refcounted_smartptr_destructors as rs
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from vector_capacity_families import asm
from deleting_wrapper_bulk import words
PARENT=sm.PARENT
ROOT=0x14527fc;ROOTS=(ROOT,);MEMBER=0x151fd28
BASE=ad.BASE;INTERNAL=ad.INTERNAL;GET_IMPL=ad.GET_IMPL;NE=ad.NE;DEREF=ad.DEREF;INNER_SMART=ad.INNER_SMART;IMPL=ad.IMPL;OTHER=ad.OTHER;SIZE=ad.SIZE
def read(i):
    current,defined,base,ledger,rank=sm.read(i)
    assert ROOT in defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert bs.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    helpers=json.loads(pinned(i/"helpers"/"async-base-helper-inspection.json",ad.HELPER_SHA))
    assert helpers==json.loads(json.dumps(rs.inspect_async(image,text,symbols))) and helpers["coverage_credit"]==0 and helpers["elf_sha256"]==mc.lift.SHA
    p=rb.Proof(image,text,symbols,rank,current);hp=rb.Proof(image,text,symbols,old,current)
    shared,raws,sharedrows,_=bs.derive(image,text,symbols,old)
    def exact(row):
        v=row["va"];b=p.exact(row)
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and ("name" not in row or current[v]["name"]==row["name"])
        if v in raws:assert raws[v]==b
        raws[v]=b;return b
    def binding(row,b,off):
        rec=p.binding(row,b,off);assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]] and words(image.file_bytes(rec["branch_va"],16))==rec["words"];return rec
    row=next(m for g in old["groups"] for m in g["members"] if m["va"]==INTERNAL)
    b=exact(row);internal=hp.vptr(row,b,16,20)
    assert INTERNAL in base and current[INTERNAL]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
    ir={r["va"]:r for r in helpers["helpers"]};assert set(ir)=={GET_IMPL,NE,DEREF}
    for v,row in ir.items():
        b=exact(row);assert v in base and asm(b,v)==[tuple(x) for x in row["asm"]]
    e,=ir[GET_IMPL]["edges"];getter=e["binding"];assert getter["kind"]=="defined_plt" and getter["target_va"]==DEREF and e["offset"]==20 and getter==mc.STUBS[e["target"]]
    w,=struct.unpack_from("<I",raws[GET_IMPL],20);assert w&0xfc000000==0x94000000 and GET_IMPL+20+4*mc.lift.sign_value(w&0x3ffffff,26)==getter["branch_va"]
    assert words(image.file_bytes(getter["branch_va"],16))==getter["words"] and getter["symbol"] in [a for _,a in symbols[DEREF]]
    row=p.deps[BASE];b=exact(row);assert len(b)==268 and bs.digest(b)=="7a037ce5f7563bbc2c096928bc25b9df17b23b2443f44487ab551830b224cf90"
    base_vptr=p.vptr(row,b,20,24)
    assert BASE in base and current[BASE]["semantic_model"]=="AsyncResultDestructorsModel::DestroyBase"
    es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
    assert set(es)=={40,52,72,80,88,100,108,116,132,140,156,168,176,188,208,224,244,252} and es[40]["target_va"]==GET_IMPL and es[52]["target_va"]==NE and es[188]["target_va"]==INNER_SMART
    for v in (INNER_SMART,MEMBER):
        assert v in base and current[v]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose" and shared[v]["kind"]==1
        b=exact(sharedrows[v])
        for off,key in ((20,"exchange"),(44,"decref")):assert binding(sharedrows[v],b,off)==shared[v][key]
        for rec in (shared[v]["exchange"],shared[v]["decref"],shared[v]["decrement"]):
            assert rec["target_va"] in base and words(image.file_bytes(rec["branch_va"],16))==rec["words"]
    common=dict(base_vptr=base_vptr,internal_vptr=internal,base_sha256=bs.digest(raws[BASE]),getter=getter,base_get=es[40],base_ne=es[52],base_inner=es[188],inner_smart=shared[INNER_SMART],dead_calls=[k for k in es if k not in (40,52,188)],helper_rows=helpers["helpers"])
    row=next(r for r in p.groups[sm.GROUP]["members"] if r["va"]==ROOT);p.new(row);b=exact(row)
    es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
    assert len(b)==112 and rb.normalized(b,20,24,list(es))==sm.GROUP
    assert set(es)=={44,52,72,88,96} and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume" and es[44]["target_va"]==MEMBER and es[52]["target_va"]==BASE
    assert all(a.endswith("D1Ev") for a in row["aliases"]) and es[52]["symbol"].endswith("D2Ev")
    # D1-only exact entry; same-owner D1/D2 and D0 slot identity, not a guessed alias.
    owner=row["name"].rsplit("::~",1)[0]
    ref,=row["candidate_relocated_adrp_ldr_references"];assert (ref["adrp_offset"],ref["load_offset"])==(20,24)
    aw,lw=struct.unpack_from("<II",b,20)
    assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    got=((ROOT+20)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
    gp=rb.exact_pointer(image,got,p.vt);t=p.tables.get(owner)
    assert gp and t and t["rtti_evidence"]!="null_rtti" and gp["binding"]!="external_symbol_identity"
    assert gp["symbol"]==ref["symbol"]==t["vtable_symbol"] and p.vt[gp["symbol"]]["va"]==ref["symbol_va"]==t["vtable_va"]
    assert image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8) and t["address_point"]==t["vtable_va"]+16
    slots=[]
    for off,ends in ((0,("D1Ev","D2Ev")),(8,("D0Ev",))):
        slot=t["address_point"]+off;target,kind=image.defined_function(rb.relocation(image,slot),set(symbols))
        assert target is not None and current[target]["name"].rsplit("::~",1)[0]==owner and any(a.endswith(ends) and a[:-4] in [x[:-4] for x in row["aliases"]] for _,a in symbols[target])
        slots.append(dict(slot=slot,target=target,relocation_kind=kind,aliases=sorted(a for _,a in symbols[target])))
    assert struct.unpack_from("<II",b,28)==(0x91004021,0xf9000001)
    q=dict(owner=owner,got=got,table=t["vtable_va"],point=t["address_point"],rtti="_ZTI"+gp["symbol"][4:],relocation=gp,same_owner_slots=slots,store_offset=32,direct_D1_only=True)
    path=p.path(q["rtti"],base_vptr["rtti"]);assert path
    d=dict(kind=1,outer_vptr=q,rtti_path=path,member=MEMBER,member_binding=es[44],member_sha256=bs.digest(raws[MEMBER]),member_smart=shared[MEMBER],base_binding=es[52],dead_delete=es[72],dead_unwind=es[96])
    return d,raws,common,row
def fixture(va,d,seed,raws,common):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=(seed//2)%8;kind=d["kind"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));impl=bytearray((i*11+seed*7)&255 for i in range(SIZE));other=bytearray((i*7+seed*11)&255 for i in range(32))
    count=(2,3,7,17,0x7ffffffd,0x7ffffffe,0x7fffffff,31)[mode]
    ctrl=OTHER if kind and ((mode>=2) if seed<16 else mode%2==1) else 0
    initial=bias+(d["outer_vptr"]["point"] if kind else common["base_vptr"]["point"]);final=bias+common["base_vptr"]["point"]
    sd.put(obj,0,initial,8);sd.put(obj,8,IMPL,8)
    sd.put(impl,0,bias+common["internal_vptr"]["point"],8);sd.put(impl,8,count,4);sd.put(impl,0x68,0,8)
    sd.put(other,8,2+seed,4)
    if kind:sd.put(obj,16,ctrl,8)
    rd=sd.span(base+8,8)|sd.span(IMPL+0x68,8)|sd.span(IMPL+8,4);wr=sd.span(base,16)|sd.span(IMPL+8,4)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raws[rec["target_va"]]
    def smart(s,active):
        stub(s["exchange"])
        if active:stub(s["decref"]);stub(s["decrement"])
    for q in (common["base_vptr"],):slots[q["got"]]=q["table"]
    for rec in (common["base_get"],common["getter"],common["base_ne"],common["base_inner"]):stub(rec)
    smart(common["inner_smart"],True)
    if kind:
        q=d["outer_vptr"];slots[q["got"]]=q["table"]
        stub(d["member_binding"]);stub(d["base_binding"]);smart(d["member_smart"],bool(ctrl))
        rd|=sd.span(base+16,8);wr|=sd.span(base+16,8)
        if ctrl:rd|=sd.span(OTHER+8,4);wr|=sd.span(OTHER+8,4)
    expected=bytearray(obj);ei=bytearray(impl);ec=bytearray(other)
    sd.put(expected,0,final,8);sd.put(expected,8,0,8);sd.put(ei,8,count-1,4)
    if kind:
        sd.put(expected,16,0,8)
        if ctrl:sd.put(ec,8,sd.get(other,8,4)-1,4)
    regions={base:bytes(obj),IMPL:bytes(impl),OTHER:bytes(other)}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raws[va],seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected and bytes(u.mem_read(IMPL,SIZE))==ei and bytes(u.mem_read(OTHER,32))==ec
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(bs.DECREF)==trace.count(bs.DEC)==1+bool(ctrl) and bs.DECREF+60 not in trace
    assert trace.count(BASE)==trace.count(GET_IMPL)==trace.count(NE)==trace.count(DEREF)==trace.count(INNER_SMART)==1
    assert not set(trace)&{BASE+k for k in common["dead_calls"]}
    assert trace.index(BASE+32)<trace.index(GET_IMPL)<trace.index(NE)<trace.index(INNER_SMART)
    if kind:
        assert trace.count(d["member"])==1 and trace.index(va+32)<trace.index(d["member"])<trace.index(BASE)
        assert not set(trace)&{va+72,va+88,va+96}
    code={v+4*i:(v,w) for v,b in {va:raws[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==va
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
    vals=[va,seed,kind,ctrl,initial,final,bias+common["internal_vptr"]["point"],*obj,*impl,*other]
    out=[*expected,*ei,*ec]
    return vals+out,dict(seed=seed,bias=bias,control=ctrl,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out)

def generate(a):
    a.out.mkdir()
    try:d,raws,common,row=derive(a.inputs)
    except Exception:
        (a.out/"async_void_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];rejected=[]
    with (a.out/"async_void_fixtures.txt").open("w") as f:
        f.write("gt403-async-void-v1\n")
        try:
            for seed in range(32):
                vals,c=fixture(ROOT,d,seed,raws,common);cases.append(dict(va=ROOT,**c));print(*(f"{x:x}" for x in vals),file=f)
        except Exception:rejected.append(dict(va=ROOT,diagnostic=traceback.format_exc()))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=sm.baseline.CATALOG,source_delta_artifact=PARENT,models=[ROOT] if not rejected else [],descriptor=d,common=common,root_record=dict(va=ROOT,size=len(raws[ROOT]),aliases=row["aliases"],body_sha256=bs.digest(raws[ROOT]),words=words(raws[ROOT])),cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"async_void_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(report['models'])} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(cases)==32 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
