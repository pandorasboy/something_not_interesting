#!/usr/bin/env python3
"""Concrete AsyncResult D1/D2 and AsyncResultBase D1/D2, original getImpl,
pointer inequality, and both SmartPtr atomic release closures. Initialized
Internal receiver with null parent field and positive nonterminal reference
counts; no parent-detach/remove path, terminal release or unwind claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import refcounted_smartptr_destructors as rs
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd,af,CATALOG,current_catalog
from vector_capacity_families import asm
GROUP=rs.GROUP
BASE=0x143d608
INTERNAL=0x143e340
GET_IMPL=0x143ddfc
NE=0x151b694
DEREF=0x151bb0c
INNER_SMART=0x1511354
IMPL=0xa00100
OTHER=bs.OTHER
SIZE=128
HELPER_SHA="a4d6a7090cfd2010ca2bc5ea4ad7f8754466cb374ab9208186af7b8c7ce47b22"
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,rank,native,helpers):
    assert helpers==json.loads(json.dumps(rs.inspect_async(image,text,symbols))) and helpers["coverage_credit"]==0 and helpers["elf_sha256"]==mc.lift.SHA
    bd,br,brows,bex=rb.derive(image,text,symbols,rank,native)
    internal=bd[INTERNAL]["chain"][0]
    p=rb.Proof(image,text,symbols,rank,native);shared,raws,sharedrows,proof=bs.derive(image,text,symbols,rank)
    helper_rows={r["va"]:r for r in helpers["helpers"]};assert set(helper_rows)=={GET_IMPL,NE,DEREF}
    for v,r in helper_rows.items():
        b=p.exact(r);assert asm(b,v)==[tuple(x) for x in r["asm"]]
        raws[v]=b;assert native[v]["machine_lift"] or native[v]["semantic_model"]
    e,=helper_rows[GET_IMPL]["edges"];getter=e["binding"];assert getter["kind"]=="defined_plt" and getter["target_va"]==DEREF and e["offset"]==20 and getter==mc.STUBS[e["target"]]
    w,=struct.unpack_from("<I",raws[GET_IMPL],20);assert w&0xfc000000==0x94000000 and GET_IMPL+20+4*mc.lift.sign_value(w&0x3ffffff,26)==getter["branch_va"]
    assert asm(raws[GET_IMPL],GET_IMPL)==[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("ldr","x0, [x29, #0x18]"),("add","x0, x0, #8"),("bl",f"#0x{getter['branch_va']:x}"),("nop",""),("ldp","x29, x30, [sp], #0x20"),("ret","")]
    assert asm(raws[DEREF],DEREF)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("ldr","x0, [sp, #8]"),("ldr","x0, [x0]"),("add","sp, sp, #0x10"),("ret","")]
    assert asm(raws[NE],NE)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("str","x1, [sp]"),("ldr","x0, [sp, #8]"),("ldr","x1, [x0]"),("ldr","x0, [sp]"),("cmp","x1, x0"),("cset","w0, ne"),("uxtb","w0, w0"),("add","sp, sp, #0x10"),("ret","")]
    r=p.deps[BASE];p.new(r);b=p.exact(r);assert digest(b)=="7a037ce5f7563bbc2c096928bc25b9df17b23b2443f44487ab551830b224cf90" and len(b)==268
    base_vptr=p.vptr(r,b,20,24)
    es={e["offset"]:e["binding"] for e in r["edges"]}
    assert set(es)=={40,52,72,80,88,100,108,116,132,140,156,168,176,188,208,224,244,252}
    for k in es:assert p.binding(r,b,k)==es[k]
    assert es[40]["target_va"]==GET_IMPL and es[52]["target_va"]==NE and es[188]["target_va"]==INNER_SMART
    assert native[INNER_SMART]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose"
    assert shared[INNER_SMART]["kind"]==1
    common=dict(base_vptr=base_vptr,internal_vptr=internal,base_sha256=digest(b),getter=getter,base_get=es[40],base_ne=es[52],base_inner=es[188],inner_smart=shared[INNER_SMART],dead_calls=[k for k in es if k not in (40,52,188)],helper_rows=helpers["helpers"])
    raws[BASE]=b;desc={BASE:dict(kind=0)};rows={BASE:r};excluded=[];count=0
    g=p.groups[GROUP];assert len(g["members"])==149
    for r in g["members"]:
        es={e["offset"]:e["binding"] for e in r["edges"]}
        if es[52]["target_va"]!=BASE:continue
        count+=1;va=r["va"];p.new(r);b=p.exact(r);assert len(b)==112 and rb.normalized(b,20,24,list(es))==GROUP
        assert set(es)=={44,52,72,88,96} and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
        for k in es:assert p.binding(r,b,k)==es[k]
        member=es[44]["target_va"];assert native[member]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose" and shared[member]["kind"]==1
        try:
            v=p.vptr(r,b,20,24);path=p.path(v["rtti"],base_vptr["rtti"])
            if not path:raise ValueError("unproved_zero_offset_RTTI_path")
        except ValueError as e:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason=str(e)));continue
        raws[va]=b;rows[va]=r;desc[va]=dict(kind=1,outer_vptr=v,rtti_path=path,member=member,member_binding=es[44],member_sha256=digest(raws[member]),member_smart=shared[member],base_binding=es[52],dead_delete=es[72],dead_unwind=es[96])
    assert count==72 and len(desc)+len(excluded)==73
    return desc,raws,rows,common,excluded
def fixture(va,d,seed,raws,common):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;kind=d["kind"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));impl=bytearray((i*11+seed*7)&255 for i in range(SIZE));other=bytearray((i*7+seed*11)&255 for i in range(32))
    count=(2,3,7,17,0x7ffffffd,0x7ffffffe,0x7fffffff,31)[mode]
    ctrl=OTHER if kind and mode>=2 else 0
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
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=current_catalog(a.catalog)
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    helpers=af.load_json(a.helpers/"async-base-helper-inspection.json",HELPER_SHA)
    desc,raws,rows,common,excluded=derive(image,text,symbols,rank,native,helpers)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"async-result-destructors-fixtures.txt").open("w") as f:
        f.write("gt403-async-result-destructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raws,common) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raws[va]),body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],model="AsyncResultDestructorsModel::"+("DestroyResult" if d["kind"] else "DestroyBase"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,helper_artifact=16622010940,common=common,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="concrete primary zero-offset AsyncResult and base receiver; initialized nonnull Internal with exact null parent at +0x68; optional distinct member control and positive nonterminal refcounts; original atomic release/getImpl/pointer inequality, no parent-detach, terminal release, allocator, or unwind")
    (a.out/"async-result-destructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in excluded:print("excluded",hex(r["va"]),r["reason"])
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==len(desc) and len(models)+len(excluded)==73 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","helpers","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
