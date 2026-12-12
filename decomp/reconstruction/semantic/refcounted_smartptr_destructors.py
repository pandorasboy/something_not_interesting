#!/usr/bin/env python3
"""Concrete RefCountedObject-derived SmartPtr member destruction and direct
nonterminal decRefCount. Actual exchange and atomic decrement instructions,
no terminal dispatch, actual freeing, concurrent access or unwind."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd,af,CATALOG,current_catalog
from vector_capacity_families import asm
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
OTHER=bs.OTHER
SIZE=128
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,rank,native):
    bd,br,brows,bex=rb.derive(image,text,symbols,rank,native)
    p=rb.Proof(image,text,symbols,rank,native);ref=rb.REF;refd=bd[ref]["chain"][0]
    shared,raws,sharedrows,proof=bs.derive(image,text,symbols,rank)
    raws[ref]=br[ref];desc={};rows={};excluded=[]
    r=p.deps[bs.DECREF];p.new(r);b=p.exact(r);assert b==raws[bs.DECREF]
    rec=p.binding(r,b,20);assert rec["target_va"]==bs.DEC
    assert native[bs.DEC]["machine_lift"]
    desc[bs.DECREF]=dict(kind=0,decrement=rec,atomic_decrement_sha256=digest(raws[bs.DEC]))
    rows[bs.DECREF]=r
    g=p.groups[GROUP];count=0
    for r in g["members"]:
        es={e["offset"]:e["binding"] for e in r["edges"]}
        if es[52]["target_va"]!=ref:continue
        va=r["va"];p.new(r);b=p.exact(r);assert len(b)==112 and rb.normalized(b,20,24,list(es))==GROUP
        cur=es[44]["target_va"];off=16;wrappers=[]
        while cur not in shared and cur in p.deps:
            m=p.deps[cur];mb=p.exact(m)
            if len(mb) not in (28,32) or len(m["edges"])!=1:break
            rec=m["edges"][0]["binding"]
            if not rec or rec["kind"]!="defined_plt":break
            size=len(mb);call=size-12
            prefix=[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("ldr","x0, [x29, #0x18]")]
            if size==32:prefix.append(("add","x0, x0, #8"))
            if asm(mb,cur)!=prefix+[("bl",f"#0x{rec['branch_va']:x}"),("ldp","x29, x30, [sp], #0x20"),("ret","")]:break
            assert p.binding(m,mb,call)==rec and native[cur]["semantic_model"]=="FramedDelegationModel::defined_plt"
            off+=8 if size==32 else 0
            wrappers.append(dict(va=cur,binding=rec,body_sha256=digest(mb),offset=off));raws[cur]=mb
            cur=rec["target_va"]
        if cur not in shared or shared[cur]["kind"]!=1:continue
        count+=1
        assert native[cur]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose"
        for k in es:assert p.binding(r,b,k)==es[k]
        assert es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
        try:
            v=p.vptr(r,b,20,24);path=p.path(v["rtti"],refd["rtti"])
            if not path:raise ValueError("unproved_zero_offset_RTTI_path")
        except ValueError as e:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason=str(e)));continue
        raws[va]=b;rows[va]=r
        desc[va]=dict(kind=1,field=off,smart=cur,smart_descriptor=shared[cur],smart_sha256=digest(raws[cur]),wrappers=wrappers,member_binding=es[44],ref_binding=es[52],outer_vptr=v,ref_vptr=refd,rtti_path=path,dead_delete=es[72],dead_unwind=es[96])
    assert count==8 and len(desc)+len(excluded)==9
    return desc,raws,rows,excluded
def fixture(va,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;kind=d["kind"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));other=bytearray((i*7+seed*11)&255 for i in range(32))
    count=(2,3,7,17,0x7ffffffd,0x7ffffffe,0x7fffffff,31)[mode]
    rd=set();wr=set();slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raws[rec["target_va"]]
    if kind:
        field=d["field"];ctrl=OTHER if mode>=2 else 0
        sd.put(obj,0,bias+d["outer_vptr"]["point"],8);sd.put(obj,field,ctrl,8);sd.put(other,8,count,4)
        for q in (d["outer_vptr"],d["ref_vptr"]):slots[q["got"]]=q["table"]
        stub(d["member_binding"]);stub(d["ref_binding"])
        for w in d["wrappers"]:stub(w["binding"])
        s=d["smart_descriptor"];stub(s["exchange"])
        rd|=sd.span(base+field,8);wr|=sd.span(base,8)|sd.span(base+field,8)
        if ctrl:
            stub(s["decref"]);stub(s["decrement"]);rd|=sd.span(OTHER+8,4);wr|=sd.span(OTHER+8,4)
    else:
        field=8;ctrl=base;sd.put(obj,8,count,4);stub(d["decrement"]);rd=sd.span(base+8,4);wr=rd.copy()
    expected=bytearray(obj);ec=bytearray(other)
    if kind:
        sd.put(expected,0,bias+d["ref_vptr"]["point"],8);sd.put(expected,field,0,8)
        if ctrl:sd.put(ec,8,count-1,4)
    else:sd.put(expected,8,count-1,4)
    regions={base:bytes(obj),OTHER:bytes(other)}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raws[va],seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected and bytes(u.mem_read(OTHER,32))==ec
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(bs.DECREF)==trace.count(bs.DEC)==bool(ctrl) and bs.DECREF+60 not in trace
    if kind:
        assert trace.count(d["smart"])==trace.count(rb.REF)==1
        assert trace.count(d["smart_descriptor"]["exchange"]["target_va"])==1
        assert trace.index(va+d["outer_vptr"]["store_offset"])<trace.index(d["smart"])<trace.index(rb.REF+d["ref_vptr"]["store_offset"])
        assert not set(trace)&{va+72,va+88,va+96,rb.REF+48}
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
    vals=[va,seed,kind,field,ctrl,bias+d["outer_vptr"]["point"] if kind else 0,bias+d["ref_vptr"]["point"] if kind else 0,*obj,*other]
    out=[*expected,*ec]
    return vals+out,dict(seed=seed,bias=bias,control=ctrl,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out)
def inspect_async(image,text,symbols):
    # Inspection-only, not coverage. Two small previously unindexed helpers
    # and their direct defined dependencies; retain exact identities.
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));out={};todo=[(0x143ddfc,0),(0x151b694,0)]
    while todo:
        va,depth=todo.pop(0)
        if va in out:continue
        sizes={s for s,_ in symbols[va]};assert len(sizes)==1
        size=sizes.pop();assert 4<=size<=256 and size%4==0 and va+size<=nxt.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]
        b=image.file_bytes(va,size);edges=[]
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            if w&0x7c000000!=0x14000000:continue
            t=va+i*4+4*mc.lift.sign_value(w&0x3ffffff,26)
            if va<=t<va+size:continue
            rec=mc.STUBS.get(t);edges.append(dict(offset=i*4,target=t,binding=rec))
            if rec and rec["kind"]=="defined_plt" and depth<2:todo.append((rec["target_va"],depth+1))
        out[va]=dict(va=va,size=size,body_sha256=digest(b),aliases=sorted(a for _,a in symbols[va]),asm=asm(b,va),edges=edges)
    return dict(elf_sha256=mc.lift.SHA,coverage_credit=0,helpers=list(out.values()))
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=current_catalog(a.catalog)
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    desc,raws,rows,excluded=derive(image,text,symbols,rank,native)
    a.out.mkdir();models=[];rejected=[]
    (a.out/"async-base-helper-inspection.json").write_text(json.dumps(inspect_async(image,text,symbols),indent=2)+"\n")
    with (a.out/"refcounted-smartptr-destructors-fixtures.txt").open("w") as f:
        f.write("gt403-refcounted-smartptr-destructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raws) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raws[va]),body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],model="RefcountedSmartptrDestructorsModel::"+("Destroy" if d["kind"] else "DecRef"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="concrete primary zero-offset receiver and exact SmartPtr member path; null or positive nonterminal reference count, actual atomic exchange/decrement, ordered vptr stores; direct nonterminal decRefCount; no terminal virtual dispatch or unwind")
    (a.out/"refcounted-smartptr-destructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in excluded:print("excluded",hex(r["va"]),r["reason"])
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==len(desc) and len(models)+len(excluded)==9 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
