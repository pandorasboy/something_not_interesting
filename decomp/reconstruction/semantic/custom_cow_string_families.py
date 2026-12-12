#!/usr/bin/env python3
"""Custom COW string copy/retain/nonterminal disposal and InternalContent construction.
Exact shared nonnegative nonoverflowing COW counts and initialized empty sentinel;
both original single-threaded and exclusive-access helper paths. Synthetic
pthread_create presence selector, never invoked. No leaked clone, terminal
destruction, allocation, actual concurrent execution or unwind claims."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import string_surface_dependency_inspection as si
import string_cow_atomic_inspection as ai
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
import particle_ownership as po
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
sd=rb.sd
INSPECT_SHA=ai.PREVIOUS_SHA
ATOMIC_SHA="b3fb419fd51876dbddd3a7e58b0a930c2413c8410e68b1fb765b0bd8b23bf18f"
INTERNAL=0x1447218
COPY=0x1511f3c
GRAB=0x155e7f0
RETAIN=0x15b5c04
DISPOSE=0x155e764
DTOR=0x1511ef8
REF=0x14061c8
ROOT=0x14061b8
EMPTY=0x15b5b44
SENT=32643200
SENT_SLOT=31431120
GOT=0x1dfad80
ADD=0x14067bc
EXCHANGE=0x140676c
SELECTOR=0x1406688
OBJ=0x800100
SRC=0x900100
REP=0xa00100
ALLOC=0xb00100
ROOTS={RETAIN:0,GRAB:1,COPY:2,INTERNAL:3,DISPOSE:4,DTOR:5}
# Exact allowed active call edges; excluded clone/destroy/unwind branches
# are deliberately not mapped and cannot pass native replay.
GRAPH={
 RETAIN:{12:EMPTY,72:ADD,80:0x15b5dfc},
 GRAB:{24:0x15b5be4,56:0x15b5bcc,76:RETAIN},
 COPY:{28:0x155e70c,48:0x155e72c,64:0x155e72c,80:GRAB,100:0x155e72c,116:0x155e860},
 INTERNAL:{24:REF,60:0x140b418},
 DISPOSE:{16:EMPTY,76:EXCHANGE},
 DTOR:{20:0x155e70c,40:0x155e72c,52:DISPOSE},
 REF:{16:ROOT},0x140b418:{24:COPY},0x155e70c:{16:0x155e984},
 0x155e72c:{28:0x155e7dc},0x155e860:{28:0x155e7dc},
 ADD:{16:SELECTOR,48:0x14066d8,64:0x1406740},
 EXCHANGE:{16:SELECTOR,48:0x14066a8,64:0x1406704},
}
digest=rb.digest
def canon(v):return json.loads(json.dumps(v))
def current(path):
    s=tc.af.load_json(path/"catalog-summary.json",si.SUMMARY_SHA)
    assert s["elf_sha256"]==mc.lift.SHA and s["unique_modeled_dynamic_starts"]==27606
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==si.INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,native,inspection,atomic):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    assert canon(si.scan(data,rank,native))=={k:v for k,v in inspection.items() if k not in ("previous_artifact","error_details_literal")}
    assert canon(ai.scan(data,inspection))==atomic and not atomic["excluded"]
    p=rb.Proof(image,text,symbols,rank,native)
    rows={r["va"]:r for r in inspection["bodies"]};ar={r["va"]:r for r in atomic["bodies"]}
    pending=set(ROOTS);seen=set()
    while pending:
        v=pending.pop()
        if v in seen:continue
        seen.add(v);pending.update(GRAPH.get(v,{}).values())
    assert len(ar)==7 and set(ar)<=seen
    raw={};bindings={};edges={};dead={}
    for v in sorted(seen):
        r=ar[v] if v in ar else rows[v]
        b=image.file_bytes(v,r["size"])
        if v in ar:
            assert v not in symbols and r["fde_evidence"] and r["fde_evidence"]["size"]==len(b)
        else:
            assert b==p.exact(r)
            if v in ROOTS:p.new(r)
            else:assert native[v]["machine_lift"] or native[v]["semantic_model"]
        assert digest(b)==r["body_sha256"] and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        raw[v]=b
        active=GRAPH.get(v,{})
        assert set(active)<=set(e["offset"] for e in r["edges"])
        dead[v]=[]
        for e in r["edges"]:
            off=e["offset"];w,=struct.unpack_from("<I",b,off)
            assert w&0xfc000000==0x94000000 and e["kind"]=="call" and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==e["target"]
            if off not in active:
                assert v in (GRAB,DISPOSE,INTERNAL)
                dead[v].append(e);continue
            target=active[off];rec=e["binding"]
            if rec is None:
                assert v==RETAIN or v==DISPOSE or v in ar
                assert target==e["target"] and target in ar
                edges[v+off]=dict(target=target,branch=target,record=None)
            else:
                assert rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [s for _,s in symbols[target]]
                at=rec["branch_va"];stub=image.file_bytes(at,16)
                assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
                raw[at]=stub;bindings[at]=rec
                edges[v+off]=dict(target=target,branch=at,record=rec)
    assert {v:[e["offset"] for e in ds] for v,ds in dead.items() if ds}=={INTERNAL:[76,84],DISPOSE:[108],GRAB:[96]}
    def got(v,ao):
        aw,lw=struct.unpack_from("<II",raw[v],ao)
        assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and (lw>>5)&31==aw&31
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        return ((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
    assert got(EMPTY,4)==SENT_SLOT
    rel=relocation(image,SENT_SLOT);assert rel and rel.kind==1025 and rel.addend==0
    sym=image.symbols[rel.symbol]
    assert sym["name"]=="_ZNSbIcSt11char_traitsIcEN11ubiservices18ContainerAllocatorIcEEE4_Rep20_S_empty_rep_storageE" and sym["section"]!=0 and sym["va"]==SENT and image.segment(SENT,24) and not image.overlaps_reloc(SENT,24)
    sentinel=dict(relocation=sd.gs.asdict(rel),symbol=sym)
    assert got(SELECTOR,4)==GOT
    selector=po.selector_proof(image)
    types=unique_defined(image,"_ZTI")
    def point(v,ao,owner):
        slot=got(v,ao);gp=exact_pointer(image,slot,p.vt)
        assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=p.vt[sym];at=tab["va"]
        assert ed.virt.demangle([sym])[sym]=="vtable for "+owner and tab["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        assert struct.unpack_from("<II",raw[v],ao+8)==(0x91004021,0xf9000001)
        return dict(owner=owner,got=slot,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr)
    internal=point(INTERNAL,32,"ubiservices::String::InternalContent");ref=point(REF,24,"ubiservices::RefCountedObject")
    path=p.path(internal["rtti"],ref["rtti"]);assert path
    shared=dict(edges=edges,bindings=bindings,dead_edges={v:e for v,e in dead.items() if e},sentinel=sentinel,selector=selector,internal=internal,ref=ref,rtti_path=path,fde_bodies=atomic["bodies"])
    desc={v:dict(kind=k,body_sha256=rows[v]["body_sha256"],aliases=rows[v]["aliases"]) for v,k in ROOTS.items()}
    return desc,raw,rows,shared
def fixture(va,d,seed,raw,s):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    sent=bias+SENT;empty=mode<2;rp=sent if empty else REP
    data=rp+24;sel=bias+0x25000000 if mode&1 else 0
    # Valid initialized disjoint COW storage; no clone/terminal paths.
    count=(1,2,1,2,7,29,0x7ffffffd,0x7ffffffe)[mode]
    obj=bytearray((i*13+seed*17)&255 for i in range(32))
    src=bytearray((i*7+seed*11)&255 for i in range(16))
    rep=bytearray((i*3+seed*19)&255 for i in range(64))
    length=mode+1
    sd.put(rep,0,length,8);sd.put(rep,8,32,8);sd.put(rep,16,count,4);rep[24+length]=0
    sd.put(src,0,data,8)
    # The writable empty storage is an explicit zeroed synthetic overlay,
    # backed by exact symbol/relocation identity, not a loader snapshot.
    sb=bytes(32)
    eo=bytearray(obj);er=bytearray(rep)
    if kind==2:sd.put(eo,0,data,8)
    if kind==3:
        sd.put(eo,0,bias+s["internal"]["point"],8);sd.put(eo,8,0,4);sd.put(eo,16,data,8)
    if not empty:sd.put(er,16,count+(1 if kind<4 else -1),4)
    regions={OBJ:bytes(obj),SRC:bytes(src),REP:bytes(rep),sent:sb,ALLOC:bytes(16),bias+GOT:sel.to_bytes(8,"little")}
    rd=set();wr=set()
    if kind in (2,3,5):rd|=sd.span(SRC,8)
    if kind in (1,2,3):rd|=sd.span(rp+16,4)
    if not empty:rd|=sd.span(REP+16,4)|sd.span(bias+GOT,8);wr|=sd.span(REP+16,4)
    if kind==2:wr|=sd.span(OBJ,8)
    if kind==3:wr|=sd.span(OBJ,12)|sd.span(OBJ+16,8)
    args=([rp] if kind==0 else [rp,ALLOC,ALLOC+8] if kind==1 else [OBJ,SRC] if kind in (2,3) else [rp,ALLOC] if kind==4 else [SRC])
    closure={};slots={SENT_SLOT:SENT};bindings={}
    if kind==3:
        for q in (s["internal"],s["ref"]):slots[q["got"]]=q["table"]
    seen=set()
    def visit(v):
        if v in seen:return
        seen.add(v)
        if v!=va:closure[v]=raw[v]
        for off,target in GRAPH.get(v,{}).items():
            e=s["edges"][v+off];assert e["target"]==target
            rec=e["record"]
            if rec:
                at=e["branch"];closure[at]=raw[at];bindings[at]=rec
                assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==target
                slots[rec["slot_va"]]=target
            visit(target)
    visit(va)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not imm and not tls and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,32))==eo and bytes(u.mem_read(REP,64))==er and bytes(u.mem_read(SRC,16))==src
    assert bytes(u.mem_read(sent,32))==sb and bytes(u.mem_read(ALLOC,16))==regions[ALLOC] and bytes(u.mem_read(bias+GOT,8))==regions[bias+GOT]
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(EMPTY)==1 and trace.count(SELECTOR)==int(not empty)
    assert trace.count(ADD)==int(not empty and kind<4) and trace.count(EXCHANGE)==int(not empty and kind>=4)
    assert trace.count(0x14066d8)==int(not empty and kind<4 and bool(sel)) and trace.count(0x1406740)==int(not empty and kind<4 and not sel)
    assert trace.count(0x14066a8)==int(not empty and kind>=4 and bool(sel)) and trace.count(0x1406704)==int(not empty and kind>=4 and not sel)
    assert trace.count(REF)==trace.count(ROOT)==int(kind==3)
    assert not set(trace)&{v+e["offset"] for v,es in s["dead_edges"].items() for e in es}
    result=data if kind in (0,1) else 0
    if kind in (0,1):assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==result
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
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
    inputs=[va,seed,kind,sent,REP,rp,bias+s["internal"]["point"],int(bool(sel)),*obj,*src,*rep]
    out=[result,*eo,*src,*er]
    return inputs+out,dict(seed=seed,bias=bias,empty=empty,selector=sel,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=inputs,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    dep=tc.af.load_json(a.dependencies/"string-surface-dependency-inspection.json",INSPECT_SHA)
    atomic=tc.af.load_json(a.atomic/"string-cow-atomic-inspection.json",ATOMIC_SHA)
    desc,raw,rows,shared=derive(data,rank,current(a.catalog),dep,atomic)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"custom-cow-string-families-fixtures.txt").open("w") as f:
        f.write("gt403-custom-cow-string-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="CustomCowStringFamiliesModel::"+("Retain","Grab","Copy","ConstructInternalContent","DisposeNonterminal","DestroyNonterminal")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=si.CATALOG,inspection_artifact=tc.af.INSPECTION,dependency_artifact=16633439468,atomic_artifact=16633852276,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"custom-cow-string-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==6 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","dependencies","atomic","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
