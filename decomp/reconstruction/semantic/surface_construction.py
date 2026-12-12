#!/usr/bin/env python3
"""Concrete Surface/SurfaceAnim construction with original Boost null-pointee
control block initialization, standalone nonterminal replacement and successful
operator new. Exact vtables/RTTI, relocation and native trace. Synthetic malloc
returns an initialized disjoint region; no GPU resources, real heap, terminal
release, new-handler invocation or unwind."""
import argparse,hashlib,json,pathlib,struct,traceback
import custom_cow_string_families as cow
import string_surface_dependency_inspection as si
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
sd=rb.sd
NEW=0x1778ac4
SP=0xa16094
SURFACE=0xa4e78c
ANIM=0xa50fb4
ENABLE=0x9e7f68
OBJ=0x800100
CONTROL=0x900100
OLD=0xa00100
SENT_SLOT=31435528
SENT=32926080
ROOTS={NEW:0,SP:1,SURFACE:2,ANIM:3}
GRAPH={NEW:{24:"malloc"},SP:{32:NEW,180:ENABLE},SURFACE:{36:SP},ANIM:{16:SURFACE}}
DEAD={NEW:[32,48,72,108],SP:[184,188,200,204,212,220,224],SURFACE:[212,216]}
def canon(v):return json.loads(json.dumps(v))
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(data,rank,native,inspection,old):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    assert canon(si.scan(data,rank,old))=={k:v for k,v in inspection.items() if k not in ("previous_artifact","error_details_literal")}
    p=rb.Proof(image,text,symbols,rank,native);rows={r["va"]:r for r in inspection["bodies"]};raw={};bindings={};edges={}
    for v in (*ROOTS,ENABLE):
        r=rows[v];b=p.exact(r);raw[v]=b
        assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
        if v in ROOTS:p.new(r)
        else:assert native[v]["machine_lift"]=="generated" and not r["edges"] and not r["indirect"]
        active=GRAPH.get(v,{})
        assert set(active)|set(DEAD.get(v,[]))=={e["offset"] for e in r["edges"]}
        for e in r["edges"]:
            off=e["offset"];w,=struct.unpack_from("<I",b,off)
            assert w&0x7c000000==0x14000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==e["target"]
            assert e["kind"]==("call" if w&0x80000000 else "tail")
            if off not in active:continue
            t=active[off];rec=e["binding"];assert rec==mc.STUBS[e["target"]]
            if isinstance(t,str):assert rec["kind"]=="import_plt" and rec["symbol"]==t and rec["target_va"]==0
            else:assert rec["kind"]=="defined_plt" and rec["target_va"]==t and rec["symbol"] in [a for _,a in symbols[t]]
            at=rec["branch_va"];stub=image.file_bytes(at,16)
            assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            raw[at]=stub;bindings[at]=rec;edges[v+off]=rec
    types=unique_defined(image,"_ZTI")
    def got(v,ao,lo):
        w,=struct.unpack_from("<I",raw[v],ao);l,=struct.unpack_from("<I",raw[v],lo)
        assert w&0x9f000000==0x90000000 and l&0xffc00000==0xf9400000 and (l>>5)&31==w&31
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        return ((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
    def table(v,ao,lo,sym,store):
        slot=got(v,ao,lo);ref,=[r for r in rows[v]["candidate_relocated_adrp_ldr_references"] if r["adrp_offset"]==ao and r["load_offset"]==lo]
        gp=exact_pointer(image,slot,p.vt)
        assert gp and gp["binding"]!="external_symbol_identity" and gp["symbol"]==sym==ref["symbol"] and slot==ref["slot"]
        at=p.vt[sym]["va"];assert at==ref["symbol_va"] and p.vt[sym]["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        return dict(got=slot,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,store_offset=store)
    surface=table(SURFACE,40,48,"_ZTV7Surface",92)
    anim=table(ANIM,20,24,"_ZTV11SurfaceAnim",44)
    control=table(SP,36,40,"_ZTVN5boost6detail17sp_counted_impl_pINS_8signals26detail17trackable_pointeeEEE",60)
    path=p.path(anim["rtti"],surface["rtti"]);assert path
    assert got(SURFACE,44,52)==SENT_SLOT
    rel=relocation(image,SENT_SLOT);assert rel and rel.kind==1027 and rel.symbol==0 and rel.addend==SENT and image.segment(SENT,24)
    assert not image.overlaps_reloc(SENT,24)
    shared=dict(edges=edges,bindings=bindings,surface=surface,anim=anim,control=control,rtti_path=path,sentinel=dict(relocation=sd.gs.asdict(rel),target=SENT))
    return {v:dict(kind=k,aliases=rows[v]["aliases"]) for v,k in ROOTS.items()},raw,rows,shared
def fixture(va,d,seed,raw,s):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    obj=bytearray((seed*17+i*13)&255 for i in range(112));ctrl=bytearray((seed*7+i*19)&255 for i in range(64));old=bytearray((seed*11+i*3)&255 for i in range(32))
    prev=OLD if kind==1 and mode&1 else 0
    pointee=0xb00100+mode*8 if kind==1 and mode>=4 else 0
    count=(2,3,7,0x7ffffffe)[mode//2]
    sd.put(old,8,count,4);sd.put(old,12,11+mode,4)
    if kind==1:sd.put(obj,8,pointee,8);sd.put(obj,16,prev,8)
    eo=bytearray(obj);ec=bytearray(ctrl);eprev=bytearray(old);rd=set();wr=set()
    size=(0,1,3,8,24,31,48,64)[mode] if kind==0 else 24
    addr=CONTROL
    if kind:
        sd.put(ec,0,bias+s["control"]["point"],8);sd.put(ec,8,1,4);sd.put(ec,12,1,4);sd.put(ec,16,pointee,8)
        sd.put(eo,16,addr,8);rd|=sd.span(OBJ+16,8);wr|=sd.span(OBJ+16,8)|sd.span(addr,24)
        if prev:
            rd|=sd.span(OLD+8,4);wr|=sd.span(OLD+8,4);sd.put(eprev,8,count-1,4)
    if kind>=2:
        sd.put(eo,8,0,8);sd.put(eo,0,bias+s["surface"]["point"],8)
        sd.put(eo,24,0xffff,2);eo[28:44]=bytes(16);eo[48:64]=bytes(16)
        sd.put(eo,64,bias+SENT+24,8);sd.put(eo,72,0,4);sd.put(eo,76,0x101,2)
        wr|=sd.span(OBJ,24)|sd.span(OBJ+24,2)|sd.span(OBJ+28,16)|sd.span(OBJ+48,30)
        # +0x30 through +0x4d is contiguous: q0, sentinel, 32-bit zero, halfword.
    if kind==3:
        sd.put(eo,0,bias+s["anim"]["point"],8);sd.put(eo,80,0x100000001,8);sd.put(eo,88,0,8);wr|=sd.span(OBJ+80,16)
    regions={OBJ:bytes(obj),addr:bytes(ctrl),OLD:bytes(old)}
    args=[size] if kind==0 else [OBJ+8,pointee,OBJ+16] if kind==1 else [OBJ]
    closure={};slots={};bindings={};endpoints={};seen=set()
    def visit(v):
        if v in seen:return
        seen.add(v)
        if v!=va:closure[v]=raw[v]
        for off,t in GRAPH.get(v,{}).items():
            rec=s["edges"][v+off];at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec
            target=rec["target_va"]
            if isinstance(t,str):
                assert t=="malloc" and v==NEW and off==24
                target=0x23000000+at;endpoints[target]=rec
            slots[rec["slot_va"]]=target
            if not isinstance(t,str):visit(t)
    visit(va)
    if kind:slots[s["control"]["got"]]=s["control"]["table"]
    if kind>=2:slots[s["surface"]["got"]]=s["surface"]["table"];slots[SENT_SLOT]=SENT
    if kind==3:slots[s["anim"]["got"]]=s["anim"]["table"]
    rec,=endpoints.values();plan=[(NEW,NEW+24,rec["branch_va"],NEW+28,max(1,size),addr)]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(va,raw[va],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert fpsr==0 and not imm and not tls and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,len(obj)))==eo and bytes(u.mem_read(addr,len(ctrl)))==ec and bytes(u.mem_read(OLD,len(old)))==eprev
    assert slot_reads==sorted(x+i for x in slots for i in range(8)) and len(events)==1
    assert trace.count(NEW)==1 and trace.count(SP)==int(kind>=1) and trace.count(ENABLE)==int(kind>=1)
    assert trace.count(SURFACE)==int(kind>=2) and trace.count(ANIM)==int(kind==3)
    assert trace.count(SP+80)==int(bool(prev)) and trace.count(SP+88)==int(bool(prev))
    assert not set(trace)&{v+o for v,os in DEAD.items() for o in os}
    if kind==0:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==addr
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for v in endpoints:code[v]=(v,0xd65f03c0)
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if owner in seen and not owner<=nxt<owner+len(raw[owner]):
                assert s["edges"][pc]["branch_va"]==nxt
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    result=addr if kind==0 else 0
    vals=[va,seed,kind,size,pointee,prev,addr,bias+s["surface"]["point"],bias+s["anim"]["point"],bias+s["control"]["point"],bias+SENT+24,*obj,*ctrl,*old]
    out=[result,*eo,*ec,*eprev,max(1,size),addr]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,heap_import_events=events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    dep=tc.af.load_json(a.dependencies/"string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    from custom_string_allocation import load168
    desc,raw,rows,shared=derive(data,rank,load168(a.catalog),dep,cow.current(a.old))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"surface-construction-fixtures.txt").open("w") as f:
        f.write("gt403-surface-construction-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="SurfaceConstructionModel::"+("Allocate","ConstructControl","ConstructSurface","ConstructSurfaceAnim")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16634629881,inspection_artifact=tc.af.INSPECTION,dependency_artifact=16633439468,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"surface-construction-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==4 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","inspection","dependencies","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
