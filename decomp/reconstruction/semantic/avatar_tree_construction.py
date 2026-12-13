#!/usr/bin/env python3
"""Typed map and avatar constructor closure with successful bounded allocation.
Exact local PLT and GLOB_DAT evidence, non-dynamic FDE insertion/rotation/
iterator bodies, immutable nine-pair avatar initializer. No real allocator,
arbitrary tree lifetime, exceptions, deallocation, or complete class ABI.
"""
import argparse,json,pathlib,re,struct,subprocess,traceback
import avatar_transform as at
import game_render_state_inspection as gi
import game_render_state_models as gm
import http_default_construction as hd
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
from scalar_state_dispose import mc,span,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

MAP=0xfcf4ec
AVATAR=0xfcf454
GENERIC=0xff0718
HINT=0xfd0670
NEW=0x1778ac4
INSERT=0x17a7620
FDE=(INSERT,0x17a7300,0x17a7360,0x17a73c0,0x17a7480)
ROOTS={MAP:0,AVATAR:1,GENERIC:2}
GRAPH={MAP:{64:HINT,112:NEW},AVATAR:{96:MAP},GENERIC:{16:AVATAR}}
DIRECT={MAP:{144:INSERT},HINT:{76:0x17a7480,212:0x17a7480,256:0x17a73c0,392:0x17a7480},INSERT:{360:0x17a7360,396:0x17a7360,436:0x17a7300}}
DEAD={MAP:[204,212,216],AVATAR:[144,148],NEW:[32,48,72,108]}
OBJ=0x800100
SOURCE=0xa00100
NODE0=0xc00100
SIZE=0x160
NODES=9
CASES=32
LITERAL=0x180e940
TREE_SHA="42c406e473920d2c2f0b05d6f4a76238e23e2850300247f75f425e063eac9335"

def digest(b):return at.digest(b)
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def branch(va,w):
    assert w&0x7c000000==0x14000000
    return va+4*mc.lift.sign_value(w&0x3ffffff,26)

def derive(elf,data,rank,prior,current,inspection,tree):
    assert digest(data)==mc.lift.SHA
    assert gm.canon(gi.scan(data,rank,prior))=={k:v for k,v in inspection.items() if k!="avatar_initializer_list"}
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    rows={r["va"]:r for r in inspection["bodies"]};raw={};bindings={};calls={};fde=[]
    frames=subprocess.check_output(["readelf","--debug-dump=frames",str(elf)],text=True)
    records=[(int(a,16),int(b,16)) for a,b in re.findall(r"FDE[^\n]*pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)",frames)]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    for v in FDE:
        matches=[(a,b) for a,b in records if a<=v<b]
        assert len(matches)==1 and matches[0][0]==v,(hex(v),matches)
        start,end=matches[0]
        assert 4<=end-start<=1024 and start%4==end%4==0 and text[3]<=start<end<=text[3]+text[5]
        assert v not in symbols and current[v]["defined_symbol"]=="0"
        assert not any(start<b and a<end for a,b in records if (a,b)!=(start,end))
        assert not any(a<end and start<a+n for a,entries in symbols.items() for n,_ in entries if n)
        b=image.file_bytes(v,end-start);raw[v]=b
        assert len(list(dis.disasm(b,v)))*4==len(b)
        ext={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            if w&0x7c000000==0x14000000 and not start<=branch(v+4*i,w)<end:ext[4*i]=branch(v+4*i,w)
        assert ext==DIRECT.get(v,{}),(hex(v),ext)
        for off,target in ext.items():calls[v+off]=target
        fde.append(dict(va=v,extent=[v,end],extent_source="unique_eh_frame_FDE",body_sha256=digest(b),words=words(b),direct_edges=ext,coverage_credit=0))
    assert fde[0]["extent"]==tree["extent"] and fde[0]["words"]==tree["words"] and fde[0]["body_sha256"]==tree["body_sha256"]
    assert tree["coverage_credit"]==0 and tree["caller"]["site"]==MAP+144 and tree["caller"]["target"]==INSERT
    def stub(rec):
        v=rec["branch_va"];b=image.file_bytes(v,16)
        assert words(b)==rec["words"] and rec==mc.STUBS[v]
        if v in raw:assert raw[v]==b
        raw[v]=b;bindings[v]=rec
    for v in (*ROOTS,HINT,NEW):
        r=rows[v];b=p.exact(r);raw[v]=b;assert words(b)==r["words"]
        if v in ROOTS:p.new(r)
        else:assert current[v]["semantic_model"] or current[v]["machine_lift"]
        active=GRAPH.get(v,{})
        expected=set(active)|set(DIRECT.get(v,{}))|set(DEAD.get(v,[]))|({24} if v==NEW else set())
        assert expected=={e["offset"] for e in r["edges"]}
        for off,target in active.items():
            rec=p.binding(r,b,off)
            assert rec["target_va"]==target and rec["symbol"] in [a for _,a in symbols[target]]
            stub(rec);calls[v+off]=rec["branch_va"]
        for off,target in DIRECT.get(v,{}).items():
            e,=[e for e in r["edges"] if e["offset"]==off]
            assert e["binding"] is None and e["target"]==target and target in FDE
            assert branch(v+off,struct.unpack_from("<I",b,off)[0])==target
            calls[v+off]=target
        if v!=NEW:assert not r["indirect"]
        else:assert [x["offset"] for x in r["indirect"]]==[40]
        for off in DEAD.get(v,[]):
            e,=[e for e in r["edges"] if e["offset"]==off]
            assert branch(v+off,struct.unpack_from("<I",b,off)[0])==e["target"]
            if e["binding"]:assert e["binding"]==mc.STUBS[e["target"]]
    e,=[e for e in rows[NEW]["edges"] if e["offset"]==24];malloc=e["binding"]
    assert malloc["kind"]=="import_plt" and malloc["symbol"]=="malloc" and malloc["target_va"]==0
    assert branch(NEW+24,struct.unpack_from("<I",raw[NEW],24)[0])==malloc["branch_va"]
    stub(malloc);calls[NEW+24]=malloc["branch_va"]
    def point(v,owner,ao):
        r=rows[v];b=raw[v];ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==ao+4]
        aw,lw=struct.unpack_from("<II",b,ao)
        assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        assert slot==ref["slot"] and ref["relocation_type"]==1025
        rec=rb.exact_pointer(image,slot,p.vt);assert rec and rec["binding"]!="external_symbol_identity" and rec["symbol"]==ref["symbol"]
        sym=rec["symbol"];table=p.vt[sym]["va"];t=p.tables[owner]
        assert t["vtable_symbol"]==sym and t["vtable_va"]==table==ref["symbol_va"] and t["rtti_evidence"]!="null_rtti"
        assert image.file_bytes(table,8)==bytes(8) and not image.overlaps_reloc(table,8) and t["address_point"]==table+16
        rt="_ZTI"+sym[4:];assert rt in p.types
        return dict(owner=owner,slot=slot,table=table,point=table+16,relocation=rec,rtti=rt)
    vp=[point(AVATAR,"AvatarRenderObject",36),point(GENERIC,"GenericAvatarRenderObject",28)]
    path=p.path(vp[1]["rtti"],vp[0]["rtti"]);assert path
    literal=inspection["avatar_initializer_list"]
    assert literal["va"]==LITERAL and bytes(literal["bytes"])==image.immutable(LITERAL,72) and digest(bytes(literal["bytes"]))==literal["sha256"]
    aw,lw=struct.unpack_from("<II",raw[AVATAR],76);imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0x91000021 and ((AVATAR+76)&~4095)+(imm<<12)+((lw>>10)&4095)==LITERAL
    assert struct.unpack_from("<I",raw[AVATAR],84)[0]==0x52800122
    desc={}
    for v,k in ROOTS.items():
        seen={MAP,HINT,NEW,*FDE}|({AVATAR} if k else set())|({GENERIC} if k==2 else set())
        desc[v]=dict(kind=k,closure=sorted(seen-{v}),dead_sites=sorted(own+off for own in seen for off in DEAD.get(own,[]))+[NEW+40],vptrs=vp[:k],map_offset=0xa0)
    return desc,raw,rows,dict(bindings=bindings,calls=calls,fde=fde,vptrs=vp,rtti_path=path,literal=literal,malloc=malloc)

def pair_list(mode,kind,s):
    if kind:return [tuple(p) for p in s["literal"]["pairs"]]
    seqs=[[],[1],[2,1],[1,2],[3,1,2],[1,3,2],[3,2,1],[1,2,3],list(range(9)),list(range(8,-1,-1)),[5,6,4,8,7,0,2,1,3],[4,2,6,1,3,5,7,0,8],[0,0,0,1,0,1,2,2,1],[-3,5,-1,0,2,-4,3,-2,4],[9,1,8,2,7,3,6,4,5],[2,7,4,2,1,4,8,0,3]]
    return [(v,1000+mode*20+i) for i,v in enumerate(seqs[mode])]
def fixture(va,d,seed,raw,s):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    pairs=pair_list(mode,kind,s);n=len(pairs);count=len({k for k,_ in pairs})
    nodebase=NODE0+0x1000*(seed%4);nodes=[nodebase+0x100*i for i in range(NODES)]
    obj=bytes((seed*19+i*7)&255 for i in range(SIZE))
    regions={OBJ:obj};source=bytearray((seed*7+i*19)&255 for i in range(72))
    for i,(k,v) in enumerate(pairs):struct.pack_into("<iI",source,8*i,k,v)
    for j,node in enumerate(nodes):regions[node]=bytes((seed*13+j*23+i*11)&255 for i in range(40))
    if kind==0:regions[SOURCE]=bytes(source)
    header=OBJ+0xa8
    rd=set();allowed_rd=span(header,40);wr=span(header,40)
    seen=set()
    for i,(k,v) in enumerate(pairs):
        if not kind:
            rd|=span(SOURCE+8*i,4)
            if k not in seen:rd|=span(SOURCE+8*i+4,4)
        seen.add(k)
    allowed_rd|=rd
    for node in nodes[:count]:
        allowed_rd|=span(node,4)|span(node+8,28)
        wr|=span(node,4)|span(node+8,32)
    if kind:wr|=span(OBJ,14)|span(OBJ+0x8c,1)|span(OBJ+0x10,16)|span(OBJ+0x78,20)|span(OBJ+0x90,16)|span(OBJ+0x28,8)
    if kind==2:wr|=span(OBJ+0xd0,0x55)
    closure={v:raw[v] for v in d["closure"]};slots={};bindings={}
    owners={va,*d["closure"]}
    for site,target in s["calls"].items():
        if target in s["bindings"] and any(v<=site<v+len(raw[v]) for v in owners):
            rec=s["bindings"][target];closure[target]=raw[target];bindings[target]=rec
            slots[rec["slot_va"]]=rec["target_va"] if rec["kind"]=="defined_plt" else 0x24000000+target
    for vp in d["vptrs"]:slots[vp["slot"]]=vp["table"]
    extra={bias+LITERAL:bytes(s["literal"]["bytes"])} if kind else {}
    args=[OBJ] if kind else [OBJ+0xa0,SOURCE,n,OBJ+0x130,OBJ+0x138]
    malloc=s["malloc"];ep=slots[malloc["slot_va"]]
    plan=[(NEW,NEW+24,malloc["branch_va"],NEW+28,40,node) for node in nodes[:count]]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(va,raw[va],seed,args,regions,rd,allowed_rd,wr,wr,extra,closure,slots,qargs={},heap_boundary=({ep:malloc},plan))
    assert not fpsr and tls==(list(range(0x28,0x30)) if kind else [])
    assert imm==([(LITERAL+i,b) for i,b in enumerate(s["literal"]["bytes"])] if kind else [])
    assert not set(trace)&set(d["dead_sites"])
    assert trace.count(INSERT)==trace.count(NEW)==count and trace.count(HINT)==n
    assert len(events)==count and [e["response"] for e in events]==nodes[:count]
    expected_slots={r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)}
    expected_slots|={vp["slot"]+i for vp in d["vptrs"] for i in range(8)}
    assert slot_reads==sorted(expected_slots)
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        if pc==ep:assert links and nxt+bias==links.pop();continue
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==branch(pc,w)
            if w&0x80000000:assert s["calls"][pc]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    if not kind:assert bytes(u.mem_read(SOURCE,72))==source
    result=[bytes(u.mem_read(v,len(regions[v]))) for v in (OBJ,*nodes)]
    # Only initialized node fields are readable; exact final full node and
    # receiver snapshots are checked independently by the compiled model.
    vps=[bias+v["point"] for v in s["vptrs"]]
    inputs=[va,seed,kind,n,OBJ,nodebase,*vps,*[x&0xffffffff for p in pairs for x in p],*obj,*[x for node in nodes for x in regions[node]]]
    out=[x for blob in result for x in blob]
    return inputs+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,heap_events=events,inputs=inputs,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    inspection=tc.af.load_json(a.game/"game-render-state-inspection.json",gm.INSPECT_SHA)
    tree=tc.af.load_json(a.transform/"avatar-rb-tree-inspection.json",TREE_SHA)
    desc,raw,rows,shared=derive(a.elf,data,rank,hd.current170(a.catalog),at.latest(a.latest),inspection,tree)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar-tree-construction-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-tree-construction-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="AvatarTreeConstructionModel::"+("Map","Avatar","Generic")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=at.CATALOG,game_inspection_artifact=16660023881,transform_artifact=16663711577,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"avatar-tree-construction-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected),fde_dependencies=len(shared["fde"]))))
    assert len(models)==3 and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","latest","inspection","game","transform","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
