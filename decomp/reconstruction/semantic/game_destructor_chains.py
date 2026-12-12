#!/usr/bin/env python3
"""Concrete game-specific deleting destructor chains and TileSheetManager D1.
Original avatar/tree and background/sound closures; exact D0 primary slot
and zero-offset RTTI path, synthetic free of initialized disjoint regions.
No audio playback, arbitrary lifetimes, terminal reference release or unwind."""
import argparse,hashlib,json,pathlib,struct,traceback
import avatar_deleting_families as av
import background_vector_delete_families as bg
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
import job_game_dependency_inspection as ji
from scalar_state_dispose import mc,ed,exact_pointer,relocation
sd=rb.sd
AV_SHA="d36091da30dc0276b9a0f1358326566964d422f731c8f9c2f1e2d9e9fe5d2579"
BG_SHA="f5983bbbdbd6727f1ba75ecf1a951105f793dbcd1bacbeef6cb6e0202874f8ef"
INSPECT_SHA="ce58d2ec524b4a8fe425c0849732834f420fd80fbdc525f95530b47cb6a54377"
GROUP=av.SKELETON
TILE=0xd61fac
NET=0xd96a78
ROOTS={0xfe8000,0xfe8040,0xff68fc,0x10385a0,0x10ab4d4,0x10ab74c,0x10ab9c4,0x118d080,0xab7b04,0xe57660,0xe63cb0,0xd96ad8}
SIZE=256
NODE=0xb00100
OWN=(0xc00100,0xd00100)
CTRL=0x900100
digest=rb.digest
def canon(v):return json.loads(json.dumps(v))
def derive(data,rank,native,old,prior_a,prior_b,inspection):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    assert canon(ji.scan(data,rank,native))==inspection and inspection["coverage_credit"]==0
    ad,ar,_,ac,_=av.derive(image,text,symbols,rank)
    bd,br,_,bc,sent,_=bg.derive(image,text,symbols,rank,old)
    assert canon(ac)==prior_a["common"] and canon(bc)==prior_b["common"] and canon(sent)==prior_b["sentinel"]
    for prior,desc,raw in ((prior_a,ad,ar),(prior_b,bd,br)):
        assert prior["elf_sha256"]==mc.lift.SHA and not prior["rejected"]
        assert {m["va"] for m in prior["models"]}==set(desc)
        for m in prior["models"]:
            v=m["va"];assert canon(desc[v])==m["descriptor"] and digest(raw[v])==m["body_sha256"] and m["native_cases"]==16
            # Older avatar evidence pins the entire body digest and size, not a separate word array.
            assert m["size"]==len(raw[v])
            if prior is prior_b:assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]
    p=rb.Proof(image,text,symbols,rank,native)
    raw={**ar,**br};rows={};models={};excluded=[]
    def exact(r):
        v=r["va"];b=p.exact(r);raw[v]=b;return b
    def edge(r,b,off,kind):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert e["kind"]==kind and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x94000000 if kind=="call" else 0x14000000)
        assert r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        return rec
    def table(owner,v,deleting):
        t=p.tables.get(owner)
        if not t or t["rtti_evidence"]=="null_rtti":raise ValueError("unproved_primary_table")
        q=t["slots"].get(8 if deleting else 0)
        if not q or q["target_va"]!=v:raise ValueError("unproved_primary_destructor_slot")
        assert image.defined_function(relocation(image,q["slot_va"]),set(symbols))[0]==v
        return dict(owner=owner,point=t["address_point"],rtti="_ZTI"+t["vtable_symbol"][4:],slot=q,table=t["vtable_va"])
    def path(a,b):
        q=p.path(a,b)
        if not q:raise ValueError("unproved_unique_zero_offset_RTTI_path")
        return q
    def owner(r):return r["name"].rsplit("::~",1)[0]
    def d1(r):
        assert r["aliases"] and all(s.endswith(("D1Ev","D2Ev")) for s in r["aliases"]) and any(s.endswith("D2Ev") for s in r["aliases"])
    shared=dict(avatar=ac,background=bc,sentinel=sent)
    g=p.groups[GROUP];rr={r["va"]:r for r in g["members"]};assert ROOTS<=rr.keys()
    for v in sorted(ROOTS):
        r=rr[v];p.new(r);b=exact(r);assert len(b)==36 and all(a.endswith("D0Ev") for a in r["aliases"])
        first=edge(r,b,16,"call");delete=edge(r,b,32,"tail");assert delete==ac["delete"]
        assert first["symbol"].endswith("D2Ev")
        ws=list(struct.unpack("<9I",b));ws[4]&=0xfc000000;ws[8]&=0xfc000000;assert digest(struct.pack("<9I",*ws))==GROUP
        target=first["target_va"];tr=p.deps[target];tb=exact(tr);d1(tr)
        try:
            t=table(owner(r),v,True)
            middle_rtti=table(owner(tr),target,False)["rtti"]
            paths=[path(t["rtti"],middle_rtti)]
            tail=None
            if target in (bg.SOUND,bg.BG,NET):
                kind={bg.SOUND:1,bg.BG:2,NET:4}[target]
                if kind==4:
                    assert tb==bytes.fromhex("c0035fd6") and native[target]["machine_lift"]=="generated"
                else:assert target in bd and native[target]["semantic_model"]=="BackgroundVectorDeleteFamiliesModel::DestroyBackground"
            else:
                kind=0;assert len(tb)==4 and native[target]["semantic_model"]=="DirectForwardingModel::defined_plt"
                tail=edge(tr,tb,0,"tail");assert tail==next(e["binding"] for e in tr["edges"]) and tail["target_va"]==av.GEN and tail["symbol"]=="_ZN25GenericAvatarRenderObjectD2Ev"
                paths.append(path(middle_rtti,ac["GenericAvatarRenderObject"]["rtti"]))
            models[v]=dict(kind=kind,point=t["point"],rtti=t["rtti"],slot=t["slot"],paths=paths,first=first,tail=tail,delete=delete,target=target);rows[v]=r
        except ValueError as e:excluded.append(dict(va=v,name=r["name"],body_sha256=digest(b),reason=str(e)))
    r=next(r for r in inspection["bodies"] if r["va"]==TILE);p.new(r);b=exact(r);d1(r)
    assert len(b)==36 and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
    ws=list(struct.unpack("<9I",b))
    assert ws[0]==0xaa0003e8 and ws[1]&0x9f00001f==0x90000009 and ws[2]==0xf9400500 and ws[3]&0xffc003ff==0xf9400129
    assert ws[4:7]==[0x91004129,0xf9000109,0xb4000040] and ws[8]==0xd65f03c0
    delete=edge(r,b,28,"tail");assert delete==ac["delete"]
    try:
        t=table(owner(r),TILE,False)
        ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==4 and x["load_offset"]==12]
        imm=mc.lift.sign_value((((ws[1]>>5)&0x7ffff)<<2)|((ws[1]>>29)&3),21)
        got=((TILE+4)&~4095)+(imm<<12)+8*((ws[3]>>10)&4095)
        assert got==ref["slot"]
        gp=exact_pointer(image,got,p.vt)
        if not gp or gp["binding"]=="external_symbol_identity" or p.vt[gp["symbol"]]["va"]!=t["table"]:raise ValueError("unproved_TileSheetManager_GOT")
        assert gp["symbol"]==ref["symbol"] and ref["symbol_va"]==t["table"]
        models[TILE]=dict(kind=3,point=t["point"],rtti=t["rtti"],slot=t["slot"],got=got,table=t["table"],relocation=gp,delete=delete);rows[TILE]=r
    except ValueError as e:excluded.append(dict(va=TILE,name=r["name"],body_sha256=digest(b),reason=str(e)))
    assert len(models)+len(excluded)==13 and models
    return image,models,raw,rows,shared,excluded

def fixture(image,va,d,seed,raw,s):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;kind=d["kind"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));sd.put(obj,0,bias+d["point"],8)
    ctrl=bytearray((i*11+seed)&255 for i in range(32));sd.put(ctrl,8,2+seed,4);sd.put(ctrl,12,1+seed%9,4)
    want=bytearray(obj);wc=bytearray(ctrl)
    regions={CTRL:bytes(ctrl)};rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[];nodes={}
    ac=s["avatar"];bc=s["background"];root=0
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    def call(rec):
        v=rec["target_va"];stub(rec,v);closure[v]=raw[v]
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def point(q,offset=0):
        slots[q["got"]]=q.get("table",q.get("table_va"))
        sd.put(want,offset,bias+q["point"],8);wr.update(sd.span(base+offset,8))
    def owned(off,p,ret):
        sd.put(obj,off,p,8);sd.put(want,off,p,8);rd.update(sd.span(base+off,8))
        if p:regions[p]=bytes((j*7+seed)&255 for j in range(64));release(p,ret)
    if kind!=3:
        call(d["first"])
        if d["tail"]:call(d["tail"])
    if kind==0:
        call(ac["base"]);call(ac["tree"])
        point(ac["GenericAvatarRenderObject"]);point(ac["AvatarRenderObject"])
        for i,off in enumerate((0xe8,0xd0)):owned(off,OWN[i] if mode&(1<<i) else 0,av.GEN+44+12*i)
        if mode:
            root=NODE;nodes[root]=(NODE+0x1000 if mode&2 else 0,NODE+0x2000 if mode&4 else 0)
            for v in nodes[root]:
                if v:nodes[v]=(0,0)
        for v,(l,r) in sorted(nodes.items()):
            buf=bytearray((i*7+seed)&255 for i in range(64));sd.put(buf,16,l,8);sd.put(buf,24,r,8);regions[v]=bytes(buf);rd.update(sd.span(v+16,16))
        def erase(v):
            if v:
                l,r=nodes[v];erase(r);release(v,av.TREE+52);erase(l)
        erase(root);sd.put(obj,0xb0,root,8);sd.put(want,0xb0,root,8);rd.update(sd.span(base+0xb0,8))
    elif kind in (1,2):
        off=0 if kind==1 else 0x40
        point(bc[bg.SOUND],off);slots[bg.SLOT]=bg.SENT
        sent=bias+bg.SENT+24
        for o in (8,16,24,32):
            sd.put(obj,off+o,sent,8);sd.put(want,off+o,sent,8);rd.update(sd.span(base+off+o,8))
        for o in (0x30,0x38):
            sd.put(obj,off+o,0,8);sd.put(want,off+o,0,8);rd.update(sd.span(base+off+o,8))
        if kind==2:
            point(bc[bg.BG]);call(bc[bg.BG]["sound"])
            p=CTRL if mode&1 else 0;sd.put(obj,0x10,p,8);sd.put(want,0x10,p,8);rd.update(sd.span(base+0x10,8))
            if p:rd.update(sd.span(CTRL+8,4));wr.update(sd.span(CTRL+8,4));sd.put(wc,8,sd.get(ctrl,8,4)-1,4)
    elif kind==3:
        point(d);owned(8,OWN[0] if mode&1 else 0,mc.STOP-bias)
    if kind!=3:release(base,mc.STOP-bias)
    if free:
        stub(d["delete"],sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+0x94dac0;assert image.segment(ep,4) is None;stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[base]=bytes(obj)
    res=mc.execute(va,raw[va],seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=res[-1] if plan else [];u,trace,fpsr,reads,writes,imm,tls,slot_reads=res[:-1] if plan else res
    assert not imm and not fpsr and tls==(list(range(0x28,0x30)) if kind in (1,2) else [])
    assert [e["argument"] for e in events]==free and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(CTRL,32))==wc
    for p,b in regions.items():
        if p not in (base,CTRL):assert bytes(u.mem_read(p,len(b)))==b
    if kind==0:assert trace.count(av.GEN)==trace.count(av.BASE)==1 and trace.count(av.TREE)==1+len(nodes) and ac["unwind_site"] not in trace
    if kind in (1,2):assert trace.count(bg.SOUND)==1 and trace.count(bg.BG)==int(kind==2) and not set(trace)&{bg.SOUND+60,bg.SOUND+92,bg.SOUND+224,bg.SOUND+260,bg.SOUND+296,bg.SOUND+332,bg.BG+84,bg.BG+124}
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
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
    final=bias+(ac["AvatarRenderObject"]["point"] if kind==0 else bc[bg.SOUND]["point"] if kind==1 else bc[bg.BG]["point"] if kind==2 else d["point"])
    if kind==4:final=sd.get(obj,0,8)
    vals=[va,seed,kind,base,final,bias+bc[bg.SOUND]["point"],CTRL,root,len(nodes),*[v for p,(l,r) in sorted(nodes.items()) for v in (p,l,r)],*obj,*ctrl]
    result=[*want,*wc,len(free),*free]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,heap_import_events=events,inputs=vals,result=result)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    prior_a=tc.af.load_json(a.avatar/"avatar-deleting-families-evidence.json",AV_SHA)
    prior_b=tc.af.load_json(a.background/"background-vector-delete-families-evidence.json",BG_SHA)
    inspection=tc.af.load_json(a.dependencies/"job-game-dependency-inspection.json",INSPECT_SHA)
    image,models,raw,rows,shared,excluded=derive(data,rank,tc.current_catalog(a.catalog),bg.current_catalog(a.old),prior_a,prior_b,inspection)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"game-destructor-chains-fixtures.txt").open("w") as f:
        f.write("gt403-game-destructor-chains-v1\n")
        for va,d in sorted(models.items()):
            try:cases=[fixture(image,va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="GameDestructorChainsModel::Destroy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=tc.af.INSPECTION,dependency_artifact=16629053523,avatar_artifact=16610053827,background_artifact=16618729526,common=shared,coverage_credit=0,models=accepted,rejected=rejected,structural_rejections=excluded,native_cases=len(accepted)*16,domain=__doc__)
    (a.out/"game-destructor-chains-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(accepted)==len(models) and accepted and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","inspection","avatar","background","dependencies","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
