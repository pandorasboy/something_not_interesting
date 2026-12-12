#!/usr/bin/env python3
"""Bulk original deleting avatar destructors and shared base/tree closure.
Exact individual D0 symbol, concrete primary slot and zero-offset RTTI path
to inherited destructor; original vptr stores and ordered synthetic free.
Bounded disjoint acyclic trees and optional owned pointers; no allocator,
arbitrary dynamic class layouts, unwind or post-free access claims."""
import argparse,collections,csv,hashlib,json,pathlib,struct,traceback
import scale_family_evidence as sc
import multi_state_dispose as ms
from multi_state_dispose import sd,mc,ed,exact_pointer,unique_defined,relocation
from type_layout import typeinfo_records
CATALOG=sc.CATALOG
INSPECTION=16609809024
INSPECT_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
SKELETON="9f0eb8ce3d059e9dc15f4625e8dbb62ae0c847c2e65cd9b649c5f69adf70b659"
TREE=0xfd0624
BASE=0xfcf6b0
GEN=0xff07c8
TREE_PLT=0x942300
NODE=0xb00100
OWNED=(0xc00100,0xd00100)
CASES=16
COMMON={TREE:(0,76,"767bf14ccf0eed91bc611130a8219905cf00a1d1564eb729c0b8a53d5b98cd58"),BASE:(1,48,"2a7e6808b61bbdf1e14142941115b202c92075a5c99a0b09b3506457f46dc5c7"),GEN:(2,72,"64997743e35069d92a7048e0c3363e1d9fd8889df0f420283b176beb147ba1b6")}
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,report):
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==CATALOG and report["coverage_credit"]==0 and report["remaining"]==24178
    deps={r["va"]:r for r in report["bounded_direct_dependencies"]}
    g,=[g for g in report["groups"] if g["skeleton_sha256"]==SKELETON]
    assert g["count"]==487 and len(g["members"])==487
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    def chain(start,goal):
        def walk(name,seen):
            if name==goal:return [[name]]
            if name in seen or name not in types:return []
            paths=[]
            for b in types[name]["bases"]:
                if b["inheritance"]=="single_base_typeinfo_pointer" if "inheritance" in b else (not b["virtual"] and b["encoded_offset"]==0):
                    paths.extend([[name,*p] for p in walk(b["typeinfo"]["symbol"],seen|{name})])
            return paths
        paths=walk(start,set())
        return paths[0] if len(paths)==1 else None
    def body(va,size,sha):
        assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert digest(raw)==sha;return raw
    def edge(raw,va,off,rec,call):
        w,=struct.unpack_from("<I",raw,off)
        assert w&0xfc000000==(0x94000000 if call else 0x14000000) and va+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]]
    rows={};raws={};desc={};common={}
    for va,(kind,size,sha) in COMMON.items():
        r=deps[va];assert r["size"]==size and r["body_sha256"]==sha and r["aliases"]==sorted(n for _,n in symbols[va])
        raw=body(va,size,sha);rows[va]=r;raws[va]=raw
        edges={e["offset"]:e for e in r["edges"]}
        active=([36,48] if kind==0 else [32] if kind==1 else [40,52,68])
        assert set(edges)==set(active+([44] if kind==1 else []))
        for off in active:edge(raw,va,off,edges[off]["binding"],off!=68)
        recs={off:edges[off]["binding"] for off in active}
        if kind==0:
            assert recs[36]["branch_va"]==TREE_PLT and recs[36]["target_va"]==TREE and "_M_erase" in recs[36]["symbol"]
            assert recs[48]["branch_va"]==0x96c880 and recs[48]["target_va"]==sd.DELETE and recs[48]["symbol"]=="_ZdlPv"
            desc[va]=dict(kind=kind,owner="eBodyParts/ePunchType tree",initial_point=0,base=None,free=None)
            common["tree"]=recs[36];common["delete"]=recs[48]
            continue
        owner="AvatarRenderObject" if kind==1 else "GenericAvatarRenderObject"
        t=tables[owner];assert t["rtti_evidence"]!="null_rtti" and t["slots"][0]["target_va"]==va
        assert image.defined_function(relocation(image,t["slots"][0]["slot_va"]),set(symbols))[0]==va
        ref,=r["candidate_relocated_adrp_ldr_references"];ao,lo=(8,12) if kind==1 else (16,24)
        aw,lw=struct.unpack_from("<I",raw,ao)[0],struct.unpack_from("<I",raw,lo)[0]
        assert ref["adrp_offset"]==ao and ref["load_offset"]==lo and aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        got=((va+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
        p=exact_pointer(image,got,vt);assert p and p["symbol"]==ref["symbol"]==t["vtable_symbol"] and p["binding"]!="external_symbol_identity"
        assert vt[p["symbol"]]["va"]==t["vtable_va"]==ref["symbol_va"]
        common[owner]=dict(got=got,table_va=t["vtable_va"],point=t["address_point"],relocation=p,slot=t["slots"][0],rtti="_ZTI"+t["vtable_symbol"][4:])
        desc[va]=dict(kind=kind,owner=owner,initial_point=t["address_point"],base=None,free=None)
        if kind==1:assert recs[32]==common["tree"];common["unwind_site"]=BASE+44
        else:
            assert recs[40]==recs[52]==common["delete"]
            assert recs[68]["target_va"]==BASE and recs[68]["symbol"]=="_ZN18AvatarRenderObjectD2Ev"
            common["base"]=recs[68]
    assert chain(common["GenericAvatarRenderObject"]["rtti"],common["AvatarRenderObject"]["rtti"])
    candidates=[r for r in g["members"] if r["edges"] and r["edges"][0]["binding"] and r["edges"][0]["binding"]["target_va"] in (BASE,GEN)]
    assert len(candidates)==300
    excluded=[]
    for r in candidates:
        va=r["va"];assert r["size"]==36 and r["aliases"]==sorted(n for _,n in symbols[va]) and all(n.endswith("D0Ev") for n in r["aliases"])
        raw=body(va,36,r["body_sha256"])
        assert [e["offset"] for e in r["edges"]]==[16,32]
        callee,delete=[e["binding"] for e in r["edges"]];assert delete==common["delete"]
        target=callee["target_va"];kind=3 if target==BASE else 4;assert callee["kind"]=="defined_plt" and callee["symbol"]==("_ZN18AvatarRenderObjectD2Ev" if kind==3 else "_ZN25GenericAvatarRenderObjectD2Ev")
        edge(raw,va,16,callee,True);edge(raw,va,32,delete,False)
        words=list(struct.unpack("<9I",raw));words[4]&=0xfc000000;words[8]&=0xfc000000;assert digest(struct.pack("<9I",*words))==SKELETON
        owner=r["name"].rsplit("::~",1)[0];t=tables.get(owner)
        if not t or t["rtti_evidence"]=="null_rtti" or not any(s["target_va"]==va for s in t["slots"].values()):
            excluded.append(dict(va=va,name=r["name"],reason="unproved_concrete_primary_deleting_slot"));continue
        slots=[s for s in t["slots"].values() if s["target_va"]==va]
        if len(slots)!=1 or slots[0]["slot_offset"]!=8:
            excluded.append(dict(va=va,name=r["name"],reason="unproved_primary_D0_offset"));continue
        assert image.defined_function(relocation(image,slots[0]["slot_va"]),set(symbols))[0]==va
        path=chain("_ZTI"+t["vtable_symbol"][4:],common["AvatarRenderObject" if kind==3 else "GenericAvatarRenderObject"]["rtti"])
        if not path:
            excluded.append(dict(va=va,name=r["name"],reason="unproved_zero_offset_RTTI_path"));continue
        desc[va]=dict(kind=kind,owner=owner,initial_point=t["address_point"],base=callee,free=delete,slot=slots[0],rtti_path=path)
        rows[va]=r;raws[va]=raw
    assert len(desc)+len(excluded)==303 and len(desc)>=200
    return desc,raws,rows,common,excluded
def fixture(image,va,raw,d,seed,raws,common):
    kind=d["kind"];bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ
    obj=bytearray((i*13+seed*17)&255 for i in range(256))
    gen=kind in (2,4);deleting=kind>=3
    shapes=[(-1,-1,-1,-1,-1,-1),(-1,-1,-1,-1,-1,-1),(1,-1,-1,-1,-1,-1),(-1,2,-1,-1,-1,-1),(1,2,-1,-1,-1,-1),(1,-1,2,-1,-1,-1),(-1,1,-1,2,-1,-1),(2,1,-1,-1,-1,-1)]
    shape=seed//2;links=shapes[shape];mask=shape%4
    def addr(i):return NODE+0x1000*i if i>=0 else 0
    root=addr(0) if shape else 0;used=set()
    def visit(i):
        if i<0:return
        assert i not in used;used.add(i);visit(links[2*i]);visit(links[2*i+1])
    if shape:visit(0)
    regions={};records=[];rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[]
    for i in sorted(used):
        a=addr(i);l=addr(links[2*i]);r=addr(links[2*i+1]);b=bytearray((seed+j*7+i)&255 for j in range(64))
        sd.put(b,16,l,8);sd.put(b,24,r,8);regions[a]=bytes(b);records.append((a,l,r));rd|=sd.span(a+16,16)
    owned=[OWNED[i] if gen and mask&(1<<i) else 0 for i in range(2)]
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    for off,p,ret in zip((0xe8,0xd0),owned,(GEN+44,GEN+56)):
        if gen:
            sd.put(obj,off,p,8);rd|=sd.span(base+off,8)
            if p:regions[p]=bytes((i*17+seed)&255 for i in range(32));release(p,ret)
    by={p:(l,r) for p,l,r in records}
    def erase(p):
        while p:
            l,r=by[p];erase(r);release(p,TREE+52);p=l
    erase(root)
    if deleting:release(base,mc.STOP-bias)
    if kind:
        sd.put(obj,0,bias+d["initial_point"],8);sd.put(obj,0xb0,root,8);rd|=sd.span(base+0xb0,8);wr|=sd.span(base,8)
    regions[base]=bytes(obj);expected=bytearray(obj)
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    if kind:
        b=common["AvatarRenderObject"];slots[b["got"]]=b["table_va"];sd.put(expected,0,bias+b["point"],8)
        closure[TREE]=raws[TREE];stub(common["tree"],TREE)
    elif root:stub(common["tree"],TREE)
    if gen:
        g=common["GenericAvatarRenderObject"];slots[g["got"]]=g["table_va"];stub(common["base"],BASE);closure[BASE]=raws[BASE]
    if deleting:
        stub(d["base"],d["base"]["target_va"]);closure[d["base"]["target_va"]]=raws[d["base"]["target_va"]]
    if free:
        stub(common["delete"],sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+0x94dac0;assert image.segment(ep,4) is None;stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    args=[base+0xa0,root] if kind==0 else [base]
    result=mc.execute(va,raw,seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert not imm and not tls and fpsr==0 and [e["argument"] for e in events]==free
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and bytes(u.mem_read(base,256))==expected
    for p,b in regions.items():
        if p!=base:assert bytes(u.mem_read(p,len(b)))==b
    assert trace.count(TREE)==1+len(records) and trace.count(TREE+48)==len(records)
    assert trace.count(BASE)==bool(kind) and trace.count(GEN)==gen and common["unwind_site"] not in trace
    if gen:assert trace.count(GEN+40)==bool(owned[0]) and trace.count(GEN+52)==bool(owned[1])
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    stack=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:stack.append(pc+bias+4)
        elif w==0xd65f03c0:assert stack and nxt+bias==stack.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not stack
    vals=[va,seed,kind,base,bias+common["AvatarRenderObject"]["point"],root,*owned,len(records),*[v for r in records for v in r],*obj]
    out=[*expected,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,kind=kind,shape=shape,mask=mask if gen else 0,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,heap_import_events=events,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==sc.INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"scale-family-evidence.json").read_bytes();assert digest(p)==INSPECT_SHA
    descriptors,raws,rows,common,excluded=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar-deleting-families-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-deleting-families-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed,raws,common) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=va,name=n["name"],reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),body_sha256=digest(raws[va]),model="AvatarDeletingFamiliesModel::"+("EraseTree","DestroyAvatar","DestroyGeneric","DeleteAvatar","DeleteGeneric")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,common=common,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="bounded zero-offset concrete primary avatar deletion, original base vptr restoration, optional two disjoint owned pointers and disjoint acyclic three-node tree, ordered synthetic free of nodes and receiver; no general ABI, allocator or unwind")
    (a.out/"avatar-deleting-families-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected[:10]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),kinds=dict(collections.Counter(r["descriptor"]["kind"] for r in models)))))
    assert len(models)==len(descriptors) and len(models)+len(excluded)==303 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
