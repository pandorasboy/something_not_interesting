#!/usr/bin/env python3
"""Exact typed InternalResult construction for empty vector, bit vector and
map storage. Concrete primary vtable and zero-offset RefCountedObject RTTI,
original stateless allocator constructor chains, empty self-linked map.
No allocation, arbitrary element lifetimes, actual synchronization or unwind.
Scalar storage constructors are retained as already modeled dependencies."""
import argparse,collections,csv,hashlib,json,pathlib,re,struct,traceback
import typed_async_dependency_inspection as ti
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
import custom_cow_string_families as cow
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined
sd=rb.sd
TYPED_SHA="722a13a76ad312456f53008d9c9315e79cf02577c603a119110f286518ef0f19"
OBJ=0x800100
def digest(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.loads(json.dumps(v))
def current169(path):
    s=tc.af.load_json(path/"catalog-summary.json",ti.SUMMARY_SHA)
    assert s["elf_sha256"]==mc.lift.SHA and s["unique_modeled_dynamic_starts"]==27767
    inv=path/"native-functions.tsv";assert digest(inv.read_bytes())==ti.INVENTORY_SHA
    with inv.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def classify(name):
    for k,t in enumerate(("void*","unsigned int","bool")):
        if name=="ubiservices::AsyncResult<"+t+">":return k
    if name=="ubiservices::AsyncResult<ubiservices::Vector<bool> >":return 4
    if name.startswith("ubiservices::AsyncResult<ubiservices::Vector<"):return 3
    if name.startswith("ubiservices::AsyncResult<ubiservices::Map<"):return 5
    return None
def derive(data,rank,current,typed,leaf,calls):
    assert digest(data)==mc.lift.SHA and canon(ti.scan(data,rank,current))==typed
    image,text,symbols=sd.setup(data);p=rb.Proof(image,text,symbols,rank,current);types=unique_defined(image,"_ZTI")
    rows={r["va"]:r for r in typed["bodies"]};lm={m["va"]:m for m in leaf};cm={m["va"]:m for m in calls};raw={}
    def exact(v):
        if v in rows:
            r=rows[v];b=p.exact(r);assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        else:
            m=cm.get(v) or lm[v];b=image.file_bytes(v,m["size"])
            assert {s for s,_ in symbols[v]}=={len(b)} and sorted(a for _,a in symbols[v])==m["aliases"]
            assert 4<=len(b)<=1024 and len(b)%4==0 and text[3]<=v<v+len(b)<=text[3]+text[5] and v+len(b)<=mc.NEXT_START.get(v,v+len(b))
            assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
            assert current[v]["machine_lift"] in ("generated","closed_call_local_binding")
        if v in raw:assert raw[v]==b
        raw[v]=b
        return b
    def point(v,ao,owner):
        b=exact(v);aw,lw=struct.unpack_from("<II",b,ao)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        gp=exact_pointer(image,slot,p.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];at=p.vt[sym]["va"];assert ed.virt.demangle([sym])[sym]=="vtable for "+owner and p.vt[sym]["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        ref,=[x for x in rows[v]["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==ao+4]
        assert ref["slot"]==slot and ref["symbol"]==sym and ref["symbol_va"]==at
        return dict(owner=owner,got=slot,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,load=v+ao+4)
    ref=point(cow.REF,24,"ubiservices::RefCountedObject")
    models={};selected={};scalar=[];excluded=[];counts=collections.Counter()
    candidates=[r for r in typed["bodies"] if r["name"].endswith("::AsyncResult(char const*)") and not r["machine_lift"] and not r["semantic_model"]]
    for r in candidates:
        v=r["va"];owner=r["name"].rsplit("::AsyncResult(",1)[0];vk=classify(owner)
        if r["size"]!=200 or vk is None:
            excluded.append(dict(va=v,name=r["name"],body_sha256=r["body_sha256"],reason="different_concrete_value_constructor_or_outer_shape"));continue
        b=exact(v);size=(24,16,16,40,56,64)[vk]
        assert struct.unpack_from("<I",b,72)[0]==struct.unpack_from("<I",b,100)[0]==(0xd2800000|(size<<5))
        assert struct.unpack_from("<4I",b,76)==(0x52800081,0x52800042,0x52a81803,0x528001a5)
        es={e["offset"]:p.binding(r,b,e["offset"]) for e in r["edges"]}
        assert set(es)=={32,92,108,120,132,152,172,180} and es[32]["target_va"]==0x143d554
        storage=es[120]["target_va"];sr=rows[storage];sb=exact(storage)
        assert sr["name"]==owner+"::InternalResult::InternalResult()" and sr["size"]==(56 if vk<3 else 108)
        a=sr["aliases"];assert len(a)==2 and all(re.search(r"C[12]Ev$",x) for x in a) and len({re.sub(r"C[12]E","C_E",x) for x in a})==1
        ip=point(storage,24 if vk<3 else 28,owner+"::InternalResult")
        path=p.path(ip["rtti"],ref["rtti"]);assert path
        se={e["offset"]:p.binding(sr,sb,e["offset"]) for e in sr["edges"]}
        if vk<3:
            assert set(se)=={16} and se[16]["target_va"]==cow.REF and current[storage]["machine_lift"]=="closed_call_local_binding"
            scalar.append(dict(va=storage,outer=v,value_kind=vk,size=size,point=ip,rtti_path=path,body_sha256=digest(sb)));continue
        p.new(sr)
        assert set(se)=={20,56,68,84,92} and se[20]["target_va"]==cow.REF and se[84]["target_va"]==0x1406230 and se[92]["symbol"]=="_Unwind_Resume"
        assert "18ContainerAllocator" in se[56]["symbol"] and ("6Vector" in se[68]["symbol"] if vk in (3,4) else "3Map" in se[68]["symbol"])
        # Exact closed normal path: only these two unwind call sites are
        # excluded. All other external branches must be defined typed PLT
        # bindings into previously verified machine bodies.
        pending=[storage];seen=set();bindings={};edges={}
        while pending:
            own=pending.pop()
            if own in seen:continue
            seen.add(own);body=exact(own);n=current[own]
            if own!=storage:assert n["machine_lift"],(hex(own),n["name"])
            for i,(w,) in enumerate(struct.iter_unpack("<I",body)):
                off=i*4;site=own+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
                if w&0x7c000000!=0x14000000:continue
                branch=site+4*mc.lift.sign_value(w&0x3ffffff,26)
                if own<=branch<own+len(body):continue
                assert w&0xfc000000==0x94000000
                rec=mc.STUBS[branch]
                if own in rows:
                    ee,=[e for e in rows[own]["edges"] if e["offset"]==off];assert ee["binding"]==rec
                if own==storage and off in (84,92):continue
                assert rec["kind"]=="defined_plt" and rec["target_va"] in symbols and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                target=rec["target_va"];stub=image.file_bytes(branch,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
                if branch in raw:assert raw[branch]==stub
                raw[branch]=stub;edges[site]=branch;bindings[branch]=rec;pending.append(target)
        assert cow.REF in seen and 0x14061b8 in seen
        assert storage not in models
        models[storage]=dict(value_kind=vk,size=size,outer=v,point=ip,rtti_path=path,closure=sorted(seen),bindings=bindings,edges=edges,dead_edges=[se[84],se[92]],dead_sites=[storage+84,storage+92])
        selected[storage]=sr;counts[vk]+=1
    assert counts=={3:31,4:1,5:12},counts
    assert len(scalar)==3 and len(excluded)==23 and len(models)==44
    return models,raw,selected,dict(ref=ref,scalar_closure_only=scalar,layout_counts=dict(counts),typed_artifact=16638981106),excluded

def fixture(va,d,seed,raw,s):
    bias=0x40000000+((seed&1)<<32);kind=d["value_kind"]
    ob=bytearray((seed*17+i*13)&255 for i in range(80));want=bytearray(ob);wr=set()
    def store(off,v,n=8):
        sd.put(want,off,v,n);wr.update(sd.span(OBJ+off,n))
    store(0,bias+d["point"]["point"]);store(8,0,4)
    if kind==3:
        for off in (16,24,32):store(off,0)
    elif kind==4:
        for off,n in ((16,8),(24,4),(32,8),(40,4),(48,8)):store(off,0,n)
    elif kind==5:
        store(24,0,4);store(32,0);store(40,OBJ+24);store(48,OBJ+24);store(56,0)
    else:raise ValueError("unproved_layout")
    closure={v:raw[v] for v in d["closure"] if v!=va}
    slots={s["ref"]["got"]:s["ref"]["table"],d["point"]["got"]:d["point"]["table"]}
    for at,r in d["bindings"].items():
        closure[at]=raw[at];assert r["slot_va"] not in slots or slots[r["slot_va"]]==r["target_va"]
        slots[r["slot_va"]]=r["target_va"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[OBJ],{OBJ:bytes(ob)},set(),set(),wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not reads and not imm and not tls and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,len(ob)))==want
    assert trace.count(cow.REF)==1 and not set(trace)&set(d["dead_sites"])
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:
                assert d["edges"][pc]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in d["bindings"] and pc==owner+12 and nxt==slots[d["bindings"][owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    expected_slots={r["slot_va"] for at,r in d["bindings"].items() if at in trace}|{s["ref"]["got"],d["point"]["got"]}
    assert slot_reads==sorted(x+i for x in expected_slots for i in range(8))
    assert trace.index(s["ref"]["load"]+8)<trace.index(d["point"]["load"]+8)
    inputs=[va,seed,kind,bias+d["point"]["point"],*ob];out=list(want)
    return inputs+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=inputs,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    typed=tc.af.load_json(a.typed/"typed-async-dependency-inspection.json",TYPED_SHA)
    leaf=tc.af.load_json(a.leaf/"manifest.json","4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303")
    calls=tc.af.load_json(a.calls/"closure-manifest.json","b8a8048ed388327a7a8d7d6f9fe0b241b4ba0ecf18df325f4469aec02b2a6699")
    desc,raw,rows,shared,excluded=derive(data,rank,current169(a.catalog),typed,leaf,calls)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"typed-async-storage-fixtures.txt").open("w") as f:
        f.write("gt403-typed-async-storage-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="TypedAsyncStorageModel::"+("Vector" if d["value_kind"]==3 else "BitVector" if d["value_kind"]==4 else "Map"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=ti.CATALOG,inspection_artifact=tc.af.INSPECTION,typed_artifact=16638981106,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"typed-async-storage-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:8]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==44 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","typed","leaf","calls","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
