#!/usr/bin/env python3
"""Concrete renderer five-owned-member D1/D2 and one-owned-member D0.
Actual base/tree destruction for the renderer lane; direct concrete vptr
and two ordered releases for the state lane. Synthetic free, no lifetime."""
from renderer_deleting_frontier import *
from frontier185p import load as latest_load,eligible,DELTA
from refcounted_base_destructors import normalized
GROUPS={
 0:("458e5c82dfd4db63f3d361bda3632a13ec9a356ff09bcc074d05cb1f9a0878fb",5,108,(0x188,0x170,0x158,0x140,0x128)),
 1:("ea7f175a27e33a72de03f4bd7783d1ba78a23c43d6b6303b86cecc3830de0d12",7,60,(0x10,)),
}
CASES=32
def derive(data,current,rank,prior,old,kind):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    _,raws,_,common,_=av.derive(image,text,symbols,old)
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV");ti=unique_defined(image,"_ZTI")
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    def paths(start,off=0,seen=frozenset()):
        if start in seen:return []
        out=[(start,off,[start])]
        for b in types.get(start,{}).get("bases",[]):
            if b.get("inheritance")=="single_base_typeinfo_pointer":delta=0
            elif not b.get("virtual") and "encoded_offset" in b:delta=b["encoded_offset"]
            else:continue
            for n,o,p in paths(b["typeinfo"]["symbol"],off+delta,seen|{start}):out.append((n,o,[start,*p]))
        return out
    def chain(start,goal):
        candidates=[p for n,o,p in paths(start) if n==goal and o==0]
        return candidates[0] if len(candidates)==1 else None
    def body(r):
        v=r["va"];size=r["size"]
        assert {n for n,_ in symbols[v]}=={size} and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);assert digest(b)==r["body_sha256"] and sorted(n for _,n in symbols[v])==r["aliases"]
        return b
    def edge(r,b,off,rec,call):
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x94000000 if call else 0x14000000)
        assert r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]]
        assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
    def got(r,b,t):
        ref,=r["candidate_relocated_adrp_ldr_references"];ao,lo=16,24
        aw,lw=struct.unpack_from("<I",b,ao)[0],struct.unpack_from("<I",b,lo)[0]
        assert ref["adrp_offset"]==ao and ref["load_offset"]==lo and aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((r["va"]+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert slot==ref["slot"]
        p=exact_pointer(image,slot,vt);assert p and p["symbol"]==ref["symbol"]==t["vtable_symbol"] and p["binding"]!="external_symbol_identity"
        assert vt[p["symbol"]]["va"]==t["vtable_va"]==ref["symbol_va"]
        return dict(got=slot,table_va=t["vtable_va"],point=t["address_point"],relocation=p)

    extra={};desc={};rows={};excluded=[]
    sha,count,size,fields=GROUPS[kind]
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==sha];assert g["count"]==count and g["size"]==size
    for r in g["members"]:
        v=r["va"];assert eligible(current,prior,v) and current[v]["name"]==r["name"] and not r["indirect_sites"]
        b=body(r);es={e["offset"]:e["binding"] for e in r["edges"]}
        frees=[40+12*i for i in range(len(fields))]
        active=frees+[size-4]
        assert sorted(es)==active and normalized(b,16,24,active)==sha
        for off in active:edge(r,b,off,es[off],off!=active[-1])
        assert all(es[o]==common["delete"] for o in frees)
        call=es[size-4]
        if kind:assert call==common["delete"]
        else:assert call["target_va"]==GEN and call["symbol"]=="_ZN25GenericAvatarRenderObjectD2Ev"
        owner=r["name"].rsplit("::~",1)[0];t=tables.get(owner)
        try:
            assert t and t["rtti_evidence"]!="null_rtti"
            ts="_ZTI"+t["vtable_symbol"][4:];assert ts in types and ts in ti
            path=[ts] if kind else chain(ts,common["GenericAvatarRenderObject"]["rtti"]);assert path
            primary=t["slots"][8 if kind else 0]
            assert image.defined_function(relocation(image,primary["slot_va"]),set(symbols))[0]==primary["target_va"]==v
            assert all(n.endswith("D0Ev") if kind else n.endswith(("D1Ev","D2Ev")) for n in r["aliases"])
            concrete=got(r,b,t)
            # Original member offsets and register widths, not just common skeleton.
            for i,off in enumerate(fields):
                w,=struct.unpack_from("<I",b,20 if i==0 else 32+12*i)
                # First load occurs before the GOT load; later loads precede cbz.
                if i: w,=struct.unpack_from("<I",b,32+12*i)
                assert w==0xf9400260|((off//8)<<10)
            desc[v]=dict(kind=kind,fields=fields,deleting=bool(kind),body=GEN if not kind else sd.DELETE,base=call,point=t["address_point"],owner=owner,primary_slot=primary,rtti_path=path,concrete=concrete)
            rows[v]=r;raws[v]=b
        except (AssertionError,KeyError):
            excluded.append(dict(va=v,name=r["name"],reason="concrete_primary_slot_or_rtti_unproved",diagnostic=traceback.format_exc()))
    assert len(desc)+len(excluded)==count
    return image,desc,raws,rows,common,extra,excluded

def fixture(image,va,raw,d,seed,raws,common,extra):
    bias=0x40000000+((seed&1)<<32);base=0x1100100;kind=d["kind"];deleting=d["deleting"];mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(0x280));sd.put(obj,0,bias+d["point"],8)
    regions={};rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[];expected=None
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    def point(v):
        x=extra[v];slots[x["got"]]=x["table_va"]
    if not kind:stub(d["base"],d["body"]);closure[d["body"]]=raws[d["body"]]
    owned=[];nodes={};root=0;extra_owned=[]
    slots[d["concrete"]["got"]]=d["concrete"]["table_va"]
    for i,off in enumerate(d["fields"]):
        p=0x1400100+i*0x1000 if seed&(1<<i) else 0
        sd.put(obj,off,p,8);rd|=sd.span(base+off,8)
        if p:regions[p]=bytes((j+seed+i)&255 for j in range(32));release(p,va+44+12*i)
    if not kind:
        closure[GEN]=raws[GEN]
        for i,off in enumerate((0xe8,0xd0)):
            p=0xc00100+i*0x1000 if mode&(1<<i) else 0;owned.append(p);sd.put(obj,off,p,8);rd|=sd.span(base+off,8)
            if p:regions[p]=bytes((i+j+seed)&255 for j in range(32));release(p,GEN+44+i*12)
        # Exact right-first erase with bounded distinct nodes and left chain.
        if mode:
            root=NODE;links=[(NODE+0x1000 if mode&2 else 0,NODE+0x2000 if mode&4 else 0)]
            nodes[root]=links[0]
            for p in links[0]:
                if p:nodes[p]=(0,0)
        def erase(p):
            if p:
                l,r=nodes[p];erase(r);release(p,TREE+52);erase(l)
        for p,(l,r) in sorted(nodes.items()):
            b=bytearray((seed+j*7)&255 for j in range(64));sd.put(b,16,l,8);sd.put(b,24,r,8);regions[p]=bytes(b);rd|=sd.span(p+16,16)
        erase(root);sd.put(obj,0xb0,root,8);rd|=sd.span(base+0xb0,8);wr|=sd.span(base,8)
        b=common["AvatarRenderObject"];slots[b["got"]]=b["table_va"];g=common["GenericAvatarRenderObject"];slots[g["got"]]=g["table_va"]
        stub(common["base"],BASE);closure[BASE]=raws[BASE];stub(common["tree"],TREE);closure[TREE]=raws[TREE]
    if kind:wr|=sd.span(base,8) # exact concrete vptr store at +32 in D0
    if deleting:release(base,mc.STOP-bias)
    if free:
        stub(common["delete"],sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+0x94dac0;assert image.segment(ep,4) is None;stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[base]=bytes(obj);expected=bytearray(obj)
    finalpoint=bias+(d["point"] if kind else common["AvatarRenderObject"]["point"])
    sd.put(expected,0,finalpoint,8)
    res=mc.execute(va,raw,seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=res[-1] if plan else [];u,trace,fpsr,reads,writes,imm,tls,slot_reads=res[:-1] if plan else res
    assert not imm and not tls and fpsr==0 and [e["argument"] for e in events]==free
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and bytes(u.mem_read(base,len(obj)))==expected
    for p,b in regions.items():
        if p!=base:assert bytes(u.mem_read(p,len(b)))==b
    if not kind:assert trace.count(TREE)==1+len(nodes) and trace.count(TREE+48)==len(nodes) and trace.count(BASE)==trace.count(GEN)==1 and common["unwind_site"] not in trace
    for i in range(len(d["fields"])):assert trace.count(va+40+12*i)==bool(seed&(1<<i))
    assert trace.count(va+32)==1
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
    vals=[va,seed,kind,int(deleting),base,base,finalpoint,root,len(nodes),*[x for p,(l,r) in sorted(nodes.items()) for x in (p,l,r)],*obj]
    out=[*expected,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,heap_import_events=events,inputs=vals,result=out)



def generate(a):
    current,rank,prior,_,_=latest_load(a);old=json.loads(pinned(a.old_rank,av.INSPECT_SHA))
    image,ds,raws,rows,common,extra,excluded=derive(a.elf.read_bytes(),current,rank,prior,old,a.kind)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"renderer_owned_extra_fixtures.txt").open("w") as f:
        f.write("gt403-renderer-owned-extra-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(image,va,raws[va],d,seed,raws,common,extra) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],body_sha256=digest(raws[va]),descriptor=d,model="RendererOwnedExtraModel::Destroy",native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,kind=a.kind,common=common,extra=extra,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"renderer_owned_extra_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    print(f"models={len(models)} comparisons={len(models)*CASES} structural={len(excluded)} replay_rejected={len(rejected)}")
    assert models and len(models)+len(excluded)==GROUPS[a.kind][1] and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","two-string","two-deque","custom","final-deque","layouts","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--kind",type=int,choices=(0,1),required=True);generate(p.parse_args())
