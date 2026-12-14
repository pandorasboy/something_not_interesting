#!/usr/bin/env python3
"""Concrete renderer deleting bodies and nonvirtual adjusted D0 thunks.
Exact primary and secondary RTTI/slots, actual base/tree closure; bounded
disjoint resource and object snapshots with ordered synthetic free only."""
import argparse,csv,json,pathlib,struct,traceback
import avatar_deleting_families as av
from avatar_deleting_families import *
from avatar_extra_deleting_families import REPL,OFFSETS,LOG
from type_layout import function_slot,raw as unrelocated
import frontier185b as frontier
from ordered_tree_single_erase import pinned
GROUPS={1:("716d0c131287798de04caca9f0a3f09316dbaa2fbe09ece76d3f8b579230c408",13,40),2:("0fc98fff7078126eb230873ece65b32b0f8f0fb1da1d6ec0346685f3280e9ae3",12,116)}
RESOURCE_OFFSETS=(0x258,0x250,0x248,0x228)
PRIOR=16763661881
PRIOR_SHA="8735de97047749279776dda2c9b6f68aa8b50f534059acd9365837a2d24a8bbc"
PRIOR_SUMMARY="2a7c2a774eb76ab677d75440e3869d853c542ac39ac9a94c40235a247df1f992"
CASES=32
def load(a):
    current,rank,prior,_=frontier.load(a.catalog,a.rank,a.delta,a.game)
    rows=list(csv.DictReader(pinned(a.prior/"verified-delta.tsv",PRIOR_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.prior/"verified-delta-summary.json",PRIOR_SUMMARY))
    newer={int(r["elf_va"],16) for r in rows}
    assert len(rows)==len(newer)==64 and prior<newer and summary["verified_union_count"]==30011 and summary["delta_sha256"]==PRIOR_SHA
    assert all(frontier.eligible(current,set(),v) for v in newer)
    old=json.loads(pinned(a.old_rank,av.INSPECT_SHA))
    return current,rank,newer,old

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
    extra={}
    if kind==2:
        r=next(r for r in rank["bounded_direct_dependencies"] if r["va"]==REPL)
        assert r["size"]==156 and r["body_sha256"]=="227a0f4551c6ab12223cf6f1b00a8432d6ed65992438759ae05fdee52d9d0481"
        b=body(r);raws[REPL]=b;t=tables["DefaultReplacementSpriteRenderObject"]
        assert t["rtti_evidence"]!="null_rtti" and t["slots"][0]["target_va"]==REPL and image.defined_function(relocation(image,t["slots"][0]["slot_va"]),set(symbols))[0]==REPL
        assert chain("_ZTI"+t["vtable_symbol"][4:],common["GenericAvatarRenderObject"]["rtti"])
        es={e["offset"]:e["binding"] for e in r["edges"]};assert set(es)=={152,*range(40,137,12)}
        for off in range(40,137,12):assert es[off]==common["delete"];edge(r,b,off,es[off],True)
        assert es[152]["target_va"]==GEN and es[152]["symbol"]=="_ZN25GenericAvatarRenderObjectD2Ev";edge(r,b,152,es[152],False)
        extra[REPL]=dict(base=es[152],**got(r,b,t))
    sha,count,size=GROUPS[kind];g,=[g for g in rank["groups"] if g["skeleton_sha256"]==sha];assert g["count"]==count and g["size"]==size
    desc={};rows={};excluded=[]
    for r in g["members"]:
        v=r["va"];assert frontier.eligible(current,prior,v) and current[v]["name"]==r["name"] and not r["indirect_sites"]
        b=body(r);es={e["offset"]:e["binding"] for e in r["edges"]}
        active=([20,36] if kind==1 else [40,56,72,88,96,112]);assert sorted(es)==active
        for off in active:edge(r,b,off,es[off],off!=active[-1])
        assert es[active[-1]]==common["delete"]
        target=GEN if kind==1 else REPL
        call=es[20 if kind==1 else 96];assert call["target_va"]==target and call["symbol"]==("_ZN25GenericAvatarRenderObjectD2Ev" if kind==1 else "_ZN36DefaultReplacementSpriteRenderObjectD2Ev")
        if kind==2:assert all(es[o]==common["delete"] for o in active[:4])
        owner=r["name"].removeprefix("non-virtual thunk to ").rsplit("::~",1)[0];t=tables.get(owner)
        try:
            assert t and t["rtti_evidence"]!="null_rtti"
            ts="_ZTI"+t["vtable_symbol"][4:];assert ts in types and ts in ti
            primary=t["slots"][8];assert image.defined_function(relocation(image,primary["slot_va"]),set(symbols))[0]==primary["target_va"]
            chain_to=common["GenericAvatarRenderObject"]["rtti"] if kind==1 else "_ZTI26TransformItemsRenderObject"
            path=chain(ts,chain_to);assert path
            d=dict(kind=kind,body=target,base=call,point=t["address_point"],owner=owner,primary_slot=primary,rtti_path=path)
            if kind==1:
                assert all(n.startswith("_ZThn296_") and n.endswith("D0Ev") for n in r["aliases"])
                assert {"_Z"+n.removeprefix("_ZThn296_") for n in r["aliases"]}&{n for _,n in symbols[primary["target_va"]]}
                assert struct.unpack_from("<I",b,12)[0]==0xd104a013
                assert not r["candidate_relocated_adrp_ldr_references"]
                candidates=[]
                for h in range(t["vtable_va"]+16,t["vtable_va"]+vt[t["vtable_symbol"]]["size"]-31,8):
                    if unrelocated(image,h,8)!=struct.pack("<q",-296):continue
                    p=exact_pointer(image,h+8,{ts:ti[ts]})
                    s=function_slot(image,h+24,set(symbols))
                    if p and p["binding"]!="external_symbol_identity" and s and s["target_va"]==v:candidates.append((h,p,s))
                assert len(candidates)==1
                h,p,s=candidates[0];subpaths=[p for n,o,p in paths(ts) if o==296 and n in types]
                assert subpaths
                d.update(secondary_point=h+16,secondary_rtti=p,secondary_slot=s,secondary_paths=subpaths,offset_to_top=-296)
            else:
                assert primary["target_va"]==v and all(n.endswith("D0Ev") and not n.startswith("_ZTh") for n in r["aliases"])
                assert chain(chain_to,"_ZTI36DefaultReplacementSpriteRenderObject")
                d["transform"]=got(r,b,tables["TransformItemsRenderObject"])
            desc[v]=d;rows[v]=r;raws[v]=b
        except (AssertionError,KeyError) as e:
            excluded.append(dict(va=v,name=r["name"],reason="concrete_rtti_or_slot_proof_not_established",diagnostic=traceback.format_exc()))
    assert len(desc)+len(excluded)==count
    return image,desc,raws,rows,common,extra,excluded

def fixture(image,va,raw,d,seed,raws,common,extra):
    bias=0x40000000+((seed&1)<<32);base=0x1100100;kind=d["kind"];deleting=True;mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(0x280));sd.put(obj,0,bias+d["point"],8)
    if kind==1:sd.put(obj,0x128,bias+d["secondary_point"],8)
    regions={};rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[];expected=None
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    def point(v):
        x=extra[v];slots[x["got"]]=x["table_va"]
    stub(d["base"],d["body"]);closure[d["body"]]=raws[d["body"]]
    owned=[];nodes={};root=0;extra_owned=[]
    if kind==0:
        point(LOG);wr|=sd.span(base,16)
    else:
        if kind==2:
            slots[d["transform"]["got"]]=d["transform"]["table_va"]
            for i,off in enumerate(RESOURCE_OFFSETS):
                p=0x1400100+i*0x1000 if mode&(1<<i) else 0
                sd.put(obj,off,p,8);rd|=sd.span(base+off,8)
                if i<3:wr|=sd.span(base+off,8)
                if p:regions[p]=bytes((i+j+seed)&255 for j in range(32));release(p,va+44+i*16)
            point(REPL)
            for i,off in enumerate(OFFSETS):
                p=0xd00100+i*0x1000 if ((mode*37+int(mode==7)*511)>>(i%8))&1 else 0
                if mode==15:p=0xd00100+i*0x1000
                sd.put(obj,off,p,8);rd|=sd.span(base+off,8);extra_owned.append(p)
                if p:regions[p]=bytes((i+j+seed)&255 for j in range(32));release(p,REPL+44+i*12)
        if kind==2:stub(extra[REPL]["base"],GEN)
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
    if deleting:release(base,mc.STOP-bias)
    if free:
        stub(common["delete"],sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+0x94dac0;assert image.segment(ep,4) is None;stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[base]=bytes(obj);expected=bytearray(obj)
    finalpoint=bias+(extra[LOG]["point"] if kind==0 else common["AvatarRenderObject"]["point"])
    sd.put(expected,0,finalpoint,8)
    if kind==2:
        for off in RESOURCE_OFFSETS[:3]:sd.put(expected,off,0,8)
    res=mc.execute(va,raw,seed,[base+(0x128 if kind==1 else 0)],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=res[-1] if plan else [];u,trace,fpsr,reads,writes,imm,tls,slot_reads=res[:-1] if plan else res
    assert not imm and not tls and fpsr==0 and [e["argument"] for e in events]==free
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and bytes(u.mem_read(base,len(obj)))==expected
    for p,b in regions.items():
        if p!=base:assert bytes(u.mem_read(p,len(b)))==b
    if kind:assert trace.count(TREE)==1+len(nodes) and trace.count(TREE+48)==len(nodes) and trace.count(BASE)==trace.count(GEN)==1 and common["unwind_site"] not in trace
    else:assert trace.count(LOG)==1
    assert trace.count(REPL)==int(kind==2)
    if kind==2:
        for i in range(4):assert trace.count(va+40+16*i)==bool(mode&(1<<i))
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
    vals=[va,seed,kind,int(deleting),base,base+(0x128 if kind==1 else 0),finalpoint,root,len(nodes),*[x for p,(l,r) in sorted(nodes.items()) for x in (p,l,r)],*obj]
    out=[*expected,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,heap_import_events=events,inputs=vals,result=out)


def generate(a):
    current,rank,prior,old=load(a);data=a.elf.read_bytes()
    image,desc,raws,rows,common,extra,excluded=derive(data,current,rank,prior,old,a.kind)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"renderer_deleting_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-renderer-deleting-frontier-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(image,va,raws[va],d,seed,raws,common,extra) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],body_sha256=digest(raws[va]),descriptor=d,model="RendererDeletingFrontierModel::Destroy",native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=frontier.frontier.CATALOG,source_delta_artifact=PRIOR,inspection_artifact=frontier.frontier.RANK,coverage_credit=0,kind=a.kind,common=common,extra=extra,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"renderer_deleting_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected+excluded:print(e)
    print(f"models={len(models)} comparisons={len(models)*CASES} structural={len(excluded)} replay_rejected={len(rejected)}")
    assert models and len(models)+len(excluded)==GROUPS[a.kind][1] and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","prior","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--kind",type=int,choices=(1,2),required=True);generate(p.parse_args())
