#!/usr/bin/env python3
"""Concrete logics, overlay and replacement-sprite deleting destructors.
Original zero-offset base and tree destruction, bounded initialized objects,
ordered synthetic free; no arbitrary receiver, allocator, or unwind claims."""
import avatar_deleting_families as av
from avatar_deleting_families import *
from copy_loop_families import load_catalog,CATALOG
LOG=0xfe84ac
REPL=0xff9f64
OVER=0xff7aa4
SPEC={
 LOG:("AvatarRenderObjectLogics",20,"dc6e4b24e326ee2ecfed56ba03e2874f01b893c2b047bf36410e8100b2a05c3e",12),
 REPL:("DefaultReplacementSpriteRenderObject",156,"227a0f4551c6ab12223cf6f1b00a8432d6ed65992438759ae05fdee52d9d0481",6),
 OVER:("DefaultOverlayRenderObject",4,"c9fbfe8bd1105b017d6ce5937fc3fc20320e540fd0ef5164cd4c5582379fb2b2",5)}
OFFSETS=(0x200,0x1e0,0x1c0,0x1a0,0x188,0x170,0x158,0x140,0x128)
def derive(image,text,symbols,report,native):
    old,raws,oldrows,common,_=av.derive(image,text,symbols,report)
    deps={r["va"]:r for r in report["bounded_direct_dependencies"]}
    g,=[g for g in report["groups"] if g["skeleton_sha256"]==SKELETON]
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
    def body(r):
        va=r["va"];size=r["size"];assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==r["body_sha256"] and sorted(n for _,n in symbols[va])==r["aliases"]
        return b
    def edge(r,b,off,rec,call):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==(0x94000000 if call else 0x14000000)
        assert r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]]
    extra={}
    for v,(owner,size,sha,n) in SPEC.items():
        r=deps[v];assert r["size"]==size and r["body_sha256"]==sha
        b=body(r);raws[v]=b;t=tables[owner]
        assert t["rtti_evidence"]!="null_rtti" and t["slots"][0]["target_va"]==v
        assert image.defined_function(relocation(image,t["slots"][0]["slot_va"]),set(symbols))[0]==v
        d=dict(owner=owner,point=t["address_point"],rtti="_ZTI"+t["vtable_symbol"][4:],slot=t["slots"][0],table_va=t["vtable_va"])
        es={e["offset"]:e["binding"] for e in r["edges"]}
        if v==LOG:assert not es
        else:
            assert chain(d["rtti"],common["GenericAvatarRenderObject"]["rtti"])
            off=152 if v==REPL else 0;assert es[off]["target_va"]==GEN and es[off]["symbol"]=="_ZN25GenericAvatarRenderObjectD2Ev"
            edge(r,b,off,es[off],False);d["base"]=es[off]
            assert set(es)==({off,*range(40,137,12)} if v==REPL else {0})
            if v==REPL:
                for i in range(40,137,12):assert es[i]==common["delete"];edge(r,b,i,es[i],True)
        if v!=OVER:
            ref,=r["candidate_relocated_adrp_ldr_references"];ao,lo=(0,4) if v==LOG else (16,24)
            aw,lw=struct.unpack_from("<I",b,ao)[0],struct.unpack_from("<I",b,lo)[0]
            assert ref["adrp_offset"]==ao and ref["load_offset"]==lo and aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
            imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            got=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
            p=exact_pointer(image,got,vt);assert p and p["symbol"]==ref["symbol"]==t["vtable_symbol"] and p["binding"]!="external_symbol_identity"
            assert vt[p["symbol"]]["va"]==t["vtable_va"]==ref["symbol_va"]
            d.update(got=got,relocation=p)
        extra[v]=d
    desc={};rows={};excluded=[]
    for r in g["members"]:
        e=r["edges"][0]["binding"]
        if not e or e["target_va"] not in SPEC:continue
        va=r["va"];v=e["target_va"];n=native[va]
        assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        b=body(r);assert len(b)==36 and all(a.endswith("D0Ev") for a in r["aliases"])
        callee,delete=[e["binding"] for e in r["edges"]];assert delete==common["delete"]
        edge(r,b,16,callee,True);edge(r,b,32,delete,False)
        ws=list(struct.unpack("<9I",b));ws[4]&=0xfc000000;ws[8]&=0xfc000000;assert digest(struct.pack("<9I",*ws))==SKELETON
        owner=r["name"].rsplit("::~",1)[0];t=tables.get(owner)
        path=chain("_ZTI"+t["vtable_symbol"][4:],extra[v]["rtti"]) if t else None
        if not t or t["rtti_evidence"]=="null_rtti" or not path or t["slots"].get(8,{}).get("target_va")!=va:
            excluded.append(dict(va=va,name=r["name"],reason="unproven_primary_D0_or_zero_offset_RTTI"));continue
        assert image.defined_function(relocation(image,t["slots"][8]["slot_va"]),set(symbols))[0]==va
        raws[va]=b;rows[va]=r;desc[va]=dict(kind={LOG:0,OVER:1,REPL:2}[v],deleting=True,body=v,owner=owner,point=t["address_point"],base=callee,slot=t["slots"][8],rtti_path=path)
    n=native[REPL];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==deps[REPL]["name"]
    rows[REPL]=deps[REPL];desc[REPL]=dict(kind=2,deleting=False,body=REPL,owner=SPEC[REPL][0],point=extra[REPL]["point"],base=None,slot=extra[REPL]["slot"],rtti_path=[extra[REPL]["rtti"]])
    assert len(desc)+len(excluded)==24
    return desc,raws,rows,common,extra,excluded

def fixture(image,va,raw,d,seed,raws,common,extra):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;kind=d["kind"];deleting=d["deleting"];mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(0x220));sd.put(obj,0,bias+d["point"],8)
    regions={};rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[];expected=None
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    def point(v):
        x=extra[v];slots[x["got"]]=x["table_va"]
    if deleting:
        stub(d["base"],d["body"]);closure[d["body"]]=raws[d["body"]]
    owned=[];nodes={};root=0;extra_owned=[]
    if kind==0:
        point(LOG);wr|=sd.span(base,16)
    else:
        if kind==2:
            point(REPL)
            for i,off in enumerate(OFFSETS):
                p=0xd00100+i*0x1000 if ((mode*37+int(mode==7)*511)>>(i%8))&1 else 0
                if mode==7:p=0xd00100+i*0x1000
                sd.put(obj,off,p,8);rd|=sd.span(base+off,8);extra_owned.append(p)
                if p:regions[p]=bytes((i+j+seed)&255 for j in range(32));release(p,REPL+44+i*12)
        stub(extra[d["body"]]["base"],GEN);closure[GEN]=raws[GEN]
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
    if kind==0:sd.put(expected,8,0,8)
    res=mc.execute(va,raw,seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=res[-1] if plan else [];u,trace,fpsr,reads,writes,imm,tls,slot_reads=res[:-1] if plan else res
    assert not imm and not tls and fpsr==0 and [e["argument"] for e in events]==free
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and bytes(u.mem_read(base,len(obj)))==expected
    for p,b in regions.items():
        if p!=base:assert bytes(u.mem_read(p,len(b)))==b
    if kind:assert trace.count(TREE)==1+len(nodes) and trace.count(TREE+48)==len(nodes) and trace.count(BASE)==trace.count(GEN)==1 and common["unwind_site"] not in trace
    else:assert trace.count(LOG)==1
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
    vals=[va,seed,kind,int(deleting),base,finalpoint,root,len(nodes),*[x for p,(l,r) in sorted(nodes.items()) for x in (p,l,r)],*obj]
    out=[*expected,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,heap_import_events=events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=load_catalog(a.catalog)
    p=(a.inspection/"scale-family-evidence.json").read_bytes();assert digest(p)==INSPECT_SHA
    desc,raws,rows,common,extra,excluded=derive(image,text,symbols,json.loads(p),native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar-extra-deleting-families-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-extra-deleting-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(image,va,raws[va],d,seed,raws,common,extra) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raws[va]),body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],model="AvatarExtraDeletingFamiliesModel::Destroy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,common=common,extra=extra,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*16,domain="concrete primary zero-offset avatar receiver; original logic clear, replacement and generic base destruction, optional disjoint storage and bounded three-node tree; synthetic free; no arbitrary ABI or unwind")
    (a.out/"avatar-extra-deleting-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(excluded)==24 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
