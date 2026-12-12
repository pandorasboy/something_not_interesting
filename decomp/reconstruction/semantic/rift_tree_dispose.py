#!/usr/bin/env python3
"""Bounded RiftWings destruction and original recursive integer-tree erase.
Two disjoint acyclic trees of at most three nodes each; optional disjoint
vector storage per node. Check original right-subtree/node/left-subtree
free order and no post-free access. No allocator or generic tree ABI claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import multi_state_dispose as ms
from multi_state_dispose import sd,mc,ed,exact_pointer,unique_defined,relocation
CASES=64
CATALOG=ms.CATALOG
INSPECTION=ms.INSPECTION
INSPECT_SHA=ms.INSPECT_SHA
ROOT=0x1194c48
STATE=0x11959cc
TREE=0x100264c
TREE_PLT=0x98ada0
ROOTS={ROOT:("DisposeEmbedded",1),STATE:("DestroyState",0),TREE:("EraseTree",2)}
NODE=0xb00100
BUF=0xc00100
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for key in ("roots","destructor_targets","bounded_dependencies") for r in inspection[key]}
    raws={}
    for va,size in ((ROOT,12),(STATE,96),(TREE,88)):
        r=rows[va];assert r["size"]==size and {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{v:08x}" for v, in struct.iter_unpack("<I",raw)]==r["words"];raws[va]=raw
    assert raws[ROOT]==struct.pack("<3I",0xf8410c08,0xf9400101,0xd61f0020)
    assert rows[TREE]["body_sha256"]=="6f124b5a17f043078805c8f145729cc714bb3222defbfed03f0e151c6c724e28"
    assert all(e["binding"]==mc.STUBS[e["target"]] for e in rows[TREE]["edges"])
    assert [(e["site"],e["target"],e["kind"]) for e in rows[TREE]["edges"]]==[(TREE+36,TREE_PLT,"call"),(TREE+52,0x96c880,"call"),(TREE+60,0x96c880,"call")]
    assert [(e["site"],e["target"],e["kind"]) for e in rows[STATE]["edges"][:3]]==[(STATE+40,TREE_PLT,"call"),(STATE+52,TREE_PLT,"call"),(STATE+72,0x96c880,"tail")]
    assert all(e["binding"]==mc.STUBS[e["target"]] for e in rows[STATE]["edges"][:3])
    assert mc.STUBS[TREE_PLT]["target_va"]==TREE and "_M_erase" in mc.STUBS[TREE_PLT]["symbol"]
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    b,=[b for b in inspection["bindings"] if b["root"]==ROOT];owner=b["owner"];assert owner=="RiftWingsRenderObject::State"
    t=tables[owner];ctrl=tables[rows[ROOT]["name"][:-len(ed.SUFFIX)]]
    control=[s for s in ctrl["slots"].values() if s["target_va"]==ROOT]
    assert control and control==b["control_slots"] and ctrl["vtable_symbol"]==b["control_table"]
    assert all(image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==ROOT for s in control)
    slot=t["slots"][0];assert t["rtti_evidence"]!="null_rtti" and slot==b["destructor_slot"] and slot["target_va"]==STATE
    assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==STATE
    assert any(n.startswith(owner+"::~State(") for n in ed.virt.demangle(rows[STATE]["aliases"]).values())
    ref,=rows[STATE]["candidate_relocated_adrp_ldr_references"]
    w,v=struct.unpack_from("<I",raws[STATE],12)[0],struct.unpack_from("<I",raws[STATE],20)[0]
    assert w&0x9f00001f==0x90000008 and v&0xffc003ff==0xf9400108
    imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
    got=((STATE+12)&~4095)+(imm<<12)+8*((v>>10)&4095)
    assert got==ref["slot"];p=exact_pointer(image,got,vt)
    assert p and p["symbol"]==t["vtable_symbol"]==ref["symbol"] and p["binding"]!="external_symbol_identity"
    assert vt[p["symbol"]]["va"]==t["vtable_va"]==ref["symbol_va"]
    return dict(owner=owner,control=control,slot=slot,got=got,table_va=t["vtable_va"],address_point=t["address_point"],relocation=p),raws,rows
def fixture(image,root,raw,kind,seed,d,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ+16
    obj=bytearray((i*13+seed*17)&255 for i in range(256));sd.put(obj,16,bias+d["address_point"],8)
    # Each three-node cohort is rooted at index 0; 1 is left and 2 right.
    # Eight shapes (empty, singleton, either child, both, and one-sided chains).
    shapes=[(-1,-1,-1,-1,-1,-1),(-1,-1,-1,-1,-1,-1),(1,-1,-1,-1,-1,-1),(-1,2,-1,-1,-1,-1),(1,2,-1,-1,-1,-1),(1,-1,2,-1,-1,-1),(-1,1,-1,2,-1,-1),(2,1,-1,-1,-1,-1)]
    ntrees=1 if kind==2 else 2
    roots=[];records=[];regions={};rd=set();wr=set()
    for t in range(ntrees):
        shape=(seed//2+t*3)%8;links=shapes[shape]
        start=3*t
        def addr(i):return NODE+0x1000*(start+i) if i>=0 else 0
        roots.append(addr(0) if shape else 0)
        used=set()
        def visit(i):
            if i<0:return
            assert i not in used;used.add(i);visit(links[2*i]);visit(links[2*i+1])
        if shape:visit(0)
        for i in sorted(used):
            a=addr(i);l=addr(links[2*i]);r=addr(links[2*i+1]);v=BUF+0x1000*(start+i) if ((seed//4+i+t)&1) else 0
            b=bytearray((seed+j*7+i)&255 for j in range(64));sd.put(b,16,l,8);sd.put(b,24,r,8);sd.put(b,40,v,8)
            regions[a]=bytes(b)
            if v:regions[v]=bytes((seed+j)&255 for j in range(32))
            records.append((a,l,r,v));rd|=sd.span(a+16,8)|sd.span(a+24,8)|sd.span(a+40,8)
    owned=0 if kind==2 or seed//2%2==0 else BUF+0x9000
    sd.put(obj,24,owned,8)
    if kind!=2:
        sd.put(obj,16+0x60,roots[0],8);sd.put(obj,16+0x30,roots[1],8)
        rd|=sd.span(base+8,8)|sd.span(base+0x60,8)|sd.span(base+0x30,8);wr|=sd.span(base,8)
        if kind==1:rd|=sd.span(base,8)
    regions[sd.gs.OBJ]=bytes(obj)
    if owned:regions[owned]=bytes((i*17+seed)&255 for i in range(32))
    expected=bytearray(obj);closure={};slots={};bindings={};endpoints={};plan=[]
    if kind!=2:
        sd.put(expected,16,bias+d["address_point"],8);slots[d["got"]]=d["table_va"]
        if kind==1:slots[d["slot"]["slot_va"]]=STATE;closure[STATE]=raws[STATE]
    def stub(plt,target,name,external=False):
        rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target) and rec["symbol"]==name
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
    if kind!=2 or records:
        stub(TREE_PLT,TREE,mc.STUBS[TREE_PLT]["symbol"])
        if kind!=2:closure[TREE]=raws[TREE]
    by={r[0]:r[1:] for r in records};free=[]
    def release(p,ret):
        free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def erase(p):
        while p:
            l,r,v=by[p];erase(r)
            if v:release(v,TREE+56)
            release(p,TREE+64);p=l
    for p in roots:erase(p)
    if owned:release(owned,mc.STOP-bias)
    if free:
        stub(0x96c880,sd.DELETE,"_ZdlPv");stub(0x94dac0,0x21000000+0x94dac0,"free",True)
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert hashlib.sha256(closure[sd.DELETE]).hexdigest()==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    args=[base+0x50,roots[0]] if kind==2 else [sd.gs.OBJ if kind==1 else base]
    result=mc.execute(root,raw,seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert not imm and not tls and fpsr==0 and [e["argument"] for e in events]==free
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(sd.gs.OBJ,256))==expected
    for a,b in regions.items():
        if a!=sd.gs.OBJ:assert bytes(u.mem_read(a,len(b)))==b
    assert trace.count(TREE)==ntrees+len(records)
    assert trace.count(TREE+36)==len(records) and trace.count(TREE+60)==len(records)
    if kind!=2:assert trace.count(STATE+40)==trace.count(STATE+52)==1 and trace.count(STATE+72)==bool(owned)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if kind==1 and pc==root+8:assert nxt==STATE and w==0xd61f0020
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[root,seed,kind,bias+d["address_point"],ntrees,*roots,owned,len(records),*[v for r in records for v in r],*obj]
    out=[*expected,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    d,raws,rows=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"rift-tree-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-rift-tree-dispose-v1\n")
        for root,(name,kind) in sorted(ROOTS.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[root]["name"]
            try:cases=[fixture(image,root,raws[root],kind,seed,d,raws) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=len(raws[root]),words=rows[root]["words"],body_sha256=rows[root]["body_sha256"],model="RiftTreeDisposeModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,descriptor=d,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="bounded acyclic disjoint trees of up to three nodes each; exact right-subtree/node/left-subtree ordered synthetic frees, optional vector storage and state pointer; no actual allocator or arbitrary lifetime")
    (a.out/"rift-tree-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==3 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
