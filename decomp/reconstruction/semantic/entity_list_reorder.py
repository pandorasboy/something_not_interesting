#!/usr/bin/env python3
"""Original list node reordering and non-destructive entity removal.
Exact FDE-only hook/unhook, original new/delete and relocation-verified
malloc/free. Synthetic fresh disjoint storage and ordered release, never
execute or claim allocator implementation or pointee destruction.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import world_list_removal as wl
CASES=32
CATALOG=16537976223
INSPECTION=16538236683
ROOTS={0xa149d4:("MoveEntityToBottom",0),0xa14a84:("MoveEntityToTop",1),0xa15148:("MoveComponentToTop",2),0xa15204:("MoveComponentToBottom",3),0xa12bc4:("RemoveEntityWithoutDestruction",4)}
SPECS=((0x38,0xa14a58,0xa14a64,0xa14a80),(0x38,0xa14b08,0xa14b10,0xa14b2c),(0x70,0xa151ac,0xa151b8,0xa151d4),(0x70,0xa15268,0xa15278,0xa15294),(0x38,0xa12c44,0x0,0x0),)
INSERT=0x178572c
NEW=0x1778ac4
NEW_PLT=0x967e70
MALLOC_PLT=0x954260
NODES=wl.NODES+(0xc00100,)
span,put,get=gs.span,gs.put,gs.get
_insert_cache=None
def insert_proof(image):
    global _insert_cache
    if _insert_cache is not None and _insert_cache[0] is image:return _insert_cache[1]
    text,symbols=mc.IMAGE_SYMBOLS
    ranges,_=wl.ind.eh_frame_ranges(image.data,wl.ind.elf_sections(image.data))
    records=[r for r in ranges if r["start_va"]==INSERT]
    assert records and {(r["size"],r["pointer_encoding"],r["augmentation"]) for r in records}=={(28,records[0]["pointer_encoding"],records[0]["augmentation"])}
    assert text[3]<=INSERT<INSERT+28<=text[3]+text[5] and INSERT%4==0
    assert not any(v<INSERT+28 and INSERT<v+max(1,n) for v,entries in symbols.items() for n,_ in entries)
    assert not any(r["start_va"]!=INSERT and r["start_va"]<INSERT+28 and INSERT<r["start_va"]+r["size"] for r in ranges)
    raw=image.file_bytes(INSERT,28);seg=image.segment(INSERT,28)
    assert raw is not None and seg is not None and not image.overlaps_reloc(INSERT,28) and seg not in image.unknown_relocation_segments
    assert struct.unpack_from("<I",raw,24)[0]==0xd65f03c0
    proof=dict(start_va=INSERT,size=28,pointer_encoding=records[0]["pointer_encoding"],augmentation=records[0]["augmentation"],
        fde_records=len(records),body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)])
    _insert_cache=(image,proof)
    return proof
def execute(image,root,raw,seed,args,regions,read,write,freed,allocated,kind):
    bias=0x40000000+((seed&1)<<32);_,delete_site,new_site,insert_site=SPECS[kind]
    closure={};slots={};bindings={};endpoints={};plan=[];fde=[]
    def edge(site,dst,call):
        word,=struct.unpack("<I",image.file_bytes(site,4))
        assert word&0xfc000000==(0x94000000 if call else 0x14000000)
        assert site+4*mc.lift.sign_value(word&0x3ffffff,26)==dst
    def stub(va,name,target,endpoint=False):
        rec=mc.STUBS[va]
        assert rec["symbol"]==name and rec["kind"]==("import_plt" if endpoint else "defined_plt") and rec["target_va"]==(0 if endpoint else target)
        if endpoint:
            assert image.segment(target,4) is None;endpoints[target]=rec
        slots[rec["slot_va"]]=target;bindings[va]=rec
        closure[va]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
    if freed:
        fde.append(wl.fde_proof(image));closure[wl.UNLINK]=image.file_bytes(wl.UNLINK,20)
        delete=image.file_bytes(wl.DELETE,4)
        assert {s for s,_ in mc.IMAGE_SYMBOLS[1][wl.DELETE]}=={4} and hashlib.sha256(delete).hexdigest()=="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
        closure[wl.DELETE]=delete;edge(delete_site,wl.DELETE_PLT,True);edge(wl.DELETE,wl.FREE_PLT,False)
        stub(wl.DELETE_PLT,"_ZdlPv",wl.DELETE);stub(wl.FREE_PLT,"free",0x21000000+wl.FREE_PLT,True)
        plan.append((wl.DELETE,wl.DELETE,wl.FREE_PLT,delete_site+4,freed,None))
    if allocated:
        assert freed and NODES[5]!=freed and len(regions[NODES[5]])==24 and NODES[5]%16==0
        fde.append(insert_proof(image));closure[INSERT]=image.file_bytes(INSERT,28)
        new=image.file_bytes(NEW,112)
        assert {s for s,_ in mc.IMAGE_SYMBOLS[1][NEW]}=={112} and hashlib.sha256(new).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
        closure[NEW]=new;edge(new_site,NEW_PLT,True);edge(0x1778adc,MALLOC_PLT,True);edge(insert_site,INSERT,False)
        stub(NEW_PLT,"_Znwm",NEW);stub(MALLOC_PLT,"malloc",0x21000000+MALLOC_PLT,True)
        plan.append((NEW,0x1778adc,MALLOC_PLT,0x1778ae0,24,NODES[5]))
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,args,regions,read,read,write,write,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert not imm and not tls and fpsr==0
    assert [e["argument"] for e in events]==([freed] if freed else [])+([24] if allocated else [])
    bodies={root:raw,**closure}
    code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    for ep in endpoints:assert ep not in code;code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP]
    assert trace[0]==root and set(bodies)<=set(trace)
    slot_targets={v:next((ep for ep,record in endpoints.items() if record==r),r["target_va"]) for v,r in bindings.items()}
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        start,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            assert start in bindings and pc==start+12 and nxt==slot_targets[start]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert trace.count(wl.UNLINK)==int(bool(freed)) and trace.count(INSERT)==int(bool(allocated))
    return u,dict(trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        heap_import_events=events,bindings=[bindings[v] for v in sorted(bindings)],
        closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())],
        fde_dependencies=fde)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    off,*_=SPECS[kind];sent=gs.OBJ+off
    component=kind in (2,3)
    n=1+seed%5 if kind<2 else [0,1,2,3,4,5,5,5][seed%8]
    target=0 if kind>=2 and seed//8==3 else 0x800100+((seed&1)<<32)
    other=0x900100
    chosen=seed//5%n if n else 0
    payload=[target if i==chosen or seed%4==0 and i>=chosen else other for i in range(5)]
    if kind>=2 and seed in (9,10,18,19):payload=[other]*5
    # Distinct null slots demonstrate the entity null-payload skip.
    if kind in (0,1,4):
        for i in range(chosen):payload[i]=0 if i%2==0 else other
    ob=bytearray((i*13+seed*17)&255 for i in range(0x400))
    head=[NODES[0] if n else sent,NODES[n-1] if n else sent]
    put(ob,off,head[0],8);put(ob,off+8,head[1],8)
    nodes=[[NODES[i+1] if i+1<n else sent,NODES[i-1] if 0<i<n else sent,payload[i]] for i in range(5)]
    nodes.append([0xa55a0011+seed,0x9876abcdef+seed,0x123456789abcdef0+seed])
    regions={gs.OBJ:bytes(ob),**{at:struct.pack("<3Q",*row) for at,row in zip(NODES,nodes)}}
    expected={at:bytearray(blob) for at,blob in regions.items()};read=set();write=set()
    def loc(at):return (gs.OBJ,off) if at==sent else (at,0)
    def rd(at,o,n=8):read.update(span(at+o,n))
    def val(at,o):return get(expected[at],o,8)
    def wr(at,o,v):put(expected[at],o,v,8);write.update(span(at+o,8))
    rd(gs.OBJ,off)
    if not component:
        for at in NODES[:n]:rd(at,0)
    p=head[0];freed=allocated=removed=0
    while p!=sent:
        rd(p,16);match=val(p,16)==target and (component or target!=0)
        if not match:rd(p,0);p=val(p,0);continue
        if component:wr(p,16,0)
        rd(p,0,16);follow,prev=val(p,0),val(p,8)
        a,o=loc(follow);wr(a,o+8,prev)
        a,o=loc(prev);wr(a,o,follow)
        if component:rd(p,16);wr(p,16,0)
        freed=p
        if kind==4:removed=1;break
        if target:
            if kind in (0,3):rd(gs.OBJ,off);at=val(gs.OBJ,off)
            else:at=sent
            a,o=loc(at);rd(a,o+8);before=val(a,o+8)
            fresh=NODES[5];wr(fresh,0,0);wr(fresh,8,0);wr(fresh,16,target)
            wr(fresh,0,at);wr(fresh,8,before)
            a,o=loc(before);wr(a,o,fresh)
            a,o=loc(at);wr(a,o+8,fresh)
            allocated=24
        break
    if kind<2:assert freed and allocated
    u,e=execute(image,root,raw,seed,[gs.OBJ,target,0],regions,read,write,freed,allocated,kind)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    if kind==4:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==removed
    result=list(struct.unpack("<2Q",bytes(u.mem_read(sent,16))))
    for at in NODES:result.extend(struct.unpack("<3Q",bytes(u.mem_read(at,24))))
    result.extend([freed,allocated,removed])
    vals=[root,seed,kind,sent,target,kind,n,*NODES,*head,*[x for row in nodes for x in row]]
    return vals+result,dict(seed=seed,bias=bias,inputs=vals,result=result,**e)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23630
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"list-rtti-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==16
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"entity-list-reorder-fixtures.txt").open("w") as f:
        f.write("gt403-entity-list-reorder-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="EntityListReorderModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded circular list up to five nodes; existing nonnull entity matches, component null/miss branches, non-destructive remove; exact FDE hook/unhook and successful fresh allocation/deallocation boundary")
    (a.out/"entity-list-reorder-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
