#!/usr/bin/env python3
"""Exact original world-list removal, conditional only on external free.
FDE-only unlink is an exact local dependency, never a counted root.
Finite initialized circular doubly-linked lists; no external allocator body,
live object lifetime, concurrent mutation or arbitrary imported callback.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,sys
import game_state as gs
import matrix_closure as mc
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"indirect"))
import lift_indirect as ind
CASES=32
CATALOG=16537976223
INSPECTION=16535955940
ROOTS={0xb83be4:("RemoveDoor",0),0xb84368:("RemoveDimensionBlock",1),0xb84410:("RemoveDeathTrapWall",2),0xb844b8:("RemoveLightningCloud",3),0xb84560:("RemoveCheckoutCounter",4),0xb84608:("RemovePlayingCard",5),0xb846b0:("RemoveAutoActionBlock",6),0xb84758:("RemovePVENPC",7),0xb84904:("RemovePressingPads",8),0xb849b0:("RemoveDunckingBucket",9),0xb8573c:("RemoveOtherWorldlyWarningLight",10),0xb857cc:("RemoveStarshipItem",11),0xb8585c:("RemoveStarshipHullTile",12)}
SPECS=((0x108,0),(0x238,1),(0x248,1),(0x258,1),(0x268,1),(0x278,1),(0x2b8,1),(0x340,1),(0x2c8,1),(0x2d8,1),(0x288,0),(0x298,0),(0x2a8,0),)
UNLINK=0x1785748
DELETE=0x1776dc8
DELETE_PLT=0x96c880
FREE_PLT=0x94dac0
NODES=tuple(0x700100+i*0x10000 for i in range(5))
span,put,get=gs.span,gs.put,gs.get
_fde_cache=None
def fde_proof(image):
    global _fde_cache
    if _fde_cache is not None and _fde_cache[0] is image:return _fde_cache[1]
    text,symbols=mc.IMAGE_SYMBOLS
    ranges,stats=ind.eh_frame_ranges(image.data,ind.elf_sections(image.data))
    records=[r for r in ranges if r["start_va"]==UNLINK]
    assert records and {(r["size"],r["pointer_encoding"],r["augmentation"]) for r in records}=={(20,records[0]["pointer_encoding"],records[0]["augmentation"])}
    assert text[3]<=UNLINK<UNLINK+20<=text[3]+text[5] and UNLINK%4==0
    assert not any(v<UNLINK+20 and UNLINK<v+max(1,n) for v,entries in symbols.items() for n,_ in entries)
    assert not any(r["start_va"]!=UNLINK and r["start_va"]<UNLINK+20 and UNLINK<r["start_va"]+r["size"] for r in ranges)
    raw=image.file_bytes(UNLINK,20);assert raw is not None
    seg=image.segment(UNLINK,20);assert seg is not None and not image.overlaps_reloc(UNLINK,20) and seg not in image.unknown_relocation_segments
    assert struct.unpack_from("<I",raw,16)[0]==0xd65f03c0
    proof=dict(start_va=UNLINK,size=20,pointer_encoding=records[0]["pointer_encoding"],augmentation=records[0]["augmentation"],
        fde_records=len(records),body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)])
    _fde_cache=(image,proof)
    return proof
def execute(image,root,raw,seed,args,regions,read,write,freed,all_matches):
    bias=0x40000000+((seed&1)<<32)
    proof=fde_proof(image)
    closure={};slots={};bindings={};endpoints={};plan=[]
    if freed:
        unlink=image.file_bytes(UNLINK,20);delete=image.file_bytes(DELETE,4)
        assert hashlib.sha256(delete).hexdigest()=="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
        assert {s for s,_ in mc.IMAGE_SYMBOLS[1][DELETE]}=={4}
        d=mc.STUBS[DELETE_PLT];f=mc.STUBS[FREE_PLT]
        assert d["kind"]=="defined_plt" and d["target_va"]==DELETE and d["symbol"]=="_ZdlPv"
        assert f["kind"]=="import_plt" and f["target_va"]==0 and f["symbol"]=="free"
        ep=0x21000000+FREE_PLT;assert image.segment(ep,4) is None
        endpoints[ep]=f
        slots={d["slot_va"]:DELETE,f["slot_va"]:ep};bindings={DELETE_PLT:d,FREE_PLT:f}
        closure={UNLINK:unlink,DELETE:delete,**{v:b"".join(int(w,16).to_bytes(4,"little") for w in r["words"]) for v,r in bindings.items()}}
        return_site=root+0x48 if all_matches else mc.STOP-bias
        # Verify the direct caller edge, and original delete tail.
        site=root+(0x44 if all_matches else 0x4c)
        word,=struct.unpack("<I",image.file_bytes(site,4))
        assert word&0xfc000000==(0x94000000 if all_matches else 0x14000000)
        assert site+4*mc.lift.sign_value(word&0x3ffffff,26)==DELETE_PLT
        dw,=struct.unpack("<I",delete);assert dw&0xfc000000==0x14000000 and DELETE+4*mc.lift.sign_value(dw&0x3ffffff,26)==FREE_PLT
        plan=[(DELETE,DELETE,FREE_PLT,return_site,n,None) for n in freed]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,args,regions,read,read,write,write,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert not imm and not tls and fpsr==0
    assert [e["argument"] for e in events]==freed
    bodies={root:raw,**closure}
    code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    for ep in endpoints:assert ep not in code;code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];executed=set(trace)
    assert trace[0]==root and set(bodies)<=executed
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        start,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            assert start in bindings and pc==start+12 and nxt==(ep if start==FREE_PLT else DELETE)
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert trace.count(UNLINK)==len(freed)==trace.count(DELETE)
    return u,dict(trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        heap_import_events=events,bindings=[bindings[v] for v in sorted(bindings)],
        closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())],
        fde_dependency=proof if freed else None)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    off,all_matches=SPECS[kind];sent=gs.OBJ+off
    n=[0,1,2,3,4,5,5,5][seed%8]
    target=0 if seed//8==3 else 0x800100+((seed&1)<<32)
    other=0x900100
    mode=seed//8
    payload=[target if (mode==0 or mode==1 and i%2==0 or mode==2 and i==n-1 or mode==3 and i%2==1) else other for i in range(5)]
    # Ensure genuine misses as well as duplicates and head/middle/tail removal.
    if seed in (9,10,18,19):payload=[other]*5
    world=bytearray((i*13+seed*17)&255 for i in range(0x400))
    head=[NODES[0] if n else sent,NODES[n-1] if n else sent]
    put(world,off,head[0],8);put(world,off+8,head[1],8)
    nodes=[]
    for i,at in enumerate(NODES):
        nodes.append([NODES[i+1] if i+1<n else sent,NODES[i-1] if 0<i<n else sent,payload[i]])
    regions={gs.OBJ:bytes(world),**{at:struct.pack("<3Q",*row) for at,row in zip(NODES,nodes)}}
    expected={at:bytearray(blob) for at,blob in regions.items()};read=set();write=set();freed=[]
    def loc(at):return (gs.OBJ,off) if at==sent else (at,0)
    def rd(at,o,n=8):read.update(span(at+o,n))
    def val(at,o):return get(expected[at],o,8)
    def wr(at,o,v):put(expected[at],o,v,8);write.update(span(at+o,8))
    if not (all_matches and not target):
        rd(gs.OBJ,off);p=head[0]
        while p!=sent:
            assert p in NODES[:n] and p not in freed
            rd(p,16);match=val(p,16)==target
            if all_matches or not match:rd(p,0)
            follow=val(p,0)
            if match:
                rd(p,0,16);prev=val(p,8)
                a,o=loc(follow);wr(a,o+8,prev)
                a,o=loc(prev);wr(a,o,follow)
                freed.append(p)
                if not all_matches:break
            p=follow
    u,e=execute(image,root,raw,seed,[gs.OBJ,target],regions,read,write,freed,all_matches)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    result=list(struct.unpack("<2Q",bytes(u.mem_read(sent,16))))
    for at in NODES:result.extend(struct.unpack("<3Q",bytes(u.mem_read(at,24))))
    result.extend([len(freed),*freed,*([0]*(5-len(freed)))])
    vals=[root,seed,all_matches,sent,target,all_matches,n,*NODES,*head,*[x for row in nodes for x in row]]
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
    inspected=json.loads((a.inspection/"renderer-ownership-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"world-list-removal-fixtures.txt").open("w") as f:
        f.write("gt403-world-list-removal-v1\n")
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
            accepted.append(dict(**r,model="WorldListRemovalModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded circular doubly linked list of up to five initialized nodes, exact FDE-only unlink and original delete wrappers, first/all match and null guard, conditional ordered free only")
    (a.out/"world-list-removal-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
