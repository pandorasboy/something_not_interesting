#!/usr/bin/env python3
"""NotificationQueue<WebsocketBufferEvent>::EventData assignment.
Actual nested RefCountedObject no-op assignment, SmartPtr nonterminal
atomic ownership transfer, and scalar overwrite. Initialized distinct
snapshots; no terminal release, concurrency, or general ABI claim."""
import argparse,json,pathlib,struct,traceback
import smartptr_assignment_families as sa
from smartptr_assignment_families import bf,sd,mc,ac,digest,SOURCE,CTRL,CAS
from ordered_tree_single_erase import pinned
from frontier185f import load,eligible,DELTA
ROOT=0x168d078
EVENT=0x168d038
REFASSIGN=0x14062c8
ASSIGN=0x151e3c0
GROUP="248af7038c5f91a94c3f80a73abfc792c5169144166a71ef80184b2fa5f34684"
CASES=32
def derive(data,current,rank,prior,old):
    assert digest(data)==mc.lift.SHA and eligible(current,prior,ROOT)
    image,text,symbols=sd.setup(data)
    ds,raws,_=sa.derive(image,text,symbols,old)
    assert ASSIGN in ds and current[ASSIGN]["semantic_model"]=="SmartPtrAssignmentFamiliesModel::Assign"
    assert current[EVENT]["semantic_model"]=="OrderedDelegationModel::calls_2" and current[REFASSIGN]["machine_lift"]
    rows={r["va"]:r for g in rank["groups"] for r in g["members"]}
    rows.update({r["va"]:r for r in rank["bounded_direct_dependencies"]})
    def exact(v,size,sha):
        r=rows[v];assert r["size"]==size and r["body_sha256"]==sha and {s for s,_ in symbols[v]}=={size}
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        assert r["aliases"]==sorted(n for _,n in symbols[v]) and r["name"]==current[v]["name"] and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        b=image.file_bytes(v,size);assert digest(b)==sha
        return r,b
    r,b=exact(ROOT,68,"d7b495de441d626955b77b47aa49f710947dc735d9fb94f82c5a2fa5560749c6")
    ev,eb=exact(EVENT,64,"0c03726eb8dcfc7186c130eefa66f2236b970ce36e3fd680205dcf0fc00d419e")
    rr,rb=exact(REFASSIGN,24,"12e9714882330eef33a2557f2e0357084b9a11abcc61c684f7395a455480002a")
    assert not rr["edges"]
    assert struct.unpack("<6I",rb)==(0xd10043ff,0xf90007e0,0xf90003e1,0xf94007e0,0x910043ff,0xd65f03c0)
    def edge(r,b,off,target):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [n for _,n in symbols[target]]
        assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        return rec
    assert [e["offset"] for e in r["edges"]]==[36] and [e["offset"] for e in ev["edges"]]==[24,48]
    event=edge(r,b,36,EVENT);ref=edge(ev,eb,24,REFASSIGN);smart=edge(ev,eb,48,ASSIGN)
    ws=list(struct.unpack("<17I",b));ws[9]&=0xfc000000;assert digest(struct.pack("<17I",*ws))==GROUP
    d=dict(ds[ASSIGN],event=event,ref=ref,smart=smart,root=ROOT,body_sha256=digest(b),event_sha256=digest(eb),ref_sha256=digest(rb),name=r["name"])
    return image,d,{**raws,ROOT:b,EVENT:eb,REFASSIGN:rb}
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2%8;A,B=CTRL
    old,new=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))[mode]
    ca=(2,3,1,17,2,0x7ffffffe,7,2)[mode];cb=(3,17,2,3,1,0x7fffffff,2,0x7ffffffe)[mode]
    self=bytearray((i*13+seed*17)&255 for i in range(40));source=bytearray((i*7+seed*11)&255 for i in range(40))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    sd.put(self,24,old,8);sd.put(source,24,new,8);sd.put(blocks[0],8,ca);sd.put(blocks[1],8,cb)
    want=bytearray(self);want[32:40]=source[32:40];expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=sd.span(base+24,8)|sd.span(SOURCE+24,16);wr=sd.span(base+32,8);slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    stub(d["event"]);stub(d["ref"]);stub(d["smart"])
    if old!=new:
        stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base+24,8);sd.put(want,24,new,8)
        if new:
            j=CTRL.index(new);count=sd.get(expected[j],8);assert 0<count<0x7fffffff
            rd|=sd.span(new+8,4);wr|=sd.span(new+8,4);sd.put(expected[j],8,count+1);stub(d["cas"])
        if old:
            j=CTRL.index(old);count=sd.get(expected[j],8);assert count>=2
            rd|=sd.span(old+8,4);wr|=sd.span(old+8,4);sd.put(expected[j],8,count-1);stub(d["decref"]);stub(d["decrement"])
    result=mc.execute(va,raw,seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,40))==want and bytes(u.mem_read(SOURCE,40))==source and u.reg_read(ac.UC_ARM64_REG_X0)==base
    for p,b in zip(CTRL,expected):assert bytes(u.mem_read(p,32))==b
    assert trace.count(ASSIGN)==trace.count(REFASSIGN)==trace.count(EVENT)==1
    assert trace.count(d["copy"]["target_va"])==trace.count(d["exchange"]["target_va"])==int(old!=new)
    assert trace.count(CAS)==int(old!=new and bool(new))
    assert trace.count(bf.DECREF)==trace.count(bf.DEC)==int(old!=new and bool(old)) and bf.DECREF+60 not in trace
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            o=mc.lift.decode(w)
            if o and o[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*o[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,base,*CTRL,*self,*source,*blocks[0],*blocks[1]]
    out=[*want,*expected[0],*expected[1],base]
    return vals+out,dict(seed=seed,bias=bias,old=old,new=new,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])


def generate(a):
    current,rank,prior,_,_=load(a);old=json.loads(pinned(a.old_rank,sa.INSPECT_SHA))
    image,d,raws=derive(a.elf.read_bytes(),current,rank,prior,old)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"websocket_event_assignment_fixtures.txt").open("w") as f:
        f.write("gt403-websocket-event-assignment-v1\n")
        try:
            batch=[fixture(image,ROOT,raws[ROOT],d,s,raws) for s in range(CASES)]
            models=[d];cases=[e for _,e in batch]
            for vals,_ in batch:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
        except Exception:rejected.append(dict(va=ROOT,diagnostic=traceback.format_exc()))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,cases=cases,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"websocket_event_assignment_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==1 and len(cases)==CASES and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
