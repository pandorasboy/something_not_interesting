#!/usr/bin/env python3
"""Offline notification data copy assignment. Original nested scalar and
String::operator=, RefCountedObject no-op and nonterminal String handle
atomic retain/exchange/release. Independent entry at both defined starts.
No live authentication, token handling, terminal release or concurrency."""
import argparse,json,pathlib,struct,traceback
import smartptr_assignment_families as sa
from smartptr_assignment_families import bf,sd,mc,ac,digest,SOURCE,CTRL,CAS
from ordered_tree_single_erase import pinned
from frontier185h import load,eligible,DELTA
ROOT=0x1699214
EVENT=0x16991c4
REFASSIGN=0x14062c8
STRING=0x1443c64
ASSIGN=0x151d0e4
GROUP="248af7038c5f91a94c3f80a73abfc792c5169144166a71ef80184b2fa5f34684"
CASES=32
def derive(data,current,rank,prior,old):
    assert digest(data)==mc.lift.SHA and all(eligible(current,prior,v) for v in (ROOT,EVENT))
    image,text,symbols=sd.setup(data)
    ds,raws,_=sa.derive(image,text,symbols,old)
    assert ASSIGN in ds and current[ASSIGN]["semantic_model"]=="SmartPtrAssignmentFamiliesModel::Assign"
    assert current[STRING]["semantic_model"]=="FramedDelegationModel::defined_plt" and current[REFASSIGN]["machine_lift"]
    rows={r["va"]:r for g in rank["groups"] for r in g["members"]}
    rows.update({r["va"]:r for r in rank["bounded_direct_dependencies"]})
    def exact(v,size,sha):
        r=rows[v];assert r["size"]==size and r["body_sha256"]==sha and {s for s,_ in symbols[v]}=={size}
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        assert r["aliases"]==sorted(n for _,n in symbols[v]) and r["name"]==current[v]["name"] and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        b=image.file_bytes(v,size);assert digest(b)==sha
        return r,b
    r,b=exact(ROOT,68,"e145b3f8b79eff6b138cc9e9558eddbb2d47141dabd71a91ed603e54218f93b1")
    ev,eb=exact(EVENT,80,"2598213e30809730980b5edd3dcd7547d53759ae19101c9aff7a51cc7d43a53e")
    sr,sb=exact(STRING,40,"d63ecbb304f43a56c87e66b8c4f43c797dec5021704fc695288d7d62b76ac08c")
    rr,rb=exact(REFASSIGN,24,"12e9714882330eef33a2557f2e0357084b9a11abcc61c684f7395a455480002a")
    assert not rr["edges"]
    assert struct.unpack("<6I",rb)==(0xd10043ff,0xf90007e0,0xf90003e1,0xf94007e0,0x910043ff,0xd65f03c0)
    def edge(r,b,off,target):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [n for _,n in symbols[target]]
        assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        return rec
    assert [e["offset"] for e in r["edges"]]==[36] and [e["offset"] for e in ev["edges"]]==[24,64]
    event=edge(r,b,36,EVENT);ref=edge(ev,eb,24,REFASSIGN);string=edge(ev,eb,64,STRING);smart=edge(sr,sb,24,ASSIGN)
    assert [e["offset"] for e in sr["edges"]]==[24]
    ws=list(struct.unpack("<17I",b));ws[9]&=0xfc000000;assert digest(struct.pack("<17I",*ws))==GROUP
    d=dict(ds[ASSIGN],event=event,ref=ref,string=string,smart=smart,root=ROOT,body_sha256=digest(b),event_sha256=digest(eb),ref_sha256=digest(rb),name=r["name"])
    return image,d,{**raws,ROOT:b,EVENT:eb,STRING:sb,REFASSIGN:rb}

def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2%8;A,B=CTRL
    direct=va==EVENT;shift=0 if direct else 8;field=shift+16;scalar=shift+12
    old,new=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))[mode]
    ca=(2,3,1,17,2,0x7ffffffe,7,2)[mode];cb=(3,17,2,3,1,0x7fffffff,2,0x7ffffffe)[mode]
    self=bytearray((i*13+seed*17)&255 for i in range(40));source=bytearray((i*7+seed*11)&255 for i in range(40))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    sd.put(self,field,old,8);sd.put(source,field,new,8);sd.put(blocks[0],8,ca);sd.put(blocks[1],8,cb)
    want=bytearray(self);want[scalar:scalar+4]=source[scalar:scalar+4]
    if not direct:want[32:40]=source[32:40]
    expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=sd.span(base+field,8)|sd.span(SOURCE+field,8)|sd.span(SOURCE+scalar,4);wr=sd.span(base+scalar,4);
    if not direct:rd|=sd.span(SOURCE+32,8);wr|=sd.span(base+32,8)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    if not direct:stub(d["event"])
    stub(d["ref"]);stub(d["string"]);stub(d["smart"])
    if old!=new:
        stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base+field,8);sd.put(want,field,new,8)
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
    assert trace.count(ASSIGN)==trace.count(REFASSIGN)==trace.count(STRING)==trace.count(EVENT)==1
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
    with (a.out/"authentication_event_assignment_fixtures.txt").open("w") as f:
        f.write("gt403-authentication-event-assignment-v1\n")
        for v in (EVENT,ROOT):
            try:batch=[fixture(image,v,raws[v],d,s,raws) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,body_sha256=digest(raws[v])))
            cases.extend(e for _,e in batch)
            for vals,_ in batch:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,cases=cases,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"authentication_event_assignment_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==2 and len(cases)==64 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
