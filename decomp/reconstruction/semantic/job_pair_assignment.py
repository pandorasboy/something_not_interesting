#!/usr/bin/env python3
"""Pair<uint64_t, SmartPtr<Job>> assignment: actual scalar assignment,
SmartPtr copy/atomic exchange and surviving-reference decrement closure.
Initialized finite disjoint handles, no terminal release or concurrency."""
import argparse,json,pathlib,struct,traceback
import smartptr_assignment_families as sa
from smartptr_assignment_families import bf,sd,mc,ac,digest,SOURCE,CTRL,CAS
from ordered_tree_single_erase import pinned
from frontier185c import load,eligible,DELTA
ROOT=0x15689b8
ASSIGN=0x151ba64
GROUP="2bf86244ae7b7dfde9714fac46f363c2a3d0200ffc970944229df511ee7c8e57"
CASES=32
def derive(data,current,rank,prior,old):
    assert digest(data)==mc.lift.SHA and eligible(current,prior,ROOT)
    image,text,symbols=sd.setup(data)
    ds,raws,rows=sa.derive(image,text,symbols,old)
    assert ASSIGN in ds and current[ASSIGN]["semantic_model"]=="SmartPtrAssignmentFamiliesModel::Assign"
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    r,=[r for r in g["members"] if r["va"]==ROOT]
    assert r["size"]==68 and {s for s,_ in symbols[ROOT]}=={68} and text[3]<=ROOT<ROOT+68<=text[3]+text[5] and ROOT+68<=mc.NEXT_START.get(ROOT,ROOT+68)
    assert r["aliases"]==sorted(n for _,n in symbols[ROOT]) and r["name"]==current[ROOT]["name"]
    assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
    b=image.file_bytes(ROOT,68);assert digest(b)==r["body_sha256"]
    e,=r["edges"];assert e["offset"]==52;rec=e["binding"];assert rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt" and rec["target_va"]==ASSIGN
    assert rec["symbol"] in [n for _,n in symbols[ASSIGN]]
    assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
    w,=struct.unpack_from("<I",b,52);assert w&0xfc000000==0x94000000 and ROOT+52+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
    ws=list(struct.unpack("<17I",b));ws[13]&=0xfc000000;assert digest(struct.pack("<17I",*ws))==GROUP
    d=dict(ds[ASSIGN],pair=rec,root=ROOT,body_sha256=digest(b),name=r["name"])
    return image,d,{**raws,ROOT:b}
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2%8;A,B=CTRL
    old,new=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))[mode]
    ca=(2,3,1,17,2,0x7ffffffe,7,2)[mode];cb=(3,17,2,3,1,0x7fffffff,2,0x7ffffffe)[mode]
    self=bytearray((i*13+seed*17)&255 for i in range(32));source=bytearray((i*7+seed*11)&255 for i in range(32))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    sd.put(self,8,old,8);sd.put(source,8,new,8);sd.put(blocks[0],8,ca);sd.put(blocks[1],8,cb)
    want=bytearray(self);want[:8]=source[:8];expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=sd.span(base+8,8)|sd.span(SOURCE,16);wr=sd.span(base,8);slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    stub(d["pair"])
    if old!=new:
        stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base+8,8);sd.put(want,8,new,8)
        if new:
            j=CTRL.index(new);count=sd.get(expected[j],8);assert 0<count<0x7fffffff
            rd|=sd.span(new+8,4);wr|=sd.span(new+8,4);sd.put(expected[j],8,count+1);stub(d["cas"])
        if old:
            j=CTRL.index(old);count=sd.get(expected[j],8);assert count>=2
            rd|=sd.span(old+8,4);wr|=sd.span(old+8,4);sd.put(expected[j],8,count-1);stub(d["decref"]);stub(d["decrement"])
    result=mc.execute(va,raw,seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,32))==want and bytes(u.mem_read(SOURCE,32))==source and u.reg_read(ac.UC_ARM64_REG_X0)==base
    for p,b in zip(CTRL,expected):assert bytes(u.mem_read(p,32))==b
    assert trace.count(ASSIGN)==1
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
    current,rank,prior,_=load(a);old=json.loads(pinned(a.old_rank,sa.INSPECT_SHA))
    image,d,raws=derive(a.elf.read_bytes(),current,rank,prior,old)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"job_pair_assignment_fixtures.txt").open("w") as f:
        f.write("gt403-job-pair-assignment-v1\n")
        try:
            batch=[fixture(image,ROOT,raws[ROOT],d,s,raws) for s in range(CASES)]
            models=[d];cases=[e for _,e in batch]
            for vals,_ in batch:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
        except Exception:rejected.append(dict(va=ROOT,diagnostic=traceback.format_exc()))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,cases=cases,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"job_pair_assignment_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==1 and len(cases)==CASES and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
