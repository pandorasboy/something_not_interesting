#!/usr/bin/env python3
"""Exact tracked-slot constructors, inline functor storage, empty tracking vector
growth, and noncontended positive weak counts. Successful synthetic malloc only;
no arbitrary variant, actual ownership, registration, invocation, unwind or lifetime."""
import argparse,hashlib,json,struct,traceback
import pathlib
import boost_inline_assignment as bi
import iterator_copy_bulk as ib
import tree_clear_bulk as cl
import tracked_job_avatar_inspection as ins
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc,span,put
GROUP="9506894c96806b617b72fe76db89c3dd6ea607a7fc9d2e74c71534e8fe622a6b"
VIS=0xa193dc;GROW=0xa195b8;COPY=0xa19790;NEW=0x1778ac4
OBJ=0x800100;SRC=0x900100;TRACK=0xa00100;CTRL=0xb00100;HEAP=0xc00100
CASES=16
PRIOR_SHA="5b69918b3d3afcc0613163f7c18183e17725823ca88436cb938e2f9b4915778e"
INS_SHA="0cd50c7747502d1d2842521d94760be8a5dd51ca0b3ea89bd54c758ddd7542ed"
digest=bi.digest
words=bi.words
canon=bi.canon

def derive(data,rank,current,old,prior,inspection):
    assert digest(data)==mc.lift.SHA
    ds,rs,raw,common,ex=bi.derive(data,rank,old)
    assert len(ds)==99 and not ex and prior["common"]==canon(common) and len(prior["models"])==99 and not prior["rejected"]
    for m in prior["models"]:
        v=m["va"];assert m["descriptor"]==canon(ds[v]) and m["body_sha256"]==digest(raw[v]) and m["words"]==words(raw[v])
    assert canon(ins.scan(data,rank,current))==inspection
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    ir={r["va"]:r for r in inspection["bodies"]}
    def exact(v,r):
        b=p.exact(r);raw[v]=b
        return b
    def edges(v):
        b=raw[v];out={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=v+4*i
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if not v<=t<v+len(b):out[4*i]=dict(target=t,binding=mc.STUBS.get(t))
        return out
    def call(v,o,t,imp=False):
        rec=edges(v)[o]["binding"];assert rec and rec["target_va"]==t
        assert rec["kind"]==("import_plt" if imp else "defined_plt")
        if not imp:assert rec["symbol"] in [a for _,a in symbols[t]]
        at=rec["branch_va"];stub=image.file_bytes(at,16);assert words(stub)==rec["words"];raw[at]=stub
        return v,o,rec
    for v,n in ((VIS,476),(GROW,472),(COPY,292),(NEW,112)):
        r=ir[v];b=exact(v,r);assert len(b)==n and words(b)==r["words"]
        assert edges(v)=={e["offset"]:dict(target=e["target"],binding=e["binding"]) for e in r["edges"]}
    shared=[call(VIS,124,GROW),call(GROW,116,NEW),call(GROW,272,COPY),call(NEW,24,0,True)]
    assert shared[-1][2]["symbol"]=="malloc"
    models={};rows={};excluded=[]
    g=p.groups[GROUP];assert len(g["members"])==78
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=exact(v,rr)
        assert len(b)==260 and edges(v)=={e["offset"]:dict(target=e["target"],binding=e["binding"]) for e in rr["edges"]}
        es=edges(v);assert set(es)=={76,104,144,216,244,252,256}
        ws=list(struct.unpack("<65I",b))
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<65I",*ws))==GROUP
        assign=es[76]["binding"]["target_va"];assert assign in ds and ds[assign]["kind"]==0 and current[assign]["semantic_model"]=="BoostInlineAssignmentModel::Assign"
        d=ds[assign]
        calls=[call(v,76,assign),call(v,104,VIS),*d["local_calls"],*shared]
        models[v]=dict(assign=assign,table=d["table"],closure=sorted({assign,*d["closure"],VIS,GROW,COPY,NEW}),local_calls=calls,shared_bodies=[dict(va=q,sha256=digest(raw[q]),size=len(raw[q])) for q in (VIS,GROW,COPY,NEW)])
        rows[v]=rr
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    mode=seed//2;bias=0x40000000+((seed&1)<<32);tracked=mode>=2;controlled=mode>=4
    def blob(n,k):return bytearray((seed*19+i*7+k)&255 for i in range(n))
    obj,src,tr,ctrl,heap=blob(64,0),blob(24,11),blob(32,23),blob(32,37),blob(24,49)
    put(src,16,TRACK if tracked else 0,8)
    put(tr,8,0xdead1000+mode*8 if mode&1 else 0,8);put(tr,16,CTRL if controlled else 0,8)
    count=(1,3,7,0x7ffffffe)[mode%4];put(ctrl,12,count,4)
    want=bytearray(obj);wc=bytearray(ctrl);wh=bytearray(heap)
    want[:24]=bytes(24);tag=bias+d["table"]["va"]+1;put(want,24,tag,8);want[32:56]=src
    rd=span(SRC,24)|span(OBJ+24,8);wr=span(OBJ,56)
    if tracked:
        for i,val in enumerate((HEAP,HEAP+24,HEAP+24)):put(want,i*8,val,8)
        wh[:4]=bytes(4);wh[8:24]=tr[8:24]
        rd|=span(TRACK+8,16)|span(OBJ,24);wr|=span(HEAP,4)|span(HEAP+8,16)
        if controlled:rd|=span(CTRL+12,4);wr|=span(CTRL+12,4);put(wc,12,count+1,4)
    regions={OBJ:bytes(obj),SRC:bytes(src),TRACK:bytes(tr),CTRL:bytes(ctrl),HEAP:bytes(heap)}
    closure={v:raw[v] for v in d["closure"]};slots={d["table"]["slot"]:d["table"]["va"]};bindings={};calls={};ep=0x23000000+0x954260
    for own,off,rec in d["local_calls"]:
        at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec;calls[own+off]=at
        target=ep if rec["kind"]=="import_plt" else rec["target_va"]
        assert slots.get(rec["slot_va"],target)==target;slots[rec["slot_va"]]=target
    malloc=bindings[0x954260];plan=[(NEW,NEW+24,0x954260,NEW+28,24,HEAP)] if tracked else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(va,raw[va],seed,[OBJ,SRC],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=({ep:malloc},plan))
    assert not fpsr and not imm and tls==list(range(0x28,0x30))
    assert reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,64))==want and bytes(u.mem_read(CTRL,32))==wc and bytes(u.mem_read(HEAP,24))==wh
    for a in (SRC,TRACK):assert bytes(u.mem_read(a,len(regions[a])))==regions[a]
    assert trace.count(d["assign"])==trace.count(VIS)==1
    assert trace.count(GROW)==trace.count(NEW)==trace.count(COPY)==int(tracked)
    assert trace.count(VIS+48)==trace.count(VIS+56)==int(controlled)
    assert len(events)==int(tracked)
    expected_slots={r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)}|span(d["table"]["slot"],8)
    assert slot_reads==sorted(expected_slots)
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    code[ep]=(ep,0xd65f03c0);links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        own,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:assert calls[pc]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert own in bindings and pc==own+12 and nxt==slots[bindings[own]["slot_va"]]
        elif w&0xfffffc1f==0xd63f0000:raise AssertionError("indirect outside normal path")
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,tag,TRACK,CTRL,HEAP,*obj,*src,*tr,*ctrl,*heap]
    out=[*want,*wc,*wh,int(tracked)]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,tls=tls,slot_reads=slot_reads,heap_events=events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    prior=tc.af.load_json(a.prior/"boost-inline-assignment-evidence.json",PRIOR_SHA)
    inspected=tc.af.load_json(a.tracked/"tracked-job-avatar-inspection.json",INS_SHA)
    ds,rows,raw,excluded=derive(data,rank,cl.latest(a.catalog),ib.latest(a.old),prior,inspected);a.out.mkdir();models=[];rejected=[]
    with (a.out/"boost-tracked-slot-fixtures.txt").open("w") as f:
        f.write("gt403-boost-tracked-slot-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="BoostTrackedSlotModel::Construct",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=cl.CATALOG,inspection_artifact=tc.af.INSPECTION,tracked_artifact=16671392390,assignment_artifact=16666750625,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"boost-tracked-slot-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==78 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","old","prior","tracked","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
