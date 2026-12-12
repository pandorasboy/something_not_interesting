#!/usr/bin/env python3
"""Exact RandomRangeFloat and ParticleV2::UpdateRandomShrinkType.
The original arithmetic and all local instructions execute; rand is an
explicit synthetic nonnegative signed-int response, not a model of RNG state."""
import argparse,csv,hashlib,json,math,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
CASES=32
CATALOG=16561875958
INSPECTION=16552270995
ROOTS={0xa57478:("RangeFromRandResponse",0),0xfbc5b0:("UpdateRandomShrinkFromRandResponse",1)}
RANGE=0xa57478
RANGE_SHA="20f9a0a37cb254d47befc83506cce96cd4d68cce007a28bd54d0d3249b005a6f"
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
def f(v):return fval(fbits(v))
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    response=[0,1,17,0x10000,0x10000000,0x40000000,0x7ffffffe,0x7fffffff][seed%8]
    rd=set();wr=set();extra={};regions={};closure={};slots={};bindings={}
    def literal(at,used=True):
        b=image.immutable(at,4);assert b is not None
        if used:extra[bias+at]=b
        v=int.from_bytes(b,"little");assert math.isfinite(fval(v))
        return v
    thresh=literal(0x17f40e0,kind==1)
    minimum=literal(0x17f409c,False)
    assert 0<=fval(thresh)<1 and 0<fval(minimum)<=1
    age=f(fval(thresh)+(0 if seed%4==0 else -.125 if seed%4==1 else .25*(1+seed%5)))
    life=f(age+(1. if seed//4%2 else .125))
    active=not kind or age>fval(thresh)
    k=literal(0x17e3df0,active)
    assert 0<fval(k)<1
    lo=f((seed//4-4)*.5);hi=f(lo+[0.,.5,-.25,8.][seed%4])
    if kind:
        obj=bytearray((i*13+seed*17)&255 for i in range(0x280))
        put(obj,0x2c,fbits(age));put(obj,0x17c,fbits(life))
        regions[gs.OBJ]=bytes(obj);expected=bytearray(obj)
        rd|=span(gs.OBJ+0x2c,4)
        if active:
            literal(0x17f409c)
            rd|=span(gs.OBJ+0x17c,4)
            lo=fval(minimum);hi=f(f(life-age)/life)
            wr|=span(gs.OBJ+0x25c,8)
    value=f(f(f(hi-lo)*f(f(response)*fval(k)))+lo)
    if kind and active:
        value=max(value,fval(minimum))
        put(expected,0x25c,fbits(value));put(expected,0x260,fbits(value))
    def stub(plt,target,name,external=False):
        rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt")
        assert rec["target_va"]==(0 if external else target) and rec["symbol"]==name
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:assert image.segment(target,4) is None
    boundary=None
    if active:
        if kind:
            stub(0x93a100,RANGE,"_Z16RandomRangeFloatff")
            assert {s for s,_ in mc.IMAGE_SYMBOLS[1][RANGE]}=={64} and RANGE+64<=mc.NEXT_START.get(RANGE,RANGE+64)
            closure[RANGE]=image.file_bytes(RANGE,64)
            assert hashlib.sha256(closure[RANGE]).hexdigest()==RANGE_SHA
        stub(0x970260,0x22000000+0x970260,"rand",True)
        boundary=(bindings[0x970260],response)
    args=[gs.OBJ] if kind else []
    qargs={} if kind else {0:fbits(lo),1:fbits(hi)}
    result=mc.execute(root,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs=qargs,rng_boundary=boundary)
    events=result[-1] if active else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if active else result
    assert not tls and imm==sorted((at-bias+j,v) for at,b in extra.items() for j,v in enumerate(b))
    assert len(events)==int(active) and (not events or events[0]["response"]==response)
    if kind:
        actual=bytes(u.mem_read(gs.OBJ,len(obj)));assert actual==expected,(seed,actual[0x25c:0x264].hex(),expected[0x25c:0x264].hex())
        output=list(actual)
    else:
        got=u.reg_read(mc.ac.UC_ARM64_REG_Q0)&0xffffffff
        assert got==fbits(value),(seed,hex(got),hex(fbits(value)))
        output=[got]
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    if active:code[0x22000000+0x970260]=(0x22000000+0x970260,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and trace.count(RANGE)==int(active)
    vals=[root,seed,kind,response,k,thresh,minimum,fbits(lo),fbits(hi)]
    if kind:vals+=list(obj)
    return vals+output,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],rng_import_events=events,active=active,inputs=vals,result=output,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23686
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-random-shrink-fixtures.txt").open("w") as f:
        f.write("gt403-particle-random-shrink-v1\n")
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
            accepted.append(dict(**r,model="ParticleRandomShrinkModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="finite range arithmetic with explicit synthetic rand response 0..INT_MAX, original immutable scale; active and inactive ParticleV2 shrink with positive finite lifetime and exact binary32 ordering; no RNG implementation or state")
    (a.out/"particle-random-shrink-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
