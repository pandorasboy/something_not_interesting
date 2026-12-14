#!/usr/bin/env python3
"""Offline custom notification assignment and related SpaceId cache-key
assignment. Exact original Guid::operator= preserves its first eight bytes
and delegates its String handle at +8. Actual six (or one) ordered string
handle retain/exchange/release closures. No token handling or runtime state."""
import argparse,json,pathlib,struct,traceback
import smartptr_assignment_families as sa
from smartptr_assignment_families import bf,sd,mc,ac,digest,SOURCE,CTRL,CAS
from ordered_tree_single_erase import pinned
from frontier185m import load,eligible,DELTA
from vector_capacity_families import asm
from two_string_notification_assignment import inspect_custom
ROOT=0x169bf18
EVENT=0x169be60
GUID=0x14153ec
PROFILE=0x1415420
APP=0x1456988
SPACE=0x14569b0
REFASSIGN=0x14062c8
STRING=0x1443c64
ASSIGN=0x151d0e4
CACHE={0x152d594,0x152dd18,0x153090c}
ROOTS={ROOT,EVENT}|CACHE
CACHE_GROUP="6613529fefacc7ac259542bc54d7a7133525310f010d79e86ef58ebb61b6895d"
CUSTOM_SHA="ab637e16513d120e2ca24bc4922541726da7a0ab2c01c0b1473f6eca0808e056"
FRAMED_SHA="01334c55e161b3f7ded43c593b9b30b320a5ac352429be3552f6c193fd18a372"
CASES=32
def derive(data,current,rank,prior,old,inspection,framed):
    assert digest(data)==mc.lift.SHA and all(eligible(current,prior,v) for v in ROOTS)
    assert json.loads(json.dumps(inspect_custom(data,current)))==inspection and inspection["coverage_credit"]==0
    assert framed["elf_sha256"]==mc.lift.SHA and len(framed["models"])==2124
    image,text,symbols=sd.setup(data)
    ds,raws,_=sa.derive(image,text,symbols,old)
    assert ASSIGN in ds and current[ASSIGN]["semantic_model"]=="SmartPtrAssignmentFamiliesModel::Assign"
    def body(v,size,sha):
        assert {n for n,_ in symbols[v]}=={size} and int(current[v]["symbol_extent_bytes"])==size
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size) and not image.overlaps_reloc(v,size)
        b=image.file_bytes(v,size);assert digest(b)==sha;raws[v]=b;return b
    def edge(v,b,off,target):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000
        at=v+off+4*mc.lift.sign_value(w&0x3ffffff,26);rec=mc.STUBS[at]
        assert rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [n for _,n in symbols[target]]
        assert image.file_bytes(at,16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        return rec
    saved={r["va"]:r for r in inspection["roots"]}
    assert set(saved)=={ROOT,EVENT,PROFILE,APP,SPACE,REFASSIGN,STRING}
    for v,r in saved.items():
        b=body(v,r["size"],r["body_sha256"])
        assert r["aliases"]==sorted(n for _,n in symbols[v]) and r["name"]==current[v]["name"]
        assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
        assert asm(b,v)==[tuple(x) for x in r["asm"]]
    gr,=[r for r in framed["models"] if r["va"]==GUID]
    gb=body(GUID,52,"e3715b1c63f7efa3b0b96c9df26c346bd2daebdbc853199241a7a1aaced0dccd")
    assert gr["body_sha256"]==digest(gb) and gr["name"]==current[GUID]["name"] and gr["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",gb)]
    guid=edge(GUID,gb,36,STRING);assert guid==gr["binding"]
    assert asm(gb,GUID)==[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("str","x1, [x29, #0x10]"),("ldr","x0, [x29, #0x18]"),("add","x2, x0, #8"),("ldr","x0, [x29, #0x10]"),("add","x1, x0, #8"),("mov","x0, x2"),("bl",f"#0x{guid['branch_va']:x}"),("ldr","x0, [x29, #0x18]"),("ldp","x29, x30, [sp], #0x20"),("ret","")]
    for v in (GUID,PROFILE,APP,SPACE,STRING):assert current[v]["semantic_model"]=="FramedDelegationModel::defined_plt"
    assert current[REFASSIGN]["machine_lift"] and digest(raws[REFASSIGN])=="12e9714882330eef33a2557f2e0357084b9a11abcc61c684f7395a455480002a"
    id_bindings=[edge(v,raws[v],24,GUID) for v in (PROFILE,APP,SPACE)]
    assert id_bindings[0]==id_bindings[1]==id_bindings[2]
    prefix=[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("str","x1, [x29, #0x10]"),("ldr","x0, [x29, #0x18]"),("ldr","x1, [x29, #0x10]")]
    suffix=[("ldr","x0, [x29, #0x18]"),("ldp","x29, x30, [sp], #0x20"),("ret","")]
    smart=edge(STRING,raws[STRING],24,ASSIGN)
    for v,rec in [(PROFILE,id_bindings[0]),(APP,id_bindings[1]),(SPACE,id_bindings[2]),(STRING,smart)]:
        assert asm(raws[v],v)==prefix+[("bl",f"#0x{rec['branch_va']:x}")]+suffix
    ref=edge(EVENT,raws[EVENT],24,REFASSIGN)
    targets=(PROFILE,APP,STRING,STRING,STRING,SPACE);offs=(16,32,48,56,64,72)
    calls=[edge(EVENT,raws[EVENT],48+24*i,t) for i,t in enumerate(targets)]
    expected=prefix+[("bl",f"#0x{ref['branch_va']:x}")]
    for off,rec in zip(offs,calls):
        expected += [("ldr","x0, [x29, #0x18]"),("add",f"x2, x0, #{off:#x}"),("ldr","x0, [x29, #0x10]"),("add",f"x1, x0, #{off:#x}"),("mov","x0, x2"),("bl",f"#0x{rec['branch_va']:x}")]
    assert asm(raws[EVENT],EVENT)==expected+suffix
    wrapper=edge(ROOT,raws[ROOT],36,EVENT)
    assert saved[ROOT]["body_sha256"]=="a1025e5774d615a8f2f833ef1f8c670ae55c19237379c9aad257ac448c63c7c8" and saved[EVENT]["body_sha256"]=="207fbb6c6d0118a4a420553115094ae17b003595fe436d8be974a1bf511d7c05"
    assert asm(raws[ROOT],ROOT)==prefix[:5]+[("add","x2, x0, #8"),("ldr","x0, [x29, #0x10]"),("add","x1, x0, #8"),("mov","x0, x2"),("bl",f"#0x{wrapper['branch_va']:x}"),("ldr","x0, [x29, #0x10]"),("ldr","x1, [x0, #0x60]"),("ldr","x0, [x29, #0x18]"),("str","x1, [x0, #0x60]")]+suffix
    desc={}
    for v,kind in ((EVENT,0),(ROOT,1)):
        fields=[x+8*kind for x in (24,40,48,56,64,80)]
        always=[ref,*calls,*id_bindings,guid,smart]+([wrapper] if kind else [])
        desc[v]=dict(ds[ASSIGN],root=v,name=current[v]["name"],kind=kind,fields=fields,always=always,body_sha256=digest(raws[v]),guid_sha256=digest(gb))
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==CACHE_GROUP];assert {r["va"] for r in g["members"]}==CACHE
    for r in g["members"]:
        v=r["va"];b=body(v,56,r["body_sha256"]);assert r["aliases"]==sorted(n for _,n in symbols[v]) and r["name"]==current[v]["name"]
        rec=edge(v,b,24,SPACE);assert [e["binding"] for e in r["edges"]]==[rec]
        ws=list(struct.unpack("<14I",b));ws[6]&=0xfc000000;assert digest(struct.pack("<14I",*ws))==CACHE_GROUP
        assert asm(b,v)==prefix+[("bl",f"#0x{rec['branch_va']:x}"),("ldr","x0, [x29, #0x10]"),("ldr","w1, [x0, #0x10]"),("ldr","x0, [x29, #0x18]"),("str","w1, [x0, #0x10]")]+suffix
        desc[v]=dict(ds[ASSIGN],root=v,name=r["name"],kind=2,fields=[8],always=[rec,id_bindings[2],guid,smart],body_sha256=digest(b),guid_sha256=digest(gb))
    return image,desc,raws
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;A,B=CTRL
    kind=d["kind"];fields=d["fields"];scalar=16 if kind==2 else None
    pairs=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))
    pairs=[pairs[(mode*(2*i+1)+3*i+mode//8)%8] for i in range(len(fields))]
    self=bytearray((i*13+seed*17)&255 for i in range(104));source=bytearray((i*7+seed*11)&255 for i in range(104))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    for field,(old,new) in zip(fields,pairs):
        sd.put(self,field,old,8);sd.put(source,field,new,8)
    sd.put(blocks[0],8,16+mode,4);sd.put(blocks[1],8,0x7fffffe0-mode,4)
    want=bytearray(self)
    if kind==2:want[16:20]=source[16:20]
    if kind==1:want[96:104]=source[96:104]
    expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=set();wr=set()
    if kind==2:rd|=sd.span(SOURCE+16,4);wr|=sd.span(base+16,4)
    if kind==1:rd|=sd.span(SOURCE+96,8);wr|=sd.span(base+96,8)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    for rec in d["always"]:stub(rec)
    copies=retains=releases=0
    for field,(old,new) in zip(fields,pairs):
        rd|=sd.span(base+field,8)|sd.span(SOURCE+field,8)
        if old==new:continue
        copies+=1;stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base+field,8);sd.put(want,field,new,8)
        if new:
            retains+=1;j=CTRL.index(new);count=sd.get(expected[j],8);assert 0<count<0x7fffffff
            rd|=sd.span(new+8,4);wr|=sd.span(new+8,4);sd.put(expected[j],8,count+1);stub(d["cas"])
        if old:
            releases+=1;j=CTRL.index(old);count=sd.get(expected[j],8);assert count>=2
            rd|=sd.span(old+8,4);wr|=sd.span(old+8,4);sd.put(expected[j],8,count-1);stub(d["decref"]);stub(d["decrement"])
    result=mc.execute(va,raw,seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,104))==want and bytes(u.mem_read(SOURCE,104))==source and u.reg_read(ac.UC_ARM64_REG_X0)==base
    for p,b in zip(CTRL,expected):assert bytes(u.mem_read(p,32))==b
    assert trace.count(ASSIGN)==trace.count(STRING)==len(fields)
    assert trace.count(GUID)==(1 if kind==2 else 3)
    assert trace.count(SPACE)==1 and trace.count(REFASSIGN)==int(kind!=2)
    assert trace.count(PROFILE)==trace.count(APP)==int(kind!=2)
    assert trace.count(EVENT)==int(kind!=2)
    assert trace.count(d["copy"]["target_va"])==trace.count(d["exchange"]["target_va"])==copies
    assert trace.count(CAS)==retains
    assert trace.count(bf.DECREF)==trace.count(bf.DEC)==releases and bf.DECREF+60 not in trace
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
    vals=[va,seed,base,kind,*CTRL,*self,*source,*blocks[0],*blocks[1]]
    out=[*want,*expected[0],*expected[1],base]
    return vals+out,dict(seed=seed,bias=bias,pairs=pairs,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])





def generate(a):
    current,rank,prior,_,_=load(a);old=json.loads(pinned(a.old_rank,sa.INSPECT_SHA))
    inspection=json.loads(pinned(a.custom_inspection,CUSTOM_SHA));framed=json.loads(pinned(a.framed,FRAMED_SHA))
    image,ds,raws=derive(a.elf.read_bytes(),current,rank,prior,old,inspection,framed)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"custom_notification_assignment_fixtures.txt").open("w") as f:
        f.write("gt403-custom-notification-assignment-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(image,v,raws[v],d,s,raws) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,native_cases=CASES,case_evidence=[e for _,e in batch]))
            for vals,_ in batch:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16788103029,framed_artifact=16492773403,models=models,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"custom_notification_assignment_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==5 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","two-string","two-deque","game","old-rank","custom-inspection","framed","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
