#!/usr/bin/env python3
"""Fresh-capacity shared_ptr vector assignment with ordered retain/release,
original new/delete closures and explicit successful malloc/free responses.
Existing roots only; terminal disposal and allocation failure excluded."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_ownership as po
CASES=32
CATALOG=16561875958
PREVIOUS=16557214555
INSPECTION=16552270995
ROOTS={0xe2e440:("GrowCurveVector",0),0xe2e964:("GrowAnimationVector",1)}
FRESH=0xd00100
SRC=0x700100
S=0x900100
D=0x800100
CTRLS=(0xa00100,0xb00100,0xc00100)
span,put,get=gs.span,gs.put,gs.get
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    size=1+(seed//2)%4;cap=(seed//8)%size;n=(seed//4)%(cap+1)
    oldptr=D if cap else 0
    counts=[32+seed,64+seed,128+seed]
    src=bytearray(64);old=bytearray(cap*16)
    for i in range(4):
        k=(seed//2+i*3)%4
        put(src,i*16,0x1234567800+seed*17+i*256,8)
        put(src,i*16+8,CTRLS[k-1] if k else 0,8)
    for i in range(cap):
        k=(seed//4+i)%4
        put(old,i*16,0x8765432100+seed*31+i*256,8)
        put(old,i*16+8,CTRLS[k-1] if k else 0,8)
    obj=struct.pack("<3Q",oldptr,oldptr+n*16,oldptr+cap*16)
    regions={gs.OBJ:obj,SRC:struct.pack("<3Q",S,S+size*16,S+64),S:bytes(src),FRESH:bytes((i*13+seed*7)&255 for i in range(size*16))}
    if cap:regions[D]=bytes(old)
    for i,c in enumerate(CTRLS):
        b=bytearray((j*7+seed+i)&255 for j in range(32));put(b,8,counts[i]);put(b,12,7);regions[c]=bytes(b)
    at=bias+po.GOT;regions[at]=struct.pack("<Q",bias+0x25000000 if seed&1 else 0)
    rd=span(SRC,16)|span(gs.OBJ,24)|span(at,8)|span(S,size*16);wr=span(gs.OBJ,24)|span(FRESH,size*16)
    expected={at:bytearray(b) for at,b in regions.items()}
    expected[gs.OBJ][:]=struct.pack("<3Q",FRESH,FRESH+size*16,FRESH+size*16)
    expected[FRESH][:]=src[:size*16]
    def change(c,delta):
        if c:
            rd.update(span(c+8,4));wr.update(span(c+8,4))
            prev=get(expected[c],8);assert delta>0 or prev>1
            put(expected[c],8,prev+delta)
    for i in range(size):change(get(src,i*16+8,8),1)
    for i in range(n):
        rd.update(span(D+i*16+8,8));change(get(old,i*16+8,8),-1)
    closure={};slots={};bindings={};endpoints={}
    def stub(plt,target,name,size,external=False):
        rec=mc.STUBS[plt]
        assert rec["kind"]==("import_plt" if external else "defined_plt")
        assert rec["target_va"]==(0 if external else target) and rec["symbol"]==name
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:
            assert image.segment(target,4) is None;endpoints[target]=rec
        else:
            assert {v for v,_ in mc.IMAGE_SYMBOLS[1][target]}=={size}
            assert target+size<=mc.NEXT_START.get(target,target+size)
            closure[target]=image.file_bytes(target,size)
    stub(0x967e70,0x1778ac4,"_Znwm",112)
    assert hashlib.sha256(closure[0x1778ac4]).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
    stub(0x954260,0x21000000+0x954260,"malloc",0,True)
    plan=[(0x1778ac4,0x1778adc,0x954260,0x1778ae0,size*16,FRESH)]
    alloc_site=root+0x54
    assert struct.unpack("<I",raw[alloc_site-root:alloc_site-root+4])[0]&0xfc000000==0x94000000
    if cap:
        stub(0x96c880,0x1776dc8,"_ZdlPv",4)
        assert hashlib.sha256(closure[0x1776dc8]).hexdigest()=="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
        stub(0x94dac0,0x21000000+0x94dac0,"free",0,True)
        plan.append((0x1776dc8,0x1776dc8,0x94dac0,root+0x188,D,None))
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[gs.OBJ,SRC],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert fpsr==0 and not imm and not tls
    assert [e["symbol"] for e in events]==["malloc"]+(["free"] if cap else [])
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==gs.OBJ
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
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
    assert not links
    words=lambda b:list(struct.unpack("<8Q",b.ljust(64,b"\0")))
    vals=[root,seed,kind,n,size,cap,oldptr,FRESH,*CTRLS,*counts,*words(src),*words(old)]
    result=[*struct.unpack("<3Q",bytes(u.mem_read(gs.OBJ,24))),*[get(bytes(u.mem_read(c+8,4)),0) for c in CTRLS],*words(bytes(u.mem_read(FRESH,size*16))),*words(bytes(u.mem_read(D,cap*16)) if cap else b"")]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,selector=po.selector_proof(image),inputs=vals,result=result,bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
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
    prior=json.loads((a.previous/"particle-vector-evidence.json").read_text())
    assert prior["elf_sha256"]==mc.lift.SHA and not prior["rejected"]
    for m in prior["models"]:
        assert hashlib.sha256(image.file_bytes(m["va"],m["size"])).hexdigest()==m["body_sha256"]
    assert set(ROOTS)<={m["va"] for m in prior["models"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-vector-growth-fixtures.txt").open("w") as f:
        f.write("gt403-particle-vector-growth-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and n["semantic_model"]==("ParticleVectorModel::AssignCurveVectorInCapacity" if kind==0 else "ParticleVectorModel::AssignAnimationVectorInCapacity")
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ParticleVectorGrowthModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,previous_artifact=PREVIOUS,coverage_credit=0,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="fresh growth for bounded disjoint shared_ptr vectors, original new/delete wrappers, ordered retains before nonterminal releases, optional old storage free; synthetic successful malloc/free, no terminal disposal or failure")
    (a.out/"particle-vector-growth-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
