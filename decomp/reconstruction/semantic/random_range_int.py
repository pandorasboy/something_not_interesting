#!/usr/bin/env python3
"""Original RandomRange(int,int) with explicit rand response; no RNG state.
Signed endpoints, representable difference and sum. Reversed bounds retain
the original signed-divisor remainder behavior, not a sorted range."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
CASES=32
CATALOG=16598779232
INSPECTION=16528240258
ROOTS={0xa57440:("RangeFromRandResponse",0)}
MASK=0xffffffff
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    lo,hi=[(0,0),(-7,-7),(2147483647,2147483647),(-2147483648,-2147483648),
           (0,1),(-10,10),(17,-19),(-17,-5),(0,-1),(1,2147483647),
           (-2147483648,-1),(0,-2147483648),(-2147483648,-2147483647),
           (123,100),(-200,-213),(100000,100003)][seed//2]
    response=[0,1,17,0x10000,0x10000000,0x40000000,0x7ffffffe,0x7fffffff][(seed//2+4*(seed&1))%8]
    # Exercise both biases with boundary-value variation in the argument
    # registers' upper halves; the original operations consume W0/W1.
    delta=hi-lo
    assert -2**31<=delta<2**31
    value=hi if not delta else lo+response%abs(delta)
    assert -2**31<=value<2**31
    active=delta!=0
    closure={};slots={};bindings={};boundary=None
    if active:
        plt=0x970260;ep=0x22000000+plt
        rec=mc.STUBS[plt]
        assert rec["kind"]=="import_plt" and rec["symbol"]=="rand" and rec["slot_va"]==31315200 and not rec["target_va"]
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=ep;bindings[plt]=rec
        assert image.segment(ep,4) is None
        boundary=(rec,response)
    args=[(lo&MASK)|((0x12345678+seed)<<32),(hi&MASK)|((0x87654321-seed)<<32)]
    result=mc.execute(root,raw,seed,args,{},set(),set(),set(),set(),{},closure,slots,rng_boundary=boundary)
    events=result[-1] if active else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if active else result
    assert not reads and not writes and not imm and not tls and fpsr==0
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==value&MASK
    assert len(events)==int(active)
    assert trace.count(0xa57458)==int(active)
    assert trace.count(0xa5745c)==int(active)
    assert trace.count(0xa57460)==int(active)
    assert trace.count(0xa57468)==1
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    if active:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root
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
    vals=[root,seed,kind,lo&MASK,hi&MASK,response]
    out=[value&MASK]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        bindings=[bindings[v] for v in sorted(bindings)],rng_import_events=events,active=active,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23834
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-virtual-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"random-range-int-fixtures.txt").open("w") as f:
        f.write("gt403-random-range-int-v1\n")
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
            accepted.append(dict(**r,model="RandomRangeIntModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="signed int32 bounds with representable difference and result, including reversed/equal bounds; explicit nonnegative rand response; equal bounds skip import; no RNG algorithm or state")
    (a.out/"random-range-int-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
