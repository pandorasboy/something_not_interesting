#!/usr/bin/env python3
"""Exact bounded emitter callback dispatch using three constructor-proven FDE invokers.
No arbitrary callback, allocation, destruction, bad_function_call or emission.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_follow as pf
CASES=32
CATALOG=16544917879
INSPECTION=16542117684
ROOTS={0xbadf94:("UpdateEmitterVarsConcreteFollow",0)}
POOL=0x700100
HANDLE=0x800100
FUNC=0x900100
CAP=0xa00100
STRIDE=0x288
span,put,get=gs.span,gs.put,gs.get
def fixture(image,root,raw,op,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    kind=seed%3;manager,invoker,_,size=pf.SPECS[kind]
    proof=pf.code_pointer_proof(image)
    index=[0,1,7,15,16,24,30,31][seed%8]
    ident=[0,1,0x7fffffff,0x80000000,0xffffffff,17,0x80000001,0xfffffffe][seed%8]
    typ=0x40+seed*17
    cap=[ident,0xffffffff if seed&1 else 1,0x3f800000+seed*31,0xbf800000+seed*17,0x80000000,0x7fc12345,0x3e800000+seed*17,0,0xff800000,0x40000000+seed]
    pool=bytearray((i*13+seed*17)&255 for i in range(32*STRIDE))
    off=index*STRIDE;put(pool,off,ident);put(pool,off+0x70,typ)
    # Owner callback accepts zero and equal IDs, rejects different nonzero.
    owner=[0,ident,ident^0x40000000][seed//3%3]
    if not owner and seed//3%3==2:owner=1
    put(pool,off+8+0x88,owner)
    h=[index,ident,typ];mode=seed//8
    if mode==1:h[0]=0xffffffff if seed&1 else 32
    elif mode==2:h[2]^=1
    elif mode==3 and seed%2:h[1]^=1
    ob=bytearray(0x40);put(ob,0x20,POOL,8)
    func=struct.pack("<4Q",CAP,0x123456789abcdef0+seed,bias+manager,bias+invoker)
    regions={gs.OBJ:bytes(ob),POOL:bytes(pool),HANDLE:struct.pack("<3I",*h),FUNC:func,CAP:struct.pack("<"+"I"*(size//4),*cap[:size//4])}
    expected=bytearray(pool);rd=span(HANDLE,4);wr=set();closure={};invoked=0
    if h[0]<32:
        rd|=span(gs.OBJ+0x20,8)|span(POOL+off+0x70,4)|span(HANDLE+8,4)
        if h[2]==typ:
            rd|=span(POOL+off,4)|span(HANDLE+4,4)
            if h[1]==ident:
                invoked=1;rd|=span(FUNC+16,16)|span(FUNC,8)|span(CAP,4)
                if kind==2:rd|=span(POOL+off+8+0x88,4)
                if kind!=2 or not owner or owner==ident:
                    rd|=span(CAP+4,size-4)
                    fields={0x88:ident,0x54:cap[2],0x58:cap[3],0:cap[4],4:cap[5],8:cap[6],12:cap[7],16:0xbf800000 if cap[1]==0xffffffff else 0x3f800000}
                    if kind==0:fields.update({0x4c:cap[8],0x50:cap[9]})
                    for o,v in fields.items():put(expected,off+8+o,v);wr|=span(POOL+off+8+o,4)
                p=proof[invoker];closure[invoker]=image.file_bytes(invoker,p["size"])
    u,trace,fpsr,reads,writes,imm,tls,slots=mc.execute(root,raw,seed,[gs.OBJ,HANDLE,FUNC],regions,rd,rd,wr,wr,{},closure,{},qargs={})
    assert not imm and not tls and not slots and fpsr==0
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==(expected if at==POOL else blob)
    bodies={root:raw,**closure}
    code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    assert trace[0]==root and set(bodies)<=set(trace)
    jumps=0
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner_va,w=code[pc]
        if w&0xfffffc1f==0xd61f0000:
            assert pc==0xbadfec and owner_va==root and nxt==invoker;jumps+=1
        elif w==0xd65f03c0:assert nxt==mc.STOP-bias
        else:
            op2=mc.lift.decode(w)
            if op2 and op2[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op2[3])
            else:assert nxt==pc+4
    assert jumps==invoked
    initial=list(struct.unpack("<36I",pool[off+8:off+8+144]))
    actual=list(struct.unpack("<36I",bytes(u.mem_read(POOL+off+8,144))))
    vals=[root,seed,kind,typ,ident,*h,*cap,*initial]
    result=actual+[invoked]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,
       bindings=[],fde_dependencies=[proof[manager],proof[invoker]],invoked=invoked,inputs=vals,result=result,
       closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())])

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23659
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-handle-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-follow-dispatch-fixtures.txt").open("w") as f:
        f.write("gt403-particle-follow-dispatch-v1\n")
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
            accepted.append(dict(**r,model="ParticleFollowDispatchModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact constructor-bound follow callable, valid/invalid handle, matching or differing owner id, actual FDE invoker, full field comparison, no external callbacks")
    (a.out/"particle-follow-dispatch-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
