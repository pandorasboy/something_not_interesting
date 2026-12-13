#!/usr/bin/env python3
"""Normal-path byte vector construction and standard allocation adapters.
All data/heap addresses are isolated synthetic fixture tokens. The typed
allocator boundary is not a reconstruction of actual allocation or deletion."""
import argparse,csv,json,pathlib,struct
import vector_byte_fill as vf
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    INSPECTION_SHA,INVENTORY_SHA,SUMMARY_SHA,OBJ,VALUE,BUF,STACK,SP,STOP,MASK)

# 0 constructor; 1 base constructor; 2 storage; 3 allocate; 4 deallocate; 5 destructor.
KINDS={0x1564178:0,0x156e324:0,0x156e470:1,0x15c3470:2,0x16132b8:3,0x15c33d8:4,0x156e3cc:5}
CUSTOM=0x1564178
ALLOCATOR=0xd00100
BOUNDARIES={0x15b5ff0:"custom_allocate",0x1644100:"standard_allocate",0x1613254:"standard_deallocate"}
BOUNDARY_OWNERS={0x15b5ff0:(0x15b6148,24),0x1644100:(0x16132b8,36),0x1613254:(0x15c33d8,44)}
DEAD=dict(vf.DEAD)
DEAD.update({0x1564178:{72:"_ZNSt12_Vector_baseIhN11ubiservices18ContainerAllocatorIhEEED2Ev",80:"_Unwind_Resume"},
             0x156e324:{72:"_ZNSt12_Vector_baseIhSaIhEED2Ev",80:"_Unwind_Resume"},
             0x156e470:{60:"_ZNSt12_Vector_baseIhSaIhEE12_Vector_implD1Ev",68:"_Unwind_Resume"},
             0x156e3cc:{80:"_ZNSt12_Vector_baseIhSaIhEE12_Vector_implD1Ev",88:"_Unwind_Resume"}})
FILL_SHA="82fc6d90bdfbc4f15074ab8557dc8c4035573ef1fa64045afc26da7e2fdb5513"
ROOT_SIZE={0x1564178:96,0x156e324:96,0x156e470:84,0x15c3470:88,0x16132b8:60,0x15c33d8:56,0x156e3cc:104}
ROOT_EDGES={0x1564178:{40:0x155eed4,56:0x15badb0},0x156e324:{40:0x156e470,56:0x15c334c},
            0x156e470:{32:0x15c3434,44:0x15c3470},0x15c3470:{24:0x16132b8},
            0x16132b8:{36:0x1644100},0x15c33d8:{44:0x1613254},0x156e3cc:{56:0x15c33d8,64:0x156e3b0}}

def derive(data,inspection,native,prior):
    assert digest(data)==lift.SHA and prior["elf_sha256"]==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]}
    previous={b["va"]:b for m in prior["models"] for b in m["bodies"]}
    assert {m["root"] for m in prior["models"]}=={0x15badb0,0x15c334c}
    assert len(prior["cases"])==32
    assert native[0x15b5ff0]["semantic_model"]=="AllocationFinalFamiliesModel::VectorAllocate"
    assert all(native[v]["semantic_model"]=="FramedDelegationModel::defined_plt" for v in (0x1644100,0x1613254))
    out={}
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
        if v in previous:assert b==previous[v]
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    for root,kind in KINDS.items():
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        bodies={};bindings={};calls={};excluded=[];visiting=set();boundaries={}
        def visit(v,depth):
            assert depth<=12 and v not in visiting
            if v in bodies:return
            assert len(bodies)<80
            b=exact(v)
            assert any(a.startswith(("_ZSt","_ZNSt","_ZN9__gnu_cxx","_ZN11ubiservices","_ZnwmPv","_ZNSa","_ZNKS")) for a in b["aliases"]),b["name"]
            visiting.add(v);dead=DEAD.get(v,{});seen={};live={}
            for i,word in enumerate(b["words"]):
                w=int(word,16);off=i*4;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+b["size"]:continue
                rec=stubs.get(t);assert rec,(hex(v),off,hex(t))
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                if v in saved:
                    e,=[e for e in saved[v]["edges"] if e["offset"]==off];assert e["binding"]==rec
                if off in dead:
                    assert rec["symbol"].startswith(dead[off]);seen[off]=dead[off]
                    excluded.append(dict(owner=v,offset=off,binding=rec));continue
                target=rec["target_va"];live[off]=target
                calls[pc]=t;bindings[t]=rec
                if rec["kind"]=="defined_plt":
                    assert rec["symbol"] in [a for _,a in symbols[target]]
                    if target in BOUNDARIES:
                        assert (v,off)==BOUNDARY_OWNERS[target]
                        boundaries[target]=dict(binding=rec,owner=v,offset=off,body=exact(target),kind=BOUNDARIES[target])
                    else:visit(target,depth+1)
                else:assert rec["kind"]=="import_plt" and rec["symbol"]=="memset",rec
            assert seen==dead
            if v in ROOT_SIZE:assert b["size"]==ROOT_SIZE[v] and live==ROOT_EDGES[v]
            visiting.remove(v);bodies[v]=b
        visit(root,0)
        if kind==0:
            fill=0x15badb0 if root==CUSTOM else 0x15c334c
            m,=[m for m in prior["models"] if m["root"]==fill]
            assert all(bodies[b["va"]]==b for b in m["bodies"])
            assert all(bindings[r["branch_va"]]==r for r in m["bindings"])
            assert all(e in excluded for e in m["excluded"])
        out[root]=dict(root=root,kind=kind,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded=excluded,boundaries=list(boundaries.values()))
    return out

def replay(d,seed):
    root=d["root"];kind=d["kind"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,0,1,2,3,7,16,31)[mode];value=(0,255,1,128,127,254,37,93)[mode]
    begin=BUF+16+8*(seed&1) if n else 0
    obj=bytearray((seed*19+i*7)&255 for i in range(48))
    if kind>=4:
        put(obj,0,begin);put(obj,8,begin+min(n,mode%4));put(obj,16,begin+n)
    payload=bytes((seed*13+i*11)&255 for i in range(80))
    alloc_obj=bytes((seed*7+i*19)&255 for i in range(16))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};imports={};trace=[];reads=set();writes=set();synthetic=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[];resume=[None]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for i in dis.disasm(raw,v):
            assert i.address not in code
            code[i.address]=(i.mnemonic,i.op_str);owners[i.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    boundaries={b["body"]["va"]:b for b in d["boundaries"]}
    for v,b in boundaries.items():body(v,b["body"]["words"][:1])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"])
        target=r["target_va"] if r["kind"]=="defined_plt" else 0x23000000+v
        assert slots.get(r["slot_va"],target)==target
        slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
        if r["kind"]=="import_plt":body(target,["d65f03c0"]);imports[target]=r
    mem(OBJ,bytes(obj));mem(VALUE,bytes([value]));mem(BUF,payload);mem(ALLOCATOR,alloc_obj);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args={0:(OBJ,n,VALUE,ALLOCATOR),1:(OBJ,n,ALLOCATOR),2:(OBJ,n),3:(OBJ,n),4:(OBJ,begin,n),5:(OBJ,)}[kind]
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=(span(OBJ,24) if kind in (0,1,2,5) else set())|(span(VALUE,1) if kind==0 else set())
    allowed_wr=(span(OBJ,24) if kind in (0,1,2) else set())|(span(begin,n) if kind==0 else set())
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    expected=[]
    if root==CUSTOM:expected.append(("custom_allocate",0x15b5ff0,[OBJ,n],begin))
    elif kind<=3 and n:expected.append(("standard_allocate",0x1644100,[OBJ,n],begin))
    elif kind>=4 and n:expected.append(("standard_deallocate",0x1613254,[OBJ,begin,n],0))
    if root==0x156e324:expected.append(("memset",None,[begin,value,n],begin))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            if k!=UC_MEM_WRITE and kind<=2 and (s&span(OBJ,24))-writes:fail(("uninitialized_receiver",at,size))
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            t=int(args[1:],0);assert pc==t
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in boundaries or pc in imports:
                ek,ev,ea,er=expected[len(events)]
                r=imports[pc] if pc in imports else boundaries[pc]["binding"]
                assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]
                a=[uc.reg_read(regs[i]) for i in range(len(ea))]
                if pc in imports:
                    assert ek=="memset" and r["symbol"]=="memset";a[1]&=255
                    assert a==ea
                    if n:uc.mem_write(begin,bytes([value])*n);synthetic.update(span(begin,n))
                else:
                    b=boundaries[pc]
                    assert ek==b["kind"] and ev==pc and a==ea
                    assert links[-1]==bias+b["owner"]+b["offset"]+4
                events.append(dict(kind=ek,target=pc,args=a,result=er))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],er)
                resume[0]=links.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(4):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,bad
        if resume[0] is None:break
        next_pc=resume[0]
    assert len(events)==len(expected) and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert writes|synthetic==allowed_wr
    assert bytes(u.mem_read(VALUE,1))==bytes([value]) and bytes(u.mem_read(ALLOCATOR,len(alloc_obj)))==alloc_obj
    final_obj=bytes(u.mem_read(OBJ,len(obj)));final_payload=bytes(u.mem_read(BUF,len(payload)))
    assert final_obj[24:]==obj[24:]
    off=begin-BUF if n else 0
    assert final_payload[:off]==payload[:off] and final_payload[off+n:]==payload[off+n:]
    result=u.reg_read(regs[0]) if kind==3 else 0
    return dict(va=root,seed=seed,kind=kind,count=n,value=value,allocation=begin,result=result,initial_object=obj.hex(),initial_payload=payload.hex(),final_object=final_obj.hex(),final_payload=final_payload.hex(),reads=sorted(reads),writes=sorted(writes),synthetic_writes=sorted(synthetic),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    inspection=json.loads(pinned(a.inspection,INSPECTION_SHA))
    assert inspection["elf_sha256"]==lift.SHA and len(inspection["roots"])==41 and inspection["coverage_credit"]==0
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29037
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    prior=json.loads(pinned(a.fill/"vector_byte_fill_evidence.json",FILL_SHA))
    assert (a.fill/"compiled-native-result.txt").read_text()=="32 native/compiled byte-vector fill comparisons passed\n"
    models=derive(data,inspection,native,prior);cases=[];a.out.mkdir()
    for v,d in sorted(models.items()):
        for seed in range(16):cases.append(replay(d,seed))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,fill_artifact=16680520092,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain="normal bounded byte vector storage, typed synthetic allocation/deallocation and memset; no heap/lifetime/unwind or ABI")
    (a.out/"vector_byte_lifecycle_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"vector_byte_lifecycle_fixtures.txt").open("w") as f:
        for c in cases:print(*(c[k] for k in ("va","seed","kind","count","value","allocation","result","initial_object","initial_payload","final_object","final_payload")),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","fill","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
