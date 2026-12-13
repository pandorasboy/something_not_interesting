#!/usr/bin/env python3
"""Raw byte range initialization with exact normal-path copy closure.
Allocation is an explicit typed success/null-zero boundary, not a heap model."""
import argparse,csv,json,pathlib,struct
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    INSPECTION_SHA,INVENTORY_SHA,SUMMARY_SHA,OBJ,BUF,STACK,SP,STOP,MASK)

ROOTS=(0x160f46c,0x16132f4,0x16269b4)
SOURCE=0x900100
DEAD={116:"__cxa_end_catch",124:"_Unwind_Resume",128:"__cxa_begin_catch",144:"_ZSt8_Destroy",148:"__cxa_rethrow"}
def derive(data,inspection,native):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};out={}
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        if v in saved:
            r=saved[v];assert (r["size"],r["body_sha256"],r["aliases"],r["words"])==(size,digest(raw),aliases,words)
        assert len(list(dis.disasm(raw,v)))*4==size
        return dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
    for root in ROOTS:
        assert root in inspection["roots"]
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        es={e["offset"]:e["binding"] for e in saved[root]["edges"]};assert set(es)=={36,52,104,124}
        alloc=es[52];av=alloc["target_va"];copy=es[124]["target_va"]
        assert native[av]["semantic_model"].endswith("::VectorAllocate")
        assert native[es[36]["target_va"]]["machine_lift"]=="closed_call_local_binding"
        assert native[es[104]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
        assert "_M_allocate" in alloc["symbol"] and "__uninitialized_copy_a" in es[124]["symbol"]
        boundary=exact(av)
        bodies={};bindings={};calls={};excluded=[];visiting=set()
        def visit(v,depth):
            if v==av:return
            assert depth<=12 and v not in visiting
            if v in bodies:return
            assert len(bodies)<64
            b=exact(v);assert any(a.startswith(("_ZSt","_ZNSt","_ZN9__gnu_cxx","_ZN11ubiservices","_ZnwmPv")) for a in b["aliases"])
            visiting.add(v);dead=DEAD if v==copy else {};seen={}
            if v==copy:assert b["size"]==164
            for i,word in enumerate(b["words"]):
                w=int(word,16);off=i*4;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+b["size"]:continue
                rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                target=rec["target_va"];assert rec["symbol"] in [a for _,a in symbols[target]]
                if v in saved:
                    e,=[e for e in saved[v]["edges"] if e["offset"]==off];assert e["binding"]==rec
                if off in dead:
                    assert rec["symbol"].startswith(dead[off]);seen[off]=dead[off]
                    excluded.append(dict(owner=v,offset=off,binding=rec));continue
                if target==av:assert v==root and off==52 and rec==alloc
                calls[pc]=t;bindings[t]=rec;visit(target,depth+1)
            assert seen==dead
            visiting.remove(v);bodies[v]=b
        visit(root,0);assert bodies[root]["size"]==152
        out[root]=dict(root=root,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded=excluded,allocation=dict(binding=alloc,body=boundary))
    return out

def replay(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,0,1,2,3,7,16,31)[mode];src=SOURCE+16+(mode%3);dest=BUF+16+(seed%2)*8 if n else 0
    obj=bytes((seed*19+i*7)&255 for i in range(48))
    source=bytes((seed*29+i*13)&255 for i in range(80))
    payload=bytes((seed*13+i*11)&255 for i in range(80))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[];resume=[None]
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
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    alloc=d["allocation"];av=alloc["body"]["va"];assert av not in owners
    body(av,alloc["body"]["words"][:1])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    mem(OBJ,obj);mem(SOURCE,source);mem(BUF,payload);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate((OBJ,src,src+n,0)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=span(OBJ,24)|span(src,n);allowed_wr=span(OBJ,24)|span(dest,n)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            if k!=UC_MEM_WRITE and s&span(OBJ,24) and not (s&span(OBJ,24))<=writes:fail(("uninitialized_receiver_read",at,size))
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]];assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc==av:
                r=alloc["binding"];assert not events and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]==bias+root+56
                assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,n]
                events.append(dict(target=av,receiver=OBJ,count=n,result=dest))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],dest)
                resume[0]=links.pop();last[0]=None;u.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(2):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,bad
        if resume[0] is None:break
        next_pc=resume[0]
    assert len(events)==1 and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert span(src,n)<=reads and writes==allowed_wr
    assert bytes(u.mem_read(SOURCE,len(source)))==source
    final_obj=bytes(u.mem_read(OBJ,len(obj)));final_payload=bytes(u.mem_read(BUF,len(payload)))
    assert final_obj[24:]==obj[24:]
    off=dest-BUF if n else 0
    assert final_payload[:off]==payload[:off] and final_payload[off+n:]==payload[off+n:]
    return dict(va=root,seed=seed,count=n,source_offset=src-SOURCE,destination=dest,initial_object=obj.hex(),source=source.hex(),initial_payload=payload.hex(),final_object=final_obj.hex(),final_payload=final_payload.hex(),reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    inspection=json.loads(pinned(a.inspection,INSPECTION_SHA))
    assert inspection["elf_sha256"]==lift.SHA and len(inspection["roots"])==41 and inspection["coverage_credit"]==0
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29037
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models=derive(data,inspection,native);cases=[];a.out.mkdir()
    for v,d in sorted(models.items()):
        for seed in range(16):cases.append(replay(d,seed))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain="bounded disjoint raw byte range; synthetic typed successful allocation or null-zero; no real allocator, unwind or native ABI")
    (a.out/"vector_byte_range_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"vector_byte_range_fixtures.txt").open("w") as f:
        for c in cases:print(*(c[k] for k in ("va","seed","count","source_offset","destination","initial_object","source","initial_payload","final_object","final_payload")),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
