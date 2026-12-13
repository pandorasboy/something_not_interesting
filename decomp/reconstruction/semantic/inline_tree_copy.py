#!/usr/bin/env python3
"""Optimized inline-value recursive tree copy routines, not tree constructors.
Nonempty bounded acyclic fixtures. Exact original scalar/vector payload
loads and stores, direct recursive calls and links. Successful typed
operator-new responses only; no real allocator, ownership or unwind."""
import argparse,csv,json,pathlib,struct
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,
    INSPECTION_SHA,INVENTORY_SHA,SUMMARY_SHA,OBJ,BUF,STACK,SP,STOP,MASK)

# node allocation size, observed payload width, original body extent
ROOTS={0x9e83b0:(56,24,264),0x9ead08:(56,24,264),0x9ed4bc:(56,24,264),
       0xa16d54:(56,24,264),0xaa0060:(56,24,264),0xac2290:(56,24,264),
       0xac3450:(56,24,264),0xb7b12c:(56,24,264),0xf0e91c:(56,24,264),
       0xb6825c:(40,8,240),0xb68378:(40,8,240),0xdbbe88:(40,8,240),
       0xdbbd64:(40,2,248),0xeb2a80:(48,16,248)}
LAYOUT={264:((36,116),(92,176),(224,236,240,248,256,260),216),
        240:((36,100),(76,152),(200,212,216,224,232,236),192),
        248:((36,108),(84,160),(208,220,224,232,240,244),200)}
NEW=0x1778ac4
SRC=0x900100
NODE=0xa00100
def put(b,o,x,n=8):b[o:o+n]=x.to_bytes(n,"little")

def derive(data,inspection,native):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};out={}
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v])
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=native[v]["name"],size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    allocation=exact(NEW)
    assert "_Znwm" in allocation["aliases"] and native[NEW]["name"]=="operator new(unsigned long)"
    for root,(allocation_size,payload_size,extent) in ROOTS.items():
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        assert root in inspection["roots"] and "::_M_copy(" in row["name"] and "std::_Rb_tree<" in row["name"]
        b=exact(root);assert b["size"]==extent and not saved[root]["indirect"]
        alloc_offsets,self_offsets,dead,ret=LAYOUT[extent]
        es={e["offset"]:e for e in saved[root]["edges"]};assert set(es)==set(alloc_offsets+self_offsets+dead)
        bindings={};calls={};excluded=[]
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=i*4;pc=root+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if root<=t<root+extent:continue
            e=es[off];rec=stubs.get(t)
            assert w&0xfc000000==0x94000000 and e["target"]==t and e["binding"]==rec
            if rec:
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                assert rec["kind"]=="defined_plt" and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            if off in dead:
                if off==dead[-1]:assert rec is None and t==0x9dc7bc
                elif off==dead[1]:assert "8_M_erase" in rec["symbol"]
                else:assert rec["symbol"]=={dead[0]:"__cxa_begin_catch",dead[2]:"__cxa_rethrow",dead[3]:"__cxa_end_catch",dead[4]:"_Unwind_Resume"}[off]
                excluded.append(e);continue
            assert rec and rec["target_va"]==(NEW if off in alloc_offsets else root)
            if off in alloc_offsets:assert rec["symbol"]=="_Znwm"
            else:assert "7_M_copy" in rec["symbol"]
            bindings[t]=rec;calls[pc]=t
        assert int(b["words"][ret//4],16)==0xd65f03c0
        assert saved[root]["asm"][6]==dict(offset=24,mnemonic="mov",operands=f"w0, #0x{allocation_size:x}")
        second=alloc_offsets[1]-4
        assert saved[root]["asm"][second//4]==dict(offset=second,mnemonic="mov",operands=f"w0, #0x{allocation_size:x}")
        out[root]=dict(root=root,allocation_size=allocation_size,payload_size=payload_size,body=b,
                       allocation=allocation,bindings=list(bindings.values()),calls=sorted(calls.items()),
                       allocation_offsets=list(alloc_offsets),recursive_offsets=list(self_offsets),excluded=excluded)
    return out

def replay(d,seed):
    root=d["root"];size=d["allocation_size"];width=d["payload_size"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    # Extra asymmetric trees complement the prior normal-copy coverage.
    shapes=((0,),(0,1),(0,2),(0,1,2),(0,1,3,4),(0,2,5,6),(0,1,2,4,5),(0,1,2,3,4,5,6))
    shape=shapes[mode];n=len(shape);parent=OBJ+8
    srcs={i:SRC+0x1000*i for i in shape};destinations=[NODE+0x1000*i for i in range(n)]
    regions={OBJ:bytes((seed*19+i*7)&255 for i in range(64))};source_data={};dest_data=[]
    rd=set();wr=set()
    for i,at in srcs.items():
        b=bytearray((seed*13+i*29+k*23)&255 for k in range(size+32))
        color=1 if i==0 or (n>=4 and i<3) or n==7 else 0
        put(b,0,color,4);put(b,8,srcs[(i-1)//2] if i else OBJ+16)
        put(b,16,srcs.get(2*i+1,0));put(b,24,srcs.get(2*i+2,0))
        source_data[at]=bytes(b);regions[at]=bytes(b)
        rd|=span(at,4)|span(at+16,16)|span(at+32,width)
    for i,at in enumerate(destinations):
        b=bytes((seed*11+i*37+k*17)&255 for k in range(size+32))
        dest_data.append(b);regions[at]=b
        wr|=span(at,4)|span(at+8,24)|span(at+32,width)
    order=[]
    def visit(i):
        if i not in srcs:return
        order.append(srcs[i]);visit(2*i+2);visit(2*i+1)
    visit(0);assert len(order)==n
    expected=[dict(target=NEW,requested=size,result=dest) for dest in destinations]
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
    body(root,d["body"]["words"]);body(NEW,d["allocation"]["words"][:1])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for at,b in regions.items():mem(at-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate((OBJ,SRC,parent)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,length,val,_):
        s=span(at,length)
        if STACK<=at and at+length<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,length))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(wr if k==UC_MEM_WRITE else rd):
            if k==UC_MEM_WRITE:
                idx=next((i for i,p in enumerate(destinations) if p<=at<at+length<=p+size),None)
                if idx is None or idx>=len(events):return fail(("before_allocation",at,length))
                writes.update(s)
            else:reads.update(s)
        else:fail(("unexpected_access",k,at,length))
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
    def step(uc,at,length,_):
        pc=at-bias
        try:
            assert length==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            assert pc not in {e["site"] for e in d["excluded"]}
            if pc==NEW:
                idx=len(events);assert idx<n
                ev=expected[idx];r=next(r for r in bindings.values() if r["target_va"]==NEW)
                assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]
                site=links[-1]-bias-4-root
                assert site in d["allocation_offsets"] and uc.reg_read(regs[0])==size
                # Original entry allocates the source held in x21, while
                # the left-spine loop holds the next source in x22.
                sr=uc.reg_read(regs[21] if site==d["allocation_offsets"][0] else regs[22])
                assert sr==order[idx]
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],ev["result"])
                resume[0]=links.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(n+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=65536)
        assert not bad,bad
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items() if p not in destinations)
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    result=u.reg_read(regs[0]);assert result==destinations[0]
    inputs=[root,seed,size,width,n,parent,SRC]
    for p,b in source_data.items():inputs.extend([p,*b])
    for p,b in zip(destinations,dest_data):inputs.extend([p,*b])
    output=[result]
    for p in destinations:output.extend(bytes(u.mem_read(p,size+32)))
    output.extend([len(events),*[x for e in events for x in (e["target"],e["requested"],e["result"])]])
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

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
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"inline_tree_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"inline_tree_copy_fixtures.txt").open("w") as f:
        f.write("gt403-inline-tree-copy-v1\n")
        for c in cases:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
