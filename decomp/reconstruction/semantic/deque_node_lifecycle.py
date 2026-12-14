#!/usr/bin/env python3
"""Bounded deque map allocator adapters, node loops and base cleanup.
Original map allocator conversion, block-size arithmetic, node traversal and
pointer writes; typed nonthrowing synthetic allocator results/releases only.
No actual heap, allocator execution, element lifetime, unwind or service behavior."""
import argparse,csv,json,pathlib,struct,traceback
from deque_map_capacity import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
CATALOG=16692324932
SUMMARY_SHA="2b915edaae57fd8d382e835c4c8646c050a21496b598ee5303e7bb2e8e73f420"
INVENTORY_SHA="ffb0af14fe910af6fd217e67e871f391bfef854e88ec649176d8aedfaee811f8"
GROUPS=(
    ("a4285ba59efba6df837dfe4f595a963091985cfe17a0da16370111994cbbaa51",60,"::_M_allocate_map(",{28,44}),
    ("d1e2ab21a2abe39cfee7016cc4b67638b4d047379dc033bd87d5829f56614159",60,"::_M_deallocate_map(",{32,48}),
    ("8549b47bc08a28ae30c7f17f4c1dc861faaacca82aad3275e500dfcd8dfe0de6",140,"::_M_create_nodes(",{40,92,100,104,120,124}),
    ("d84471cd6becbf554f0acbb44c38ad4e31221d1c6e4fcdeb7d76ad3e2343692c",84,"::_M_destroy_nodes(",{44}),
    ("b89e1961bd7f6d1f406acd89176a11aeadeb92f50add2fb399a31786591f0760",88,"::~_Deque_base(",{52,76}),
)
MAP=0x900100
NEW=0xa00100
BUFFER=0xd00100
CASES=32

def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert all(len(groups[g[0]]["members"])==16 for g in GROUPS)
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    selected={r["va"]:kind for kind,g in enumerate(GROUPS) for r in groups[g[0]]["members"] if new(r["va"])}
    assert len(selected)==80 and all(list(selected.values()).count(k)==16 for k in range(5))
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def edges(b):
        v=b["va"];size=b["size"];es={}
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es[off]=rec
        if v in saved:assert es=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es
    def shape(v,kind):
        skeleton,size,suffix,offsets=GROUPS[kind]
        b=exact(v)
        assert b["size"]==size and b["name"].startswith("std::_Deque_base<") and suffix in b["name"]
        es=edges(b);assert set(es)==offsets
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==skeleton
        return b,es
    out={};excluded=[]
    for root,kind in sorted(selected.items()):
        try:
            b,recs=shape(root,kind)
            receiver=b["name"].split(GROUPS[kind][2])[0]
            boundaries={};bodies={};bindings={};calls={};visiting=set();dead=[];strides=set()
            def visit(v,depth):
                assert depth<=8 and v not in visiting
                if v in bodies:return
                assert len(bodies)<32
                bb=exact(v);name=bb["name"];visiting.add(v)
                if v in selected:
                    kk=selected[v];_,es=shape(v,kk)
                    assert name.startswith(receiver+"::")
                else:
                    kk=-1;assert not new(v);es=edges(bb)
                    assert name.startswith(receiver+"::") or name=="std::__deque_buf_size(unsigned long)" or (
                        name.startswith("ubiservices::ContainerAllocator<") and ">::ContainerAllocator<" in name)
                nodealloc=name.endswith("::_M_allocate_node()")
                nodefree="::_M_deallocate_node(" in name
                if nodealloc or nodefree:
                    assert bb["size"]==60 and set(es)==({24,40} if nodealloc else {28,44})
                    assert current[v]["semantic_model"]=="OrderedDelegationModel::calls_2"
                    assert es[24 if nodealloc else 28]["symbol"]=="_ZSt16__deque_buf_sizem"
                    w=int(bb["words"][5 if nodealloc else 6],16)
                    assert w&0xffe0001f==0xd2800000
                    strides.add((w>>5)&0xffff)
                for off,rec in es.items():
                    target=rec["target_va"];site=v+off;t=rec["branch_va"]
                    if kk==2 and off!=40:
                        assert (rec["symbol"]=={92:"__cxa_end_catch",100:"_Unwind_Resume",104:"__cxa_begin_catch",124:"__cxa_rethrow"}[off]
                                if off!=120 else selected[target]==3)
                        dead.append(dict(owner=v,offset=off,binding=rec));continue
                    calls[site]=t;bindings[t]=rec
                    if (kk==0 and off==44) or (kk==1 and off==48) or (nodealloc and off==40) or (nodefree and off==44):
                        k=2 if kk==0 else 3 if kk==1 else 0 if nodealloc else 1
                        tb=exact(target)
                        assert tb["name"].startswith("ubiservices::ContainerAllocator<")
                        assert (">::allocate(unsigned long, void const*)" in tb["name"] and tb["size"]==72 and current[target]["semantic_model"]=="AllocationGrowthFamiliesModel::ContainerAllocate") if k in (0,2) else (">::deallocate(void*, unsigned long)" in tb["name"] and tb["size"]==56 and current[target]["semantic_model"]=="AllocatorFamiliesModel::DeallocateWrapper")
                        boundaries[site]=dict(kind=k,body=tb,binding=rec)
                    else:visit(target,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert len(strides)==(1 if kind>=2 else 0)
            stride=next(iter(strides),0)
            assert (1<=stride<=512) if kind>=2 else stride==0
            assert len(boundaries)==(2 if kind==4 else 1)
            assert len(dead)==(5 if kind==2 else 0)
            out[root]=dict(root=root,kind=kind,stride=stride,boundaries=sorted(boundaries.items()),
                bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded=dead)
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded

def replay(d,seed):
    root=d["root"];kind=d["kind"];stride=d["stride"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    size=12;lo=mode%5;count=mode//3;hi=lo+count
    present=mode%4!=0
    n=(0,1,2,3,4,7,8,12,16,24,32,63,64,127,255,512)[mode]
    initial=[BUFFER+i*0x1000 for i in range(size)]
    fresh=[NEW+i*0x1000 for i in range(size)]
    block=max(1,512//stride) if stride else 0
    obj=[MAP if present else 0,size,initial[lo],initial[lo],initial[lo]+block*stride,MAP+8*lo,
         initial[max(lo,hi-1)],initial[max(lo,hi-1)],initial[max(lo,hi-1)]+block*stride,MAP+8*max(lo,hi-1)]
    if kind==4:
        count=max(1,count);hi=lo+count
        obj[6:10]=[initial[hi-1],initial[hi-1],initial[hi-1]+block*stride,MAP+8*(hi-1)]
    final=initial[:];expected=[];rd=set();wr=set()
    if kind==0:
        args=(OBJ,n,0)
        expected=[[2,SP-8,n,0,NEW]]
    elif kind==1:
        args=(OBJ,MAP,n)
        expected=[[3,SP-8,MAP,n,0]]
    elif kind==2:
        args=(OBJ,MAP+8*lo,MAP+8*hi)
        expected=[[0,OBJ,block,0,fresh[i]] for i in range(lo,hi)]
        final[lo:hi]=fresh[lo:hi];wr=span(MAP+8*lo,8*count)
    elif kind==3:
        args=(OBJ,MAP+8*lo,MAP+8*hi)
        expected=[[1,OBJ,initial[i],block,0] for i in range(lo,hi)]
        rd=span(MAP+8*lo,8*count)
    else:
        args=(OBJ,0,0);rd=span(OBJ,8)
        if present:
            expected=[[1,OBJ,initial[i],block,0] for i in range(lo,hi)]+[[3,SP-0x28,MAP,size,0]]
            rd|=span(OBJ+8,8)|span(OBJ+40,8)|span(OBJ+72,8)|span(MAP+8*lo,8*count)
    def pack(a):return struct.pack("<"+"Q"*len(a),*a)
    regions={OBJ:pack(obj),MAP:pack(initial)}
    final_regions={OBJ:pack(obj),MAP:pack(final)}
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None]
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
    boundaries=dict(d["boundaries"]);targets={}
    for site,e in boundaries.items():
        b=e["body"];v=b["va"]
        if v not in targets:body(v,b["words"][:1]);targets[v]=e
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and at==returns.pop()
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
            assert pc not in {e["owner"]+e["offset"] for e in d["excluded"]}
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                assert k==plan[0]
                assert [x,y,z]==plan[1:4]
                result=plan[4]
                ev=[k,x,y,z,result];assert ev==plan;events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],result)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(sorted(reads^rd),sorted(writes^wr))
    assert trace.count(root)==1
    if kind==0:assert u.reg_read(regs[0])==NEW
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,kind,stride,size,lo,hi,n,int(present),*obj,*initial,*fresh]
    output=[NEW if kind==0 else 0,*obj,*final,len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29373
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"deque_node_lifecycle_fixtures.txt").open("w") as f:
        f.write("gt403-deque-node-lifecycle-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_node_lifecycle_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==80
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
