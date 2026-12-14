#!/usr/bin/env python3
"""Deque pop-front at the end of a block: original deallocate-node size
arithmetic and iterator set-node closure, exact typed normal-return destroy
and allocator deallocation boundaries. No actual lifetime or heap release.
"""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
import frontier184 as frontier
CATALOG=frontier.CATALOG
GROUP="1157daf7e28ca28a7fbeb5ea9e3583feb201eb5a9d2d0ca2cf17661ee1f070bf"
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
    selected={r["va"] for r in groups[GROUP]["members"] if current[r["va"]]["defined_symbol"]=="1" and not current[r["va"]]["machine_lift"] and not current[r["va"]]["semantic_model"]}
    assert len(selected)==16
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
    def stride_of(b):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in b["words"])
        ins=list(dis.disasm(raw,b["va"]));assert ins[14].mnemonic=="bl"
        r={"x0":1}
        for i in ins[15:]:
            p=i.op_str.split(", ")
            if i.mnemonic=="add" and p==["x1","x19","x0"]:return r["x0"]
            assert p[0] in ("x0","x1","x2")
            if i.mnemonic=="mov":r[p[0]]=r[p[1]]
            elif i.mnemonic=="lsl":r[p[0]]=r[p[1]]<<int(p[2][1:],0)
            elif i.mnemonic=="add":r[p[0]]=r[p[1]]+r[p[2]]
            elif i.mnemonic=="sub":r[p[0]]=r[p[1]]-r[p[2]]
            else:raise ValueError("unproven stride arithmetic")
        raise ValueError("missing block end")
    out={};excluded=[]
    for root in sorted(selected):
        try:
            b=exact(root)
            assert b["size"]==104 and b["name"].startswith("std::deque<") and b["name"].endswith("::_M_pop_front_aux()")
            es=edges(b);assert set(es)=={28,48,76}
            ws=[int(w,16) for w in b["words"]]
            for off in es:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<26I",*ws))==GROUP
            destroy=es[28]["target_va"];db=exact(destroy)
            assert db["name"].startswith("ubiservices::ContainerAllocator<") and ">::destroy(" in db["name"]
            assert current[destroy]["machine_lift"]=="generated" or current[destroy]["semantic_model"]=="FramedDelegationModel::defined_plt"
            node=es[48]["target_va"];nb=exact(node);ne=edges(nb)
            assert nb["size"]==60 and "::_M_deallocate_node(" in nb["name"] and set(ne)=={28,44}
            assert current[node]["semantic_model"]=="OrderedDelegationModel::calls_2"
            w=int(nb["words"][6],16);assert w&0xffe0001f==0xd2800000
            stride=(w>>5)&0xffff;assert 1<=stride<=512
            assert ne[28]["symbol"]=="_ZSt16__deque_buf_sizem"
            alloc=ne[44]["target_va"];ab=exact(alloc)
            assert ab["name"].startswith(db["name"].split("::destroy(")[0]+"::deallocate(")
            assert current[alloc]["semantic_model"]=="AllocatorFamiliesModel::DeallocateWrapper"
            setnode=es[76]["target_va"];sb=exact(setnode)
            assert current[setnode]["machine_lift"]=="closed_call_local_binding" and "::_M_set_node(" in sb["name"]
            assert stride_of(sb)==stride
            boundaries={root+28:dict(kind=0,body=db,binding=es[28]),node+44:dict(kind=1,body=ab,binding=ne[44])}
            bodies={};bindings={};calls={};visiting=set()
            def visit(v,depth):
                assert depth<=6 and v not in visiting
                if v in bodies:return
                if v not in (root,node):assert current[v]["machine_lift"]
                bb=exact(v);visiting.add(v)
                for off,rec in edges(bb).items():
                    t=rec["target_va"];site=v+off;stub=rec["branch_va"]
                    calls[site]=stub;bindings[stub]=rec
                    if site in boundaries:assert boundaries[site]["body"]["va"]==t
                    else:visit(t,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert set(boundaries)<=set(calls) and node in bodies and setnode in bodies
            out[root]=dict(root=root,stride=stride,node=node,setnode=setnode,destroy=destroy,deallocate=alloc,
                           boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),
                           bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded
def replay(d,seed):
    root=d["root"];stride=d["stride"];bias=0x40000000+((seed&1)<<32)
    count=max(1,512//stride);block=count*stride
    size=8+seed//8;lo=1+seed//2%4;hi=lo+1+seed//4%2
    initial=[BUFFER+i*0x1000+(seed//2)*0x100000 for i in range(size)]
    obj=[MAP,size,initial[lo]+block-stride,initial[lo],initial[lo]+block,MAP+8*lo,
         initial[hi]+(stride if count>1 else 0),initial[hi],initial[hi]+block,MAP+8*hi]
    expected_obj=obj[:];expected_obj[2:6]=[initial[lo+1],initial[lo+1],initial[lo+1]+block,MAP+8*(lo+1)]
    expected=[[0,OBJ,obj[2],0],[1,OBJ,obj[3],count]]
    rd=span(OBJ+16,16)|span(OBJ+40,8)|span(MAP+8*(lo+1),8)
    wr=span(OBJ+16,32)
    def pack(a):return struct.pack("<"+"Q"*len(a),*a)
    regions={OBJ:pack(obj),MAP:pack(initial)}
    final_regions={OBJ:pack(expected_obj),MAP:pack(initial)}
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
    u.reg_write(regs[0],OBJ)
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
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                ev=[k,x,y,0 if k==0 else z]
                assert ev==expected[len(events)];events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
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
    assert trace.count(d["node"])==trace.count(d["setnode"])==1
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,stride,size,lo,hi,d["destroy"],d["deallocate"],*obj,*initial]
    output=[*expected_obj,*initial,len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    native,rank=frontier.load(a.catalog,a.delta,a.inspection)
    models,excluded=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"deque_pop_front_fixtures.txt").open("w") as f:
        f.write("gt403-deque-pop-front-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=frontier.RANK,source_delta_artifact=frontier.DELTA,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_pop_front_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(accepted)==16 and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","delta","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
