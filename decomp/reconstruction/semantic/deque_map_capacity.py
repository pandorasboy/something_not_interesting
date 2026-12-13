#!/usr/bin/env python3
"""Bounded deque map reservation and recentering.
Exact original capacity decisions, recentering arithmetic, max and iterator
node setup. Typed synthetic pointer-range copy and map allocation/deallocation
only; no actual allocation, element lifetime, service or network activity."""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
CATALOG=16688688182
SUMMARY_SHA="ccbbc9ac54b078d3885fad7788146a0c9b01d5adaa8edc80ef960a6d418443da"
INVENTORY_SHA="753b2f15cd1a04cf4bc6f5e06a205ba8d700a27dcef4bccac9c130ab8e982a8e"
RESERVE="111aa2051fb2f5583fad5117d63da7b24280776e77194adb5422fa1d5c68d8af"
REALLOC="ea1bbf876baf942d91a08ac43151947de4d57b978964dceb282c82ffd7a0a381"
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
    assert len(groups[RESERVE]["members"])==len(groups[REALLOC]["members"])==16
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    selected={r["va"]:kind for g,kind in ((RESERVE,0),(REALLOC,1)) for r in groups[g]["members"] if new(r["va"])}
    assert len(selected)==32 and sum(selected.values())==16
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
        b=exact(v);extent=548 if kind else 96
        assert b["size"]==extent and b["name"].startswith("std::deque<")
        assert ("::_M_reallocate_map(" if kind else "::_M_reserve_map_at_back(") in b["name"]
        es=edges(b);assert set(es)==({220,272,300,328,428,456,496,532} if kind else {84})
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==(REALLOC if kind else RESERVE)
        return b,es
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
    for root,kind in sorted(selected.items()):
        try:
            b,recs=shape(root,kind)
            realloc=root if kind else recs[84]["target_va"]
            rb,es=shape(realloc,1)
            assert es[220]==es[428] and es[496]==es[532]
            spec={220:0,272:1,328:2,428:0,456:3}
            boundaries={};bodies={};bindings={};calls={};visiting=set()
            for off,k in spec.items():
                target=es[off]["target_va"];bb=exact(target)
                name=bb["name"]
                assert (" std::copy<" in name if k==0 else " std::copy_backward<" in name if k==1 else "::_M_allocate_map(" in name if k==2 else "::_M_deallocate_map(" in name)
                boundaries[realloc+off]=dict(kind=k,body=bb,binding=es[off])
            setnode=es[496]["target_va"];sb=exact(setnode)
            assert "::_M_set_node(" in sb["name"] and current[setnode]["machine_lift"]=="closed_call_local_binding"
            stride=stride_of(sb);assert 1<=stride<=512
            assert es[300]["symbol"]=="_ZSt3maxImERKT_S2_S2_"
            def visit(v,depth):
                assert depth<=8 and v not in visiting
                if v in bodies:return
                assert len(bodies)<32
                if v not in (root,realloc):assert current[v]["defined_symbol"]=="1" and current[v]["machine_lift"]
                bb=exact(v);visiting.add(v)
                for off,rec in edges(bb).items():
                    target=rec["target_va"];site=v+off;t=rec["branch_va"]
                    calls[site]=t;bindings[t]=rec
                    if site in boundaries:assert boundaries[site]["body"]["va"]==target
                    else:visit(target,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert set(boundaries)<=set(calls)
            out[root]=dict(root=root,kind=kind,realloc=realloc,stride=stride,setnode=setnode,
                boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),
                bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded

def replay(d,seed):
    root=d["root"];kind=d["kind"];stride=d["stride"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    # Size, old first node, old last node, added nodes, front flag.
    # Includes capacity fits, exact limit, left/right in-place shifts,
    # fresh map allocation, and both front/back reallocation directions.
    grid=((16,5,7,0,0),(16,5,7,8,0),(16,12,14,1,0),(16,12,14,2,0),
          (24,20,22,2,0),(24,20,22,3,0),(8,3,6,2,0),(8,3,6,8,0),
          (20,1,3,2,1),(20,1,3,2,0),(20,13,16,2,1),(20,13,16,2,0),
          (8,0,3,4,1),(8,0,3,4,0),(8,4,7,9,1),(8,4,7,9,0))
    size,lo,hi,n,front=grid[mode]
    if not kind:front=0
    active=hi-lo+1;need=kind or n+1>size-hi;grow=need and size<=2*(active+n)
    newsize=size+max(size,n)+2 if grow else size
    base=NEW if grow else MAP
    newlo=(newsize-active-n)//2+(n if front else 0) if need else lo
    newhi=newlo+active-1
    assert 0<=newlo<=newhi<newsize<=64
    block= max(1,512//stride)*stride
    initial=[BUFFER+i*0x1000 for i in range(size)]
    fresh=[0x123000000+i*0x1000 for i in range(64)]
    obj=[MAP,size,initial[lo],initial[lo],initial[lo]+block,MAP+8*lo,
         initial[hi]+(stride if block>stride else 0),initial[hi],initial[hi]+block,MAP+8*hi]
    expected_obj=obj[:];final=initial[:];newfinal=fresh[:]
    expected=[];rd=span(OBJ,16)|span(OBJ+72,8) if not kind else set();wr=set()
    if need:
        rd|=span(OBJ,16)|span(OBJ+40,8)|span(OBJ+72,8)
        if grow:expected.append([2,OBJ,newsize,0,NEW])
        backward=not grow and newlo>=lo
        src=MAP+8*lo;end=MAP+8*(hi+1);dest=base+8*newlo
        expected.append([1 if backward else 0,src,end,dest+8*active if backward else dest,dest if backward else dest+8*active])
        if grow:
            expected.append([3,OBJ,MAP,size,0])
            newfinal[newlo:newlo+active]=initial[lo:hi+1]
            expected_obj[:2]=[NEW,newsize];wr|=span(OBJ,16)
        else:final[newlo:newlo+active]=initial[lo:hi+1]
        for off,idx,oldidx in ((16,newlo,lo),(48,newhi,hi)):
            rd|=span(OBJ+off+8,8)|span(base+8*idx,8)
            wr|=span(OBJ+off+8,24)
            expected_obj[off//8+1:off//8+4]=[initial[oldidx],initial[oldidx]+block,base+8*idx]
    def pack(a):return struct.pack("<"+"Q"*len(a),*a)
    regions={OBJ:pack(obj),MAP:pack(initial),NEW:pack(fresh)}
    final_regions={OBJ:pack(expected_obj),MAP:pack(final),NEW:pack(newfinal)}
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
    for i,x in enumerate((OBJ,n,front)):u.reg_write(regs[i],x)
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
                plan=expected[len(events)]
                assert k==plan[0]
                if k in (0,1):
                    assert [x,y,z]==plan[1:4] and y-x==8*active
                    p=z-8*active if k else z
                    assert MAP<=x<y<=MAP+8*len(initial) and (MAP<=p<=MAP+8*(len(initial)-active) or NEW<=p<=NEW+8*(len(fresh)-active))
                    # Explicit synthetic copy boundary; original map setup
                    # and set_node instructions, not host-side writes, are
                    # checked by the Unicorn hooks.
                    blob=bytes(uc.mem_read(x,y-x));uc.mem_write(p,blob)
                    result=p if k else p+y-x
                elif k==2:
                    assert [x,y]==plan[1:3];z=0;result=NEW
                else:
                    assert [x,y,z]==plan[1:4];result=0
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
    assert trace.count(d["realloc"])==int(bool(need)) and trace.count(d["setnode"])==2*bool(need)
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,kind,stride,size,lo,hi,n,front,*obj,*initial,*fresh]
    output=[*expected_obj,*final,*newfinal,len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29235
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"deque_map_capacity_fixtures.txt").open("w") as f:
        f.write("gt403-deque-map-capacity-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_map_capacity_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==32
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
