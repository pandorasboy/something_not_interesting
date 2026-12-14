#!/usr/bin/env python3
"""RB-tree copy assignment: original self-assignment guard, clear/erase
traversal, recursive copy, extrema and header mutation. Explicit per-node
typed nonthrowing destroy/clone snapshots; no key payload, ownership,
allocation failure or unwinding semantics.
"""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
import frontier184 as frontier
CATALOG=frontier.CATALOG
GROUP="e13482a62355a6947f79d42e84a238d513dcf69e4a6cb812acbc558d582686d3"
MAP=0x900100
NEW=0xa00100
BUFFER=0xd00100
CASES=32

SRC=0xa00100
OLD=0x1100100
SOURCE=0x1200100
CLONE=0x1300100
def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    selected={r["va"] for r in groups[GROUP]["members"] if current[r["va"]]["defined_symbol"]=="1" and not current[r["va"]]["machine_lift"] and not current[r["va"]]["semantic_model"]}
    assert len(selected)==20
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
    out={};excluded=[];deferred=[]
    def modeled(v,model):assert current[v]["semantic_model"]==model,(hex(v),current[v]["semantic_model"],model)
    def shape(b,es,sha):
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
    for root in sorted(selected):
        try:
            b=exact(root)
            assert b["size"]==220 and b["name"].startswith("std::_Rb_tree<") and ">::operator=(" in b["name"]
            es=edges(b);assert set(es)=={40,48,76,88,100,116,128,140,148,160,172,180}
            shape(b,es,GROUP)
            clear=es[40]["target_va"];cb=exact(clear)
            if not current[clear]["semantic_model"]:
                assert root==0x1564004 and not current[clear]["machine_lift"]
                deferred.append(dict(va=root,reason="clear dependency not modeled",target=clear));continue
            owner=b["name"].split("::operator=(")[0]
            assert cb["name"]==owner+"::clear()"
            modeled(clear,"TreeClearBulkModel::Clear")
            ce=edges(cb);assert cb["size"]==116 and set(ce)=={20,32,40,52,64,76,88}
            shape(cb,ce,"bee1ceeb05406f6ff6a4eedcaf47953a36af27e45ab5bd72d7241838c6bb786e")
            erase=ce[32]["target_va"];eb=exact(erase);ee=edges(eb)
            assert eb["size"]==92 and eb["name"].startswith(owner+"::_M_erase(") and set(ee)=={24,36,44,60} and ee[36]["target_va"]==erase
            modeled(erase,"TreeEraseBulkModel::EraseSubtree")
            destroy=ee[60]["target_va"];db=exact(destroy);modeled(destroy,"TreeEraseBulkModel::DestroyNode")
            assert db["name"].startswith(owner+"::_M_destroy_node(")
            for off,side in ((24,"right"),(44,"left")):modeled(ee[off]["target_va"],"NodeLinksModel::"+side+"_node")
            copy=es[116]["target_va"];pb=exact(copy);pe=edges(pb)
            assert pb["size"]==308 and pb["name"].startswith(owner+"::_M_copy(")
            modeled(copy,"TreeCopyBulkModel::Copy")
            assert set(pe)=={32,72,88,116,136,188,204,232,264,272,276,288,292}
            shape(pb,pe,"8d7cee8d266e1c762cb9446dac8912d072504d85e27b87c33eba52928cf44ec6")
            assert pe[88]["target_va"]==pe[204]["target_va"]==copy and pe[32]==pe[136] and pe[72]==pe[188] and pe[116]==pe[232]
            assert [pe[o]["symbol"] for o in (264,272,276,292)]==["__cxa_end_catch","_Unwind_Resume","__cxa_begin_catch","__cxa_rethrow"] and pe[288]["target_va"]==erase
            clone=pe[32]["target_va"];lb=exact(clone);modeled(clone,"TreeCloneBulkModel::Clone")
            assert lb["name"].startswith(owner+"::_M_clone_node(")
            for off,side in ((72,"right"),(116,"left")):modeled(pe[off]["target_va"],"NodeLinksModel::"+side+"_node")
            for off,model in ((48,"root_node"),(76,"root_reference"),(88,"begin_node"),(100,"end_node"),(128,"leftmost_reference"),(140,"root_reference"),(160,"rightmost_reference"),(172,"root_reference")):
                modeled(es[off]["target_va"],"TreeHeaderModel::"+model)
            for off,model in ((20,"begin_node"),(40,"leftmost_reference"),(52,"end_node"),(64,"root_reference"),(76,"rightmost_reference"),(88,"end_node")):
                modeled(ce[off]["target_va"],"TreeHeaderModel::"+model)
            boundaries={erase+60:dict(kind=0,body=db,binding=ee[60]),copy+32:dict(kind=1,body=lb,binding=pe[32]),copy+136:dict(kind=1,body=lb,binding=pe[136])}
            dead={copy+o for o in (264,272,276,288,292)}
            bodies={};bindings={};calls={};visiting=set()
            def visit(v,depth):
                assert depth<=8
                if v in bodies:return
                assert v not in visiting
                if v not in (root,clear,erase,copy):assert current[v]["machine_lift"] or current[v]["semantic_model"]
                bb=exact(v);visiting.add(v)
                for off,rec in edges(bb).items():
                    t=rec["target_va"];site=v+off;stub=rec["branch_va"]
                    if site in dead:continue
                    calls[site]=stub;bindings[stub]=rec
                    if site in boundaries:assert boundaries[site]["body"]["va"]==t
                    elif t==v:assert (v==copy and off in (88,204)) or (v==erase and off==36)
                    else:visit(t,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert set(boundaries)<=set(calls) and all(v in bodies for v in (root,clear,erase,copy))
            out[root]=dict(root=root,clear=clear,erase=erase,copy=copy,destroy=destroy,clone=clone,
                           boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),
                           bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=sorted(dead))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)+len(deferred)==20
    return out,excluded,deferred

def replay(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    self_assign=mode in (0,1,2,3)
    on=(0,1,3,7)[mode%4];sn=(0,1,3,7)[(mode//4+mode)%4]
    src=OBJ if self_assign else SRC
    if self_assign:sn=on
    def tree(base,n,header):
        nodes=[base+0x100*i for i in range(n)]
        order=[]
        def rec(i):
            if i>=n:return
            order.append(i);rec(2*i+2);rec(2*i+1)
        rec(0)
        data={}
        for i,v in enumerate(nodes):
            vals=[(seed*0x102030405+i*0x3133700+j*0x1020304)&MASK for j in range(8)]
            vals[0]=(vals[0]&~0xffffffff)|1
            vals[1]=nodes[(i-1)//2] if i else header+8
            vals[2]=nodes[2*i+1] if 2*i+1<n else 0
            vals[3]=nodes[2*i+2] if 2*i+2<n else 0
            data[v]=vals
        def extreme(side):
            v=nodes[0] if n else 0
            while v and data[v][side]:v=data[v][side]
            return v or header+8
        vals=[(seed*0x4050607+header*3+j*0x12345678)&MASK for j in range(8)]
        vals[1]&=~0xffffffff
        vals[2:6]=[nodes[0] if n else 0,extreme(2),extreme(3),n]
        return vals,data,[nodes[i] for i in order]
    obj,old,oldorder=tree(OLD,on,OBJ)
    source,source_nodes,order=tree(SOURCE,sn,SRC) if not self_assign else (obj,old,oldorder)
    fresh={CLONE+0x100*i:[(seed*0x314159+i*0x789abc+j*0xabcdef0123)&MASK for j in range(8)] for i in range(sn if not self_assign else 0)}
    mapping=dict(zip(order,fresh)) if not self_assign else {}
    regsdata={OBJ:obj,**old,**fresh}
    if not self_assign:regsdata.update({SRC:source,**source_nodes})
    final={p:v[:] for p,v in regsdata.items()};rd=set();wr=set();expected=[];freed=set();cloned=set()
    snapshots={}
    if not self_assign:
        rd|=span(OBJ+16,8)|span(SRC+16,8);wr|=span(OBJ+16,32)
        def erase_order(v):
            if not v:return
            rd.update(span(v+16,16));erase_order(old[v][3])
            expected.append([0,OBJ,v,0]);erase_order(old[v][2])
        erase_order(obj[2])
        final[OBJ][2:6]=[0,OBJ+8,OBJ+8,0]
        if sn:
            for v,p in mapping.items():
                expected.append([1,OBJ,v,p])
                rd.update(span(v+16,16));wr.update(span(p+8,8))
                vals=fresh[p][:]
                vals[0]=(vals[0]&~0xffffffff)|(source_nodes[v][0]&0xffffffff)
                vals[2:4]=[0,0]
                snapshots[p]=vals[:]
                par=source_nodes[v][1]
                vals[1]=mapping[par] if par in mapping else OBJ+8
                for j in (2,3):
                    if source_nodes[v][j]:
                        vals[j]=mapping[source_nodes[v][j]];wr.update(span(p+8*j,8))
                final[p]=vals
            rd|=span(OBJ+16,8)|span(SRC+40,8)
            def extrema(j):
                v=mapping[order[0]]
                while True:
                    rd.update(span(v+8*j,8))
                    q=final[v][j]
                    if not q:return v
                    v=q
            final[OBJ][2:6]=[mapping[order[0]],extrema(2),extrema(3),sn]
    def pack(a):return struct.pack("<8Q",*a)
    regions={v:pack(a) for v,a in regsdata.items()}
    final_regions={v:pack(a) for v,a in final.items()}
    intervals=sorted([(p-16,p+len(b)+16) for p,b in regions.items()]+[(STACK,SP),(STOP,STOP+4)])
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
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
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],src)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if s&freed:return fail(("access_after_synthetic_destroy",at,size))
        if any(s&span(p,64) for p in fresh if p not in cloned):return fail(("access_before_clone",at,size))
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
            assert pc not in d["excluded_sites"]
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                assert [k,x,y]==plan[:3]
                if k==0:
                    assert y in old and not span(y,64)&freed
                    freed.update(span(y,64));result=0
                else:
                    result=plan[3];assert result==mapping[y] and result not in cloned
                    assert bytes(uc.mem_read(result,64))==regions[result]
                    uc.mem_write(result,pack(snapshots[result]));cloned.add(result)
                ev=[k,x,y,result];assert ev==plan;events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                if k:uc.reg_write(regs[0],result)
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
    assert trace.count(d["clear"])==int(not self_assign)
    assert freed==(set().union(*(span(p,64) for p in old)) if not self_assign else set())
    assert cloned==set(fresh)
    assert u.reg_read(regs[0])==OBJ
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    for p,b in regions.items():
        actual=bytes(u.mem_read(p,len(b)))
        assert actual==final_regions[p],(hex(root),seed,hex(p),[hex(x) for x in struct.unpack("<8Q",actual)],[hex(x) for x in struct.unpack("<8Q",final_regions[p])],events)
        assert bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16,(hex(root),seed,hex(p),"canary")
    inputs=[root,seed,OBJ,src,on,sn,*obj,*source]
    for v,a in old.items():inputs.extend([v,*a])
    if not self_assign:
        for v,a in source_nodes.items():inputs.extend([v,*a])
    for v,a in fresh.items():inputs.extend([v,*a])
    output=[OBJ,*final[OBJ],*[x for v in fresh for x in final[v]],len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    native,rank=frontier.load(a.catalog,a.delta,a.inspection)
    models,excluded,deferred=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"tree_assign_fixtures.txt").open("w") as f:
        f.write("gt403-tree-assign-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=frontier.RANK,source_delta_artifact=frontier.DELTA,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,deferred=deferred,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"tree_assign_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(accepted)==19 and not excluded and not rejected and len(deferred)==1
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","delta","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
