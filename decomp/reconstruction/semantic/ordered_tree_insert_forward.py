#!/usr/bin/env python3
"""Bounded map/tree hinted-insert entry points, with original position search.
Actual comparator semantics and insertion implementation are excluded.
The successful insertion boundary supplies an opaque result pointer and
receiver/node output snapshots; no claim about tree mutation or rebalancing."""
import argparse,csv,json,pathlib,struct,traceback
import ordered_tree_hint as hints
from ordered_tree_hint import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA,KEY,NODE,CASES,CATALOG,SUMMARY_SHA,INVENTORY_SHA,PREDECESSOR,SUCCESSOR)
TREE="2f64eac311e744cbd24dafc55f490a9fe822d8441916315f95e8d3ab90399f43"
MAP="ee2a011919d274aea760f384ba3b4f4b18714b2368754b47ef7af2d6f4973921"
NEWNODE=0xe00100

def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    positions,rejected=hints.derive(data,rank,current)
    assert len(positions)==23 and not rejected
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert len(groups[TREE]["members"])==54 and len(groups[MAP]["members"])==53
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    trees={m["va"]:next(e["binding"]["target_va"] for e in m["edges"] if e["offset"]==44) for m in groups[TREE]["members"] if new(m["va"])}
    trees={v:h for v,h in trees.items() if h in positions}
    maps={m["va"]:next(e["binding"]["target_va"] for e in m["edges"] if e["offset"]==52) for m in groups[MAP]["members"] if new(m["va"])}
    maps={v:t for v,t in maps.items() if t in trees}
    assert len(trees)==23 and len(maps)==22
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
        b=exact(v);extent=68 if kind else 116
        assert b["size"]==extent and b["name"].startswith("std::map<" if kind else "std::_Rb_tree<")
        assert ("::insert(" if kind else "::_M_insert_unique_(") in b["name"]
        es=edges(b);assert set(es)==({36,52} if kind else {28,44,80,96})
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==(MAP if kind else TREE)
        return b,es
    out={};excluded=[]
    for root in sorted(set(trees)|set(maps)):
        try:
            kind=int(root in maps);tree=maps[root] if kind else root;hint=trees[tree]
            tb,te=shape(tree,0);hb=positions[hint]
            assert te[44]["target_va"]==hint
            target=te[80]["target_va"];ib=exact(target)
            receiver=tb["name"].split("::_M_insert_unique_(")[0]
            assert ib["name"].startswith(receiver+"::_M_insert_(") and ib["size"]==264 and target in saved
            assert current[te[28]["target_va"]]["semantic_model"]=="LibraryQueryModel::pair_first_reference"
            assert current[te[96]["target_va"]]["semantic_model"]=="PointerIteratorModel::from_pointer"
            if kind:
                mb,me=shape(root,1);assert me[52]["target_va"]==tree
                assert current[me[36]["target_va"]]["semantic_model"]=="PointerIteratorModel::from_reference"
            bodies={b["va"]:b for b in hb["bodies"]};bindings={r["branch_va"]:r for r in hb["bindings"]};calls=dict(hb["calls"])
            def visit(v,depth):
                assert depth<=4
                if v in bodies:return
                if v not in (root,tree):assert not new(v)
                bb=exact(v)
                for off,rec in edges(bb).items():
                    t=rec["target_va"];site=v+off;stub=rec["branch_va"]
                    calls[site]=stub;bindings[stub]=rec
                    if t==target:assert (v,off)==(tree,80)
                    else:visit(t,depth+1)
                bodies[v]=bb
            visit(root,0)
            assert tree in bodies and hint in bodies and target not in bodies
            out[root]=dict(hb,root=root,kind=kind,tree=tree,hint=hint,insert=target,insert_body=ib,insert_binding=te[80],insert_site=tree+80,
                bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded
def replay(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=0 if mode==0 else 1 if mode in (1,2,3) else 7
    keys=[20] if n==1 else [10,20,30,40,50,60,70] if n else []
    query,hidx=((0,-1),(20,0),(15,0),(25,0),(75,-1),(30,-1),(35,3),(25,2),
                (25,4),(45,3),(55,4),(65,3),(10,0),(70,6),(5,0),(75,0))[mode]
    nodes=[NODE+0x100*i for i in range(n)]
    sentinel=OBJ+8;links={};parents={};hint=nodes[hidx] if hidx>=0 else sentinel
    def build(lo,hi,parent):
        if lo>=hi:return 0
        mid=(lo+hi)//2;v=nodes[mid];parents[v]=parent
        links[v]=(build(lo,mid,v),build(mid+1,hi,v));return v
    start=build(0,n,sentinel)
    obj=bytearray((seed*19+i*7)&255 for i in range(64))
    obj[8:12]=(0).to_bytes(4,"little");put(obj,16,start);put(obj,24,nodes[0] if n else sentinel);put(obj,32,nodes[-1] if n else sentinel);put(obj,40,n)
    regions={OBJ:bytes(obj),KEY:bytes((seed*13+i*11)&255 for i in range(64))}
    ranks={KEY:query};node_ranks={}
    for i,v in enumerate(nodes):
        b=bytearray((seed*17+i*23+j*7)&255 for j in range(96))
        b[0:4]=(1).to_bytes(4,"little");put(b,8,parents[v]);put(b,16,links[v][0]);put(b,24,links[v][1])
        regions[v]=bytes(b);ranks[v+32]=keys[i];node_ranks[v]=keys[i]
    expected=[];rd=set();counts=[0,0,0]
    def cmp(a,b):
        less=int(ranks[a]<ranks[b]);expected.append([OBJ,a,b,less]);return less
    def field(v,idx):
        rd.update(span(v+16+8*idx,8));return links[v][idx]
    def adjacent(v,right):
        counts[right]+=1
        if not right:rd.update(span(v,4))
        child=field(v,right)
        if child:
            v=child
            while True:
                child=field(v,1-right)
                if not child:break
                v=child
        else:
            child=v;v=parents[child];rd.update(span(child+8,8))
            while field(v,right)==child:
                child=v;v=parents[child];rd.update(span(child+8,8))
        return v
    # right=0 means predecessor: enter left subtree or climb while left child.
    def fallback():
        counts[2]+=1;rd.update(span(OBJ+16,8))
        v=start;parent=sentinel;less=1
        while v:
            parent=v;less=cmp(KEY,v+32);v=field(v,0 if less else 1)
        prior=parent
        if less:
            rd.update(span(OBJ+24,8))
            if parent==(nodes[0] if n else sentinel):return [0,parent]
            prior=adjacent(parent,0)
            assert prior==nodes[nodes.index(parent)-1]
        return [0,parent] if cmp(prior+32,KEY) else [prior,0]
    if hint==sentinel:
        rd.update(span(OBJ+40,8))
        if n:
            rd.update(span(OBJ+32,8))
        pair=[0,nodes[-1]] if n and cmp(nodes[-1]+32,KEY) else fallback()
        if n and pair==[0,nodes[-1]]:rd.update(span(OBJ+32,8))
    elif cmp(KEY,hint+32):
        rd.update(span(OBJ+24,8))
        if hint==nodes[0]:pair=[hint,hint]
        else:
            before=adjacent(hint,0);assert before==nodes[hidx-1]
            if cmp(before+32,KEY):pair=[hint,hint] if field(before,1) else [0,before]
            else:pair=fallback()
    elif cmp(hint+32,KEY):
        rd.update(span(OBJ+32,8))
        if hint==nodes[-1]:pair=[0,hint]
        else:
            after=adjacent(hint,1);assert after==nodes[hidx+1]
            if cmp(KEY,after+32):pair=[after,after] if field(hint,1) else [0,hint]
            else:pair=fallback()
    else:pair=[hint,0]
    # Synthetic insertion output, not a reconstruction of insertion.
    new_before=bytes((seed*5+i*7)&255 for i in range(96))
    post_obj=bytes((seed*23+i*13)&255 for i in range(64))
    post_node=bytes((seed*31+i*11)&255 for i in range(96))
    regions[NEWNODE]=new_before
    final={**regions}
    if pair[1]:final[OBJ]=post_obj;final[NEWNODE]=post_node
    result=NEWNODE if pair[1] else pair[0]
    expected_insert=[[OBJ,pair[0],pair[1],KEY,NEWNODE]] if pair[1] else []
    insert_events=[]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None]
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
    comp=d["compare"];body(comp,d["comparator_body"]["words"][:1])
    insert=d["insert"];body(insert,d["insert_body"]["words"][:1])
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
    for i,x in enumerate((OBJ,hint,KEY)):u.reg_write(regs[i],x)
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
            if pc==insert:
                r=d["insert_binding"];assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]==bias+d["insert_site"]+4
                args=[uc.reg_read(regs[i]) for i in range(4)]
                assert events==expected and not insert_events and expected_insert
                ev=args+[NEWNODE];assert ev==expected_insert[0]
                insert_events.append(ev)
                assert bytes(uc.mem_read(OBJ,64))==regions[OBJ] and bytes(uc.mem_read(NEWNODE,96))==new_before
                uc.mem_write(OBJ,post_obj);uc.mem_write(NEWNODE,post_node)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],NEWNODE)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            if pc==comp:
                r=d["comparator_binding"];assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1] and returns[-1]-bias-4 in d["boundary_sites"]
                args=[uc.reg_read(regs[i]) for i in range(3)]
                assert args[0]==OBJ and args[1] in ranks and args[2] in ranks
                less=int(ranks[args[1]]<ranks[args[2]])
                ev=args+[less];assert ev==expected[len(events)]
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],less)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+len(expected_insert)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and insert_events==expected_insert and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and trace.count(root)==1 and trace.count(d["tree"])==1 and trace.count(d["hint"])==1 and [trace.count(v) for v in (PREDECESSOR,SUCCESSOR,d["fallback"])]==counts,(hex(root),seed,sorted(reads^rd))
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    actual=u.reg_read(regs[0]);assert actual==result
    inputs=[root,seed,d["kind"],OBJ,KEY,query,start,sentinel,hint,n,NEWNODE]
    for v in nodes:inputs.extend([v,node_ranks[v],*links[v]])
    inputs.extend([*regions[OBJ],*new_before,*post_obj,*post_node])
    output=[actual,*final[OBJ],*final[NEWNODE],len(events),*[x for e in events for x in e],len(insert_events),*[x for e in insert_events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),slot_reads=sorted(slot_reads),events=events,insert_events=insert_events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29461
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"ordered_tree_insert_forward_fixtures.txt").open("w") as f:
        f.write("gt403-ordered-tree-insert-forward-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"ordered_tree_insert_forward_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==45
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
