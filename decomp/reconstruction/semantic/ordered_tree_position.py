#!/usr/bin/env python3
"""Read-only unique-position lookup in a bounded initialized ordered tree.
Exact original traversal, iterator decrement (non-exported FDE extent),
and pair return. Only typed comparator outcomes are synthetic.
No insertion, allocation, mutation, actual key semantics, lifetime or unwind."""
import argparse,csv,json,pathlib,struct,traceback,sys
from ordered_tree_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA,KEY,NODE,CASES)
CATALOG=16731951713
SUMMARY_SHA="06e02e0ecb8caa2a995c08f77e03f6c300b7a037642bf67088761ac57cff2911"
INVENTORY_SHA="58504abd9710bd017948f825b44f559dcca8bea7a6de61d11d99ae49fe8b86fd"
GROUP="540b84c5f5eaa3936d4f213ba18cd648e43c79466e97069a239999b7ea58a3fb"
PREDECESSOR=0x17a7480
PREDECESSOR_SHA="dc343f2e8ff26103b6d21845f97efcef6a01447df57631486873f41eaf8cca91"
OFFSETS={24,36,72,88,116,128,156,176,192,236,256,268,284,328,360}

def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert len(groups[GROUP]["members"])==27
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    selected={r["va"] for r in groups[GROUP]["members"] if new(r["va"])}
    assert len(selected)==27
    sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
    from fde_batch import fde_extents
    fdes,_=fde_extents(data,text,symbols)
    fde=fdes[PREDECESSOR]
    assert fde["size"]==112 and current[PREDECESSOR]["defined_symbol"]=="0" and PREDECESSOR not in symbols
    raw=image.file_bytes(PREDECESSOR,112)
    assert digest(raw)==PREDECESSOR_SHA and len(list(dis.disasm(raw,PREDECESSOR)))*4==112
    for i,(w,) in enumerate(struct.iter_unpack("<I",raw)):
        assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
        if w&0x7c000000==0x14000000:
            assert not w&0x80000000 and PREDECESSOR<=PREDECESSOR+4*i+4*lift.sign_value(w&0x3ffffff,26)<PREDECESSOR+112
    pred_body=dict(va=PREDECESSOR,name=current[PREDECESSOR]["name"],size=112,aliases=[],body_sha256=digest(raw),
                   words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)],fde=fde)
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
    out={};excluded=[]
    for root in sorted(selected):
        try:
            b=exact(root)
            assert b["size"]==384 and b["name"].startswith("std::_Rb_tree<") and "::_M_get_insert_unique_pos(" in b["name"]
            es=edges(b);assert set(es)==OFFSETS and es[88]==es[284] and es[236]==es[328]==es[360]
            ws=[int(w,16) for w in b["words"]]
            for off in es:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<96I",*ws))==GROUP
            comp=es[88]["target_va"];cb=exact(comp)
            assert comp in saved and cb["name"].startswith(("std::less<","ubiservices::CaseInsensitiveStringComp::operator()")) and "operator()(" in cb["name"]
            dec=es[256]["target_va"];db=exact(dec)
            assert db["name"].startswith("std::_Rb_tree_iterator<") and db["name"].endswith("::operator--()") and db["size"]==48
            assert current[dec]["machine_lift"]=="bulk_closed_tree" and saved[dec]["edges"]==[dict(offset=20,target=PREDECESSOR,kind="call",binding=None,aliases=[])]
            assert dec+20+4*lift.sign_value(int(db["words"][5],16)&0x3ffffff,26)==PREDECESSOR and int(db["words"][5],16)&0xfc000000==0x94000000
            bodies={PREDECESSOR:pred_body};bindings={};calls={};visiting=set();boundary_sites=[]
            def visit(v,depth):
                assert depth<=10 and v not in visiting
                if v in bodies:return
                assert len(bodies)<64
                if v!=root:assert not new(v)
                bb=exact(v);visiting.add(v)
                assert ("std::" in bb["name"] or "__gnu_cxx::" in bb["name"]) and any(a.startswith(("_ZSt","_ZNSt","_ZNKSt","_ZN9__gnu_cxx","_ZNK9__gnu_cxx")) for a in bb["aliases"])
                if v==dec:
                    calls[v+20]=PREDECESSOR
                    assert len(saved[v]["edges"])==1
                    # Re-prove the remaining instructions of the sole direct FDE caller.
                    for i,w in enumerate(bb["words"]):
                        if i==5:continue
                        w=int(w,16)
                        assert w&0x7c000000!=0x14000000 and w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
                else:
                    for off,rec in edges(bb).items():
                        target=rec["target_va"];site=v+off;t=rec["branch_va"]
                        calls[site]=t;bindings[t]=rec
                        if target==comp:
                            assert v==root and off in (88,284);boundary_sites.append(site)
                        else:visit(target,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert len(boundary_sites)==2 and dec in bodies
            out[root]=dict(root=root,compare=comp,comparator_body=cb,comparator_binding=es[88],boundary_sites=sorted(boundary_sites),
                decrement=dec,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded

def replay(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=0 if mode==0 else 1 if mode in (1,2,3) else 7
    keys=[20] if n==1 else [0,10,20,30,40,50,60] if n else []
    query=(20,15,25)[mode-1] if n==1 else (0 if not n else (0,10,20,30,40,50,60,5,15,25,35,65)[mode-4])
    nodes=[NODE+0x100*i for i in range(n)]
    sentinel=OBJ+8;links={};parents={}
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
    expected=[];rd=span(OBJ+16,8)
    v=start;parent=sentinel;less=1
    while v:
        parent=v;less=int(query<node_ranks[v]);expected.append([OBJ,KEY,v+32,less])
        off=16 if less else 24;rd|=span(v+off,8);v=links[v][0 if less else 1]
    prior=parent;decrement=False;done=False
    if less:
        rd|=span(OBJ+24,8)
        if parent==(nodes[0] if n else sentinel):done=True
        else:
            decrement=True
            # Exact expected field reads of the non-exported predecessor.
            # All non-header nodes are black; initialized balanced shapes.
            rd|=span(parent,4)|span(parent+16,8)
            left=links[parent][0]
            if left:
                prior=left
                while True:
                    rd|=span(prior+24,8);right=links[prior][1]
                    if not right:break
                    prior=right
            else:
                child=parent;prior=parents[child];rd|=span(child+8,8)|span(prior+16,8)
                while links[prior][0]==child:
                    child=prior;prior=parents[child];rd|=span(child+8,8)|span(prior+16,8)
            assert prior==nodes[nodes.index(parent)-1]
    if done:pair=[0,parent]
    else:
        less2=int(node_ranks[prior]<query);expected.append([OBJ,prior+32,KEY,less2])
        pair=[0,parent] if less2 else [prior,0]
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
    for i,x in enumerate((OBJ,KEY)):u.reg_write(regs[i],x)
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
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and trace.count(root)==1 and trace.count(PREDECESSOR)==int(decrement),(hex(root),seed,sorted(reads^rd))
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==b and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    actual=[u.reg_read(regs[i]) for i in range(2)];assert actual==pair,(actual,pair)
    inputs=[root,seed,OBJ,KEY,query,start,sentinel,n]
    for v in nodes:inputs.extend([v,node_ranks[v],*links[v]])
    output=[*actual,len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29461
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,rank,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"ordered_tree_position_fixtures.txt").open("w") as f:
        f.write("gt403-ordered-tree-position-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"ordered_tree_position_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==27
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
