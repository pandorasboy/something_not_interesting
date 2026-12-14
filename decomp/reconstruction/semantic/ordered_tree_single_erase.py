#!/usr/bin/env python3
"""Single-node RB-tree erase and iterator adapters, original rebalance FDE.
Initialized valid finite trees, original node-link/color mutation and count.
Exact typed, nonthrowing destroy-node boundary; no element lifetime, actual
deallocation, unwind, arbitrary pointers or coverage for closure-only FDEs.
"""
import argparse,csv,json,pathlib,re,struct,subprocess,traceback
from ordered_tree_position import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,
    UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,
    UC_MEM_WRITE,ac,digest,pinned,span,OBJ,STACK,SP,STOP,MASK,RANK_SHA,NODE)

CATALOG=16737820884
SUMMARY_SHA="184c54b6e336d05df08cb5188206153724230e7c294eae6e974fe150b1ea424a"
INVENTORY_SHA="412a55b328180178f3d472b2ca20c0c0bf0abeccb46d4e5567a3441113456fed"
GROUPS=("81962388930df9b50ff6cb8fb47d68e630ad20faf86e7cbe02fc0c4a26268b68",
        "bb8a7b36fb0570c1ad9199b5b3831bb3ad83307708e3d28864a4b19dd52bdfe7")
ERASE=0x17a77e0
FDE=(ERASE,0x17a7300,0x17a7360)
CASES=32
SIZE=64

def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def branch(v,w):return v+4*lift.sign_value(w&0x3ffffff,26)
def derive(elf,data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    def new(v):
        r=current[v];return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);r=current[v]
        b=dict(va=v,name=r["name"],size=size,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),words=words(raw))
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    frames=subprocess.check_output(["readelf","--debug-dump=frames",str(elf)],text=True)
    ranges=[(int(a,16),int(b,16)) for a,b in re.findall(r"FDE[^\n]*pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)",frames)]
    fdes={};fde_edges={}
    for v in FDE:
        matches=[(a,b) for a,b in ranges if a<=v<b];assert len(matches)==1 and matches[0][0]==v
        a,e=matches[0];assert e-a==(944 if v==ERASE else 96) and text[3]<=a<e<=text[3]+text[5]
        assert current[v]["defined_symbol"]=="0" and not any(a<z and q<e for q,z in ranges if (q,z)!=(a,e))
        assert not any(q<e and a<q+n for q,entries in symbols.items() for n,_ in entries if n)
        raw=image.file_bytes(v,e-a);assert len(list(dis.disasm(raw,v)))*4==len(raw)
        fdes[v]=dict(va=v,name=current[v]["name"],size=e-a,aliases=[],body_sha256=digest(raw),words=words(raw),fde=[a,e],coverage_credit=0)
        for i,w in enumerate(map(lambda x:int(x,16),words(raw))):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000==0x14000000:
                t=branch(pc,w)
                if not a<=t<e:
                    assert v==ERASE and t in FDE[1:] and w&0xfc000000==0x94000000
                    fde_edges[pc]=t
    def edges(b):
        v=b["va"];es={}
        for i,x in enumerate(b["words"]):
            w=int(x,16);pc=v+4*i;off=4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=branch(pc,w)
            if v<=t<v+b["size"]:continue
            assert w&0xfc000000==0x94000000
            if t==ERASE:es[off]=dict(offset=off,target=t,kind="call",binding=None,aliases=[]);continue
            rec=stubs[t];assert rec["kind"]=="defined_plt" and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            assert words(image.file_bytes(t,16))==rec["words"]
            es[off]=dict(offset=off,target=t,kind="call",binding=rec,aliases=[])
        if v in saved:assert es=={r["offset"]:r for r in saved[v]["edges"]}
        return es
    result={};rejected=[]
    for kind,key in enumerate(GROUPS):
        selected=[r for r in groups[key]["members"] if new(r["va"])]
        assert len(selected)==(28,23)[kind]
        for rr in selected:
            v=rr["va"]
            try:
                b=exact(v);es=edges(b);ws=[int(x,16) for x in b["words"]]
                for o in es:ws[o//4]&=0xfc000000
                assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
                if kind==0:
                    assert b["size"]==80 and "::_M_erase_aux(" in b["name"] and set(es)=={32,48}
                    assert es[32]["target"]==ERASE and es[32]["binding"] is None
                    rec=es[48]["binding"];t=rec["target_va"];db=exact(t)
                    assert t in saved and "::_M_destroy_node(" in db["name"] and current[t]["semantic_model"]=="TreeEraseBulkModel::DestroyNode"
                    result[v]=dict(root=v,kind=kind,aux=v,destroy=db,destroy_binding=rec,bodies=[b,*fdes.values()],bindings=[rec],calls={**fde_edges,v+32:ERASE,v+48:rec["branch_va"]})
                else:
                    assert b["size"]==48 and "::erase(" in b["name"] and set(es)=={24,36}
                    conv,aux=[es[o]["binding"] for o in (24,36)]
                    inner=result[aux["target_va"]];cb=exact(conv["target_va"])
                    assert inner["kind"]==0 and current[cb["va"]]["semantic_model"]=="PointerIteratorModel::from_reference"
                    assert not edges(cb) and cb["va"] in saved and cb["size"]==36
                    result[v]=dict(inner,root=v,kind=kind,bodies=[b,cb,*inner["bodies"]],bindings=[conv,aux,*inner["bindings"]],
                        calls={**inner["calls"],v+24:conv["branch_va"],v+36:aux["branch_va"]})
            except (AssertionError,KeyError,ValueError,TypeError):
                rejected.append(dict(va=v,name=rr["name"],diagnostic=traceback.format_exc()))
    assert len(result)+len(rejected)==51
    return result,rejected

def fixture(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    # (color, left index, right index); index 0 is null. 1 = black.
    # All initial shapes have equal black-height, black root, no red-red edges.
    shapes=[
        ([(1,0,0)],1),
        ([(1,2,0),(0,0,0)],1),
        ([(1,0,2),(0,0,0)],1),
        ([(1,2,0),(0,0,0)],2),
        ([(1,0,2),(0,0,0)],2),
        ([(1,2,3),(0,0,0),(0,0,0)],1),
        ([(1,2,3),(0,0,0),(0,0,0)],2),
        ([(1,2,3),(0,0,0),(0,0,0)],3),
        ([(1,2,3),(1,0,0),(1,0,0)],2),
        ([(1,2,3),(1,0,0),(1,0,0)],3),
        ([(1,2,3),(1,0,0),(1,0,0)],1),
        ([(1,2,3),(1,0,0),(1,0,4),(0,0,0)],2),
        ([(1,2,3),(1,4,0),(1,0,0),(0,0,0)],3),
        ([(1,2,3),(1,4,5),(1,6,7),(0,0,0),(0,0,0),(0,0,0),(0,0,0)],1),
        ([(1,2,3),(1,4,5),(1,6,7),(0,0,0),(0,0,0),(0,0,0),(0,0,0)],6),
        ([(1,2,3),(1,4,5),(1,6,7),(0,0,0),(0,0,0),(0,0,0),(0,0,0)],3)]
    shape,zidx=shapes[mode];nodes=[0]+[NODE+0x100*i for i in range(len(shape))]
    header=OBJ+8;z=nodes[zidx];parents={1:header}
    for i,(_,l,r) in enumerate(shape,1):
        for j in (l,r):
            if j:assert j not in parents;parents[j]=nodes[i]
    def extreme(i,side):
        while shape[i-1][side]:i=shape[i-1][side]
        return nodes[i]
    def put(b,o,v,n=8):b[o:o+n]=v.to_bytes(n,"little")
    obj=bytearray((seed*19+i*7)&255 for i in range(SIZE))
    put(obj,8,0,4);put(obj,16,nodes[1]);put(obj,24,extreme(1,1));put(obj,32,extreme(1,2));put(obj,40,len(shape))
    regions={OBJ:bytes(obj)}
    for i,(c,l,r) in enumerate(shape,1):
        b=bytearray((seed*13+i*11+j*7)&255 for j in range(SIZE))
        put(b,0,c,4);put(b,8,parents[i]);put(b,16,nodes[l]);put(b,24,nodes[r]);regions[nodes[i]]=bytes(b)
    allowed_rd=span(OBJ+8,4)|span(OBJ+16,32)|set().union(*(span(p,4)|span(p+8,24) for p in nodes[1:]))
    allowed_wr=span(OBJ+16,32)|set().union(*(span(p,4)|span(p+8,24) for p in nodes[1:]))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls=d["calls"]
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
    for rec in d["bindings"]:
        v=rec["branch_va"]
        if v not in bindings:body(v,rec["words"])
        else:assert bindings[v]==rec
        bindings[v]=rec;target=rec["target_va"]
        assert slots.get(rec["slot_va"],target)==target;slots[rec["slot_va"]]=target
        mem(bias+rec["slot_va"],(bias+target).to_bytes(8,"little"))
    destroy=d["destroy"]["va"];assert destroy not in code
    body(destroy,d["destroy"]["words"][:1])
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],z);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();returns=[STOP];events=[];last=[None];bad=[];resume=[None]
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if events and s&span(z,SIZE):return fail(("access_after_destroy",at,size))
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):(writes if k==UC_MEM_WRITE else reads).update(s)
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
            if pc==ERASE:assert [uc.reg_read(regs[i]) for i in range(2)]==[z,header]
            if pc==destroy:
                rec=d["destroy_binding"]
                assert not events and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]==bias+d["aux"]+52
                args=[uc.reg_read(regs[i]) for i in range(2)];assert args==[OBJ,z]
                assert int.from_bytes(uc.mem_read(OBJ+40,8),"little")==len(shape)
                events.append([destroy,*args])
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(2):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==[[destroy,OBJ,z]] and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert span(OBJ+40,8)<=reads and span(OBJ+40,8)<=writes and trace.count(root)==trace.count(ERASE)==trace.count(d["aux"])==1
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    after={p:bytes(u.mem_read(p,SIZE)) for p in regions}
    assert int.from_bytes(after[OBJ][40:48],"little")==len(shape)-1
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+SIZE,16))==bytes([0x5a])*16 for p in regions)
    assert all(before[i]==after[p][i] for p,before in regions.items() for i in range(SIZE) if p+i not in allowed_wr)
    inputs=[root,seed,OBJ,z,destroy,len(shape)]
    for p,b in regions.items():inputs.extend([p,*b])
    output=[*events[0],*[x for p in regions for x in after[p]]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes();rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29566
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    ds,excluded=derive(a.elf,data,rank,current);a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"ordered_tree_single_erase_fixtures.txt").open("w") as f:
        f.write("gt403-ordered-tree-single-erase-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,models=models,cases=cases,
        structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"ordered_tree_single_erase_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:4]+rejected[:4]:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(models)==51 and not excluded and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
