#!/usr/bin/env python3
"""Normal-return recursive tree copying with original clone/create closure.
Bounded acyclic nonempty trees, original right-first clone allocation order,
parent/child links, color and payload snapshots. Exact typed successful
allocation and nontrivial copy snapshot boundaries; no actual ownership,
key comparison, heap lifetime, allocation failure or unwind."""
import tree_clone_bulk as cl
from tree_clone_bulk import *
GROUP="8d7cee8d266e1c762cb9446dac8912d072504d85e27b87c33eba52928cf44ec6"
CLONE_SHA="5e92f709cb4bb38dda97aef520508c7d461e3293a62bd5de05715a674d6c8f12"

def derive(data,rank,current,create,old,prior):
    cd,_,raw,ex=cl.derive(data,rank,current,create,old)
    assert len(cd)==25 and not ex
    assert prior["elf_sha256"]==lift.SHA and prior["source_catalog_artifact"]==jd.CATALOG
    assert prior["native_cases"]==400 and not prior["rejected"] and not prior["structural_rejections"]
    assert {m["va"] for m in prior["models"]}==set(cd)
    for m in prior["models"]:
        v=m["va"]
        assert m["native_cases"]==16 and m["descriptor"]==json.loads(json.dumps(cd[v]))
        assert m["body_sha256"]==digest(raw[v]) and m["words"]==words(raw[v])
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    models={};rows={};excluded=[]
    for rr in p.groups[GROUP]["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        try:
            assert len(b)==308 and "::_M_copy(" in rr["name"]
            offs=(32,72,88,116,136,188,204,232,264,272,276,288,292)
            assert {e["offset"] for e in rr["edges"]}==set(offs)
            es={o:p.binding(rr,b,o) for o in offs}
            ws=list(w for w, in struct.iter_unpack("<I",b))
            for o in offs:ws[o//4]&=0xfc000000
            assert digest(struct.pack("<77I",*ws))==GROUP
            assert es[32]==es[136] and es[72]==es[188] and es[88]==es[204] and es[116]==es[232]
            assert es[88]["target_va"]==v and es[32]["target_va"] in cd
            assert [es[o]["symbol"] for o in (264,272,276,292)]==["__cxa_end_catch","_Unwind_Resume","__cxa_begin_catch","__cxa_rethrow"]
            assert "8_M_erase" in es[288]["symbol"]
            cv=es[32]["target_va"];inner=cd[cv]
            owner=rr["name"].rsplit("::_M_copy(",1)[0]
            assert current[cv]["name"].startswith(owner+"::_M_clone_node(")
            helpers=[]
            for o,part in ((72,"right"),(116,"left")):
                rec=es[o];t=rec["target_va"];r=p.deps[t];h=p.exact(r);raw[t]=h
                assert r["name"].startswith(owner+"::_S_"+part+"(") and not r["edges"]
                assert current[t]["machine_lift"] or current[t]["semantic_model"]
                helpers.append(t)
            calls=[(v,o,es[o]) for o in offs[:8]]
            for _,_,rec in calls:
                at=rec["branch_va"];raw[at]=image.file_bytes(at,16);assert words(raw[at])==rec["words"]
            models[v]=dict(inner,clone=cv,closure=sorted({cv,*helpers,*inner["closure"]}),local_calls=calls+inner["local_calls"],excluded_unwind=[(o,es[o]) for o in offs[8:]])
            rows[v]=rr
        except (AssertionError,KeyError,ValueError):
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),diagnostic=traceback.format_exc()))
    assert len(models)+len(excluded)==25
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);size=d["size"]
    # Heap-indexed source topology; allocation order is right-first preorder.
    shapes=((0,),(0,1),(0,2),(0,1,2),(0,1,2,3),(0,1,2,3,4),(0,1,2,3,4,5),(0,1,2,3,4,5,6))
    shape=shapes[seed//2];n=len(shape);parent=OBJ+8
    srcs={i:SRC+0x1000*i for i in shape};destinations=[NODE+0x1000*i for i in range(n)]
    def put(b,o,x,k=8):b[o:o+k]=x.to_bytes(k,"little")
    obj=bytes((seed*19+i*7)&255 for i in range(64))
    regions={OBJ:obj};source_data={};dest_data=[]
    rd=set();wr=set()
    for i,at in srcs.items():
        b=bytearray((seed*13+i*29+k*23)&255 for k in range(size+64))
        color=1 if i==0 or (n>=4 and i<3) or n==7 else 0
        put(b,0,color,4);put(b,8,srcs[(i-1)//2] if i else OBJ+16)
        put(b,16,srcs.get(2*i+1,0));put(b,24,srcs.get(2*i+2,0))
        source_data[at]=bytes(b);regions[at]=bytes(b)
        rd|=span(at,4)|span(at+16,16)
        if d["trivial"]:rd|=span(at+32,size)
    for i,at in enumerate(destinations):
        b=bytes((seed*11+i*37+k*17)&255 for k in range(size+64))
        dest_data.append(b);regions[at]=b
        wr|=span(at,4)|span(at+8,24)
        if d["trivial"]:wr|=span(at+32,size)
    order=[]
    def visit(i):
        if i not in srcs:return
        order.append(srcs[i]);visit(2*i+2);visit(2*i+1)
    visit(0);assert len(order)==n
    target_map={x["rec"]["target_va"]:x for x in (d["allocation"],d["copy"]) if x}
    events=[]
    for s,t in zip(order,destinations):
        events.append([0,bias+d["allocation"]["rec"]["target_va"],OBJ,1,t])
        if d["copy"]:events.append([1,bias+d["copy"]["rec"]["target_va"],t+32,s+32,size])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};edges={}
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def addbody(p):
        if p in owners:return
        b=raw[p];mem(bias+p,b)
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=p+4*i;assert pc not in code
            code[pc]=w;owners[pc]=p
    addbody(va)
    for p in d["closure"]:addbody(p)
    for own,off,rec in d["local_calls"]:
        p=rec["branch_va"];addbody(p);bindings[p]=rec;edges[own+off]=p
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];mem(bias+rec["slot_va"],(bias+rec["target_va"]).to_bytes(8,"little"))
    for t in target_map:
        assert t not in code
        mem(bias+t,raw[t][:4])
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    args=[OBJ,SRC,parent]
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None];create_sp=[None];clone_index=[-1]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif s<=(wr if k==UC_MEM_WRITE else rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:return fail(("unexpected_original_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or (pc not in code and pc not in target_map):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                destpc=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=destpc or (w&0x80000000 and edges.get(prev)!=destpc):return fail(("direct_branch",prev,pc))
                if w&0x80000000:retlinks.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not retlinks or at!=retlinks.pop():return fail(("bad_return",prev,pc))
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_branch",prev,pc))
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        if pc in target_map:
            if len(actual)>=len(events):return fail(("extra_boundary",pc))
            ev=events[len(actual)];e=target_map[pc];a=e["rec"];k=int(e is d["copy"])
            args=[uc.reg_read(regs[i]) for i in range(2)]
            idx=clone_index[0]
            if not 0<=idx<n:return fail(("clone_index",idx))
            node=destinations[idx];source=order[idx]
            if ev!=[k,at,*args,size if k else node]:return fail(("boundary_args",pc,args,ev))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+e["owner"]+e["off"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            if k:
                assert bytes(uc.mem_read(source+32,size))==source_data[source][32:32+size]
                uc.mem_write(node+32,source_data[source][32:32+size])
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            if not k:uc.reg_write(regs[0],node)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==d["clone"]:
            clone_index[0]+=1
            idx=clone_index[0]
            assert idx<n and [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,order[idx]]
        if pc==d["create"]:
            assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,order[clone_index[0]]+32]
            create_sp[0]=uc.reg_read(ac.UC_ARM64_REG_SP)
        if pc==d["valptr"]:assert uc.reg_read(regs[0])==order[clone_index[0]]
        if pc==d["construct"]:
            assert [uc.reg_read(regs[i]) for i in (1,2)]==[destinations[clone_index[0]]+32,order[clone_index[0]]+32]
            assert uc.reg_read(regs[0])==create_sp[0]-16
        if pc==PLACEMENT:assert [uc.reg_read(regs[i]) for i in range(2)]==[size,destinations[clone_index[0]]+32]
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(at,STOP,count=65536)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and retlinks==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert reads==rd and writes==wr
    assert clone_index[0]+1==n and trace.count(d["create"])==trace.count(d["construct"])==trace.count(d["valptr"])==trace.count(PLACEMENT)==n
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items() if p not in destinations)
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    root=u.reg_read(regs[0]);assert root==destinations[0]
    vals=[va,seed,size,n,OBJ,parent,SRC,bias+d["allocation"]["rec"]["target_va"],bias+d["copy"]["rec"]["target_va"] if d["copy"] else 0]
    for p,b in source_data.items():vals.extend([p,*b])
    for p,b in zip(destinations,dest_data):vals.extend([p,*b])
    out=[root]
    for p in destinations:out.extend(bytes(u.mem_read(p,size+64)))
    out.extend([len(actual),*[x for e in actual for x in e]])
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    create=tc.af.load_json(a.create/"tree-create-bulk-evidence.json",cl.CREATE_SHA)
    prior=tc.af.load_json(a.clone/"tree-clone-bulk-evidence.json",CLONE_SHA)
    ds,rows,raw,excluded=derive(data,rank,jd.latest(a.catalog),create,vr.latest(a.old),prior)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-copy-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-copy-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeCopyBulkModel::Copy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=jd.CATALOG,inspection_artifact=tc.af.INSPECTION,create_artifact=16668967391,clone_artifact=16673817027,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"tree-copy-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==25 and not rejected and not excluded
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","create","old","clone","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
