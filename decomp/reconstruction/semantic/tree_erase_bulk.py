#!/usr/bin/env python3
"""Original tree node destruction and recursive subtree erase.
Execute exact allocator/reference, value-pointer, destroy adapter, and
recursive link traversal. Nontrivial pair destruction and allocator-traits
deallocation are explicit exact-target, normally returning boundaries.
No real element lifetime, allocator accounting, or exception/unwind claim.
"""
import argparse,collections,hashlib,json,pathlib,struct,traceback
import vector_range_erase as vr
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from vector_capacity_families import asm
from vector_range_erase import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span
GROUPS=("3501de4a5945596cf867464bc7d5845ac2978b41b1cb53ca74ebf2cb01e403fa","60a92a492e41c08bd8616bba85da63f810053c6719f721a2ea43c355e8a80851")
OBJ=0x800100
NODE=0xa00100
SIZE=1024
CASES=16
digest=vr.digest
words=vr.words

def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    raw={};models={};rows={};excluded=[]
    def exact(v,limit=1024):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=limit and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        if v in p.deps:assert digest(b)==p.deps[v]["body_sha256"] and sorted(a for _,a in symbols[v])==p.deps[v]["aliases"]
        return b
    def edges(v):
        es={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",raw[v])):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            assert w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(raw[v]):continue
            rec=mc.STUBS.get(t)
            assert w&0xfc000000==0x94000000 and rec and rec["kind"]=="defined_plt"
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"];raw[t]=stub
            es[4*i]=rec
        return es
    for kind,key in enumerate(GROUPS):
        g=p.groups[key];assert len(g["members"])==(60,59)[kind]
        for rr in g["members"]:
            va=rr["va"];p.new(rr);b=p.exact(rr);raw[va]=b
            root=edges(va);assert set(root)==({28,36,48,60} if not kind else {24,36,44,60})
            assert root=={e["offset"]:e["binding"] for e in rr["edges"]}
            ws=list(w for w, in struct.iter_unpack("<I",b))
            for off in root:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            try:
                if kind:
                    assert "::_M_erase(" in rr["name"] and root[36]["target_va"]==va
                    assert current[root[24]["target_va"]]["semantic_model"]=="NodeLinksModel::right_node"
                    assert current[root[44]["target_va"]]["semantic_model"]=="NodeLinksModel::left_node"
                    dv=root[60]["target_va"];assert dv in models and models[dv]["kind"]==0
                    inner=models[dv]
                    calls=[(va,o,e) for o,e in root.items()]+inner["local_calls"]
                    closure={dv,*inner["closure"]}
                    for o in (24,44):
                        v=root[o]["target_va"];exact(v);assert not edges(v)
                        closure.add(v)
                    models[va]=dict(inner,kind=1,closure=sorted(closure),local_calls=calls)
                    rows[va]=rr
                    continue
                assert "::_M_destroy_node(" in rr["name"]
                av=root[28]["target_va"];ab=exact(av);ae=edges(av);assert len(ab)==64 and set(ae)=={24,36}
                assert "get_allocator" in current[av]["name"] and current[ae[24]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
                vv=root[36]["target_va"];vb=exact(vv);ve=edges(vv);assert len(vb)==36 and set(ve)=={20}
                assert asm(vb,vv)[4]==("add","x0, x0, #0x20") and current[ve[20]["target_va"]]["semantic_model"]=="NonOwningHelperModel::address_of"
                tv=root[48]["target_va"];tb=exact(tv);te=edges(tv)
                assert ">::destroy(" in current[tv]["name"]
                boundary=[]
                if len(tb)==20:
                    assert not te and asm(tb,tv)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("str","x1, [sp]"),("add","sp, sp, #0x10"),("ret","")]
                else:
                    assert len(tb)==32 and set(te)=={20}
                    tr=te[20];dt=tr["target_va"];db=exact(dt)
                    assert any(a.endswith("D1Ev") for _,a in symbols[dt]) and "::~" in current[dt]["name"]
                    boundary.append(dict(kind=0,owner=tv,off=20,rec=tr,size=len(db),sha256=digest(db)))
                pv=root[60]["target_va"];pb=exact(pv);pe=edges(pv)
                assert len(pb)==44 and set(pe)=={20,32} and "::_M_put_node(" in current[pv]["name"]
                assert current[pe[20]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
                assert asm(pb,pv)[7]==("mov","x2, #1")
                fr=pe[32];fv=fr["target_va"];fb=exact(fv)
                assert "__alloc_traits<" in current[fv]["name"] and ">::deallocate(" in current[fv]["name"]
                boundary.append(dict(kind=1,owner=pv,off=32,rec=fr,size=len(fb),sha256=digest(fb)))
                targets={e["rec"]["target_va"] for e in boundary}
                calls=[];closure=set();visiting=set()
                def visit(v,depth):
                    if v in targets:return
                    if v in closure:return
                    assert depth<=8 and v!=va and v not in visiting
                    n=current[v];assert n["defined_symbol"]=="1" and (n["machine_lift"] or n["semantic_model"])
                    visiting.add(v);exact(v)
                    for o,e in edges(v).items():calls.append((v,o,e));visit(e["target_va"],depth+1)
                    visiting.remove(v);closure.add(v)
                for o,e in root.items():calls.append((va,o,e));visit(e["target_va"],0)
                assert all((e["owner"],e["off"],e["rec"]) in calls for e in boundary)
                models[va]=dict(kind=0,destroy_node=va,trait=tv,put_node=pv,boundaries=boundary,closure=sorted(closure),local_calls=calls)
                rows[va]=rr
            except (AssertionError,ValueError,KeyError) as e:
                excluded.append(dict(va=va,name=rr["name"],body_sha256=digest(b),reason="unproved_exact_helper_contract",diagnostic=traceback.format_exc()))
    assert len(models)+len(excluded)==119
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;kind=d["kind"]
    # Fixed finite acyclic subtree shapes. The erase routine does not use
    # keys, colors, or header invariants; no rebalancing is being claimed.
    shapes=[[],[(0,0)],[(2,0),(0,0)],[(0,2),(0,0)],[(2,3),(0,0),(0,0)],[(2,3),(4,5),(6,7),(0,0),(0,0),(0,0),(0,0)],[(2,3),(0,4),(0,0),(0,0)],[(2,3),(4,0),(0,5),(0,0),(0,0)]]
    shape=shapes[mode] if kind else [(0,0)]
    addresses=[0]+[NODE+0x800*i for i in range(len(shape))]
    links={addresses[i+1]:(addresses[l],addresses[r]) for i,(l,r) in enumerate(shape)}
    root=addresses[1] if shape else 0
    obj=bytes((seed*19+i*7)&255 for i in range(64))
    regions={OBJ:obj};parents={}
    for v,(l,r) in links.items():
        for q in (l,r):
            if q:parents[q]=v
    for v,(l,r) in links.items():
        bb=bytearray((seed*13+i*11+v//0x800)&255 for i in range(SIZE))
        for o,x in ((8,parents.get(v,OBJ+8)),(16,l),(24,r)):bb[o:o+8]=x.to_bytes(8,"little")
        regions[v]=bytes(bb)
    order=[]
    def walk(v):
        if not v:return
        l,r=links[v];walk(r);order.append(v);walk(l)
    walk(root)
    if not kind:assert order==[root]
    rd=set().union(*(span(p+16,16) for p in links)) if kind else set()
    target_map={x["rec"]["target_va"]:x for x in d["boundaries"]}
    destroy=next((x for x in d["boundaries"] if x["kind"]==0),None)
    dealloc=next(x for x in d["boundaries"] if x["kind"]==1)
    events=[]
    for p in order:
        if destroy:events.append([0,bias+destroy["rec"]["target_va"],p+32,0,0])
        events.append([1,bias+dealloc["rec"]["target_va"],OBJ,p,1])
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
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],root)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();freed=set();resume=[None];last=[None]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if s&freed:return fail(("access_after_synthetic_deallocation",at,n))
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        else:return fail(("unexpected_original_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or (pc not in code and pc not in target_map):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                dest=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=dest or (w&0x80000000 and edges.get(prev)!=dest):return fail(("direct_branch",prev,pc))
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
            ev=events[len(actual)];e=target_map[pc];a=e["rec"];k=e["kind"]
            args=[uc.reg_read(regs[i]) for i in range(3 if k else 1)]
            if ev!=[k,at,*args,*([0,0] if not k else [])]:return fail(("boundary_args",pc,args,ev))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+e["owner"]+e["off"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            if k:
                if span(args[1],SIZE)&freed:return fail(("duplicate_deallocation",args[1]))
                freed.update(span(args[1],SIZE))
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==d["destroy_node"]:
            count=sum(x[0]==1 for x in actual)
            if count>=len(order) or [uc.reg_read(regs[i]) for i in range(2)]!=[OBJ,order[count]]:return fail(("destruction_order",pc))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(at,STOP,count=16384)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and retlinks==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert reads==rd and freed==set().union(*(span(p,SIZE) for p in order))
    assert all(bytes(u.mem_read(p,len(b)))==b and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(d["destroy_node"])==trace.count(d["trait"])==trace.count(d["put_node"])==len(order)
    vals=[va,seed,kind,root,bias+destroy["rec"]["target_va"] if destroy else 0,bias+dealloc["rec"]["target_va"],len(links),*[x for v,(l,r) in links.items() for x in (v,l,r)]]
    out=[len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),slot_reads=sorted(slot_reads),events=actual,order=order,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,vr.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-erase-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-erase-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeEraseBulkModel::"+("DestroyNode","EraseSubtree")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=vr.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"tree-erase-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),kinds=dict(collections.Counter(m["descriptor"]["kind"] for m in models)))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
