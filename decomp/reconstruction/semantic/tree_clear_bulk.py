#!/usr/bin/env python3
"""Tree clear: original recursive erasure and exact header reset, reusing
pinned node destructor/deallocation boundaries. No actual object lifetime."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import tree_erase_bulk as te
import vector_range_erase as vr
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from tree_erase_bulk import *
CATALOG=16669773632
SUMMARY_SHA="149bf64683bd27b2a719e6ab844d244d7530448dc852ede3229f530471ed4c3b"
INVENTORY_SHA="54fa47e00a215c45c9d471db74f2921e58a3883638e9c705e16517d647342f08"
ERASE_SHA="b6d501855e6cf759aa0fb3f830259189c488f85623511f03ea3635285082cbe4"
GROUP="bee1ceeb05406f6ff6a4eedcaf47953a36af27e45ab5bd72d7241838c6bb786e"
def latest(path):
    s=tc.af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==28631
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,current,prior,old):
    ds,rs,raw,ex=te.derive(data,rank,old)
    assert prior["elf_sha256"]==lift.SHA and not prior["rejected"] and not prior["structural_rejections"] and len(ds)==119
    assert {m["va"] for m in prior["models"]}==set(ds)
    for m in prior["models"]:
        v=m["va"];assert json.loads(json.dumps(ds[v]))==m["descriptor"] and digest(raw[v])==m["body_sha256"] and m["native_cases"]==16
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    models={};rows={};excluded=[]
    g=p.groups[GROUP];assert len(g["members"])==32
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert len(b)==116 and ">::clear()" in rr["name"]
        es={e["offset"]:p.binding(rr,b,e["offset"]) for e in rr["edges"]}
        assert set(es)=={20,32,40,52,64,76,88} and es[52]==es[88]
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<29I",*ws))==GROUP
        t=es[32]["target_va"]
        if t not in ds or ds[t]["kind"]!=1:
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),target=t,reason="no_verified_recursive_erase_contract"));continue
        d=ds[t];assert current[t]["semantic_model"]=="TreeEraseBulkModel::EraseSubtree"
        closure={t,*d["closure"]};calls=list(d["local_calls"])
        for off,rec in es.items():
            at=rec["branch_va"];stub=image.file_bytes(at,16);assert words(stub)==rec["words"];raw[at]=stub
            calls.append((v,off,rec));q=rec["target_va"]
            if off==32:continue
            expected={20:"begin_node",40:"leftmost_reference",52:"end_node",64:"root_reference",76:"rightmost_reference",88:"end_node"}[off]
            assert current[q]["semantic_model"]=="TreeHeaderModel::"+expected
            qb=p.exact(p.deps[q]);assert not p.deps[q]["edges"] and len(qb)<=64
            raw[q]=qb;closure.add(q)
        models[v]=dict(d,kind=2,erase_root=t,closure=sorted(closure),local_calls=calls)
        rows[v]=rr
    assert len(models)==31 and len(excluded)==1
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;kind=d["kind"]
    # Fixed finite acyclic subtree shapes. The erase routine does not use
    # keys, colors, or header invariants; no rebalancing is being claimed.
    shapes=[[],[(0,0)],[(2,0),(0,0)],[(0,2),(0,0)],[(2,3),(0,0),(0,0)],[(2,3),(4,5),(6,7),(0,0),(0,0),(0,0),(0,0)],[(2,3),(0,4),(0,0),(0,0)],[(2,3),(4,0),(0,5),(0,0),(0,0)]]
    shape=shapes[(0,1,1,4,4,5,5,5)[mode]]
    addresses=[0]+[NODE+0x800*i for i in range(len(shape))]
    links={addresses[i+1]:(addresses[l],addresses[r]) for i,(l,r) in enumerate(shape)}
    root=addresses[1] if shape else 0
    # Restrict to valid balanced header/subtree layouts (empty, singleton,
    # 3 and 7 black nodes), with both load biases and differing payload.
    # Erase itself does not inspect colors or keys.
    obj=bytearray((seed*19+i*7)&255 for i in range(64))
    def extrema(v,side):
        if not v:return OBJ+8
        while links[v][side]:v=links[v][side]
        return v
    for o,x in ((16,root),(24,extrema(root,0)),(32,extrema(root,1)),(40,len(shape))):
        obj[o:o+8]=x.to_bytes(8,"little")
    obj[8:12]=bytes(4)
    obj=bytes(obj)
    want=bytearray(obj)
    for o,x in ((16,0),(24,OBJ+8),(32,OBJ+8),(40,0)):want[o:o+8]=x.to_bytes(8,"little")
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
    rd=span(OBJ+16,8)|set().union(*(span(p+16,16) for p in links));wr=span(OBJ+16,32)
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
    u.reg_write(regs[0],OBJ)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();freed=set();resume=[None];last=[None]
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
        elif k==UC_MEM_WRITE and s<=wr:
            if len(freed)!=len(order)*SIZE:return fail(("header_write_before_erase",at,n))
            writes.update(s)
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
    assert reads==rd and writes==wr and freed==set().union(*(span(p,SIZE) for p in order))
    assert all(bytes(u.mem_read(p,len(b)))==(want if p==OBJ else b) and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(d["destroy_node"])==trace.count(d["trait"])==trace.count(d["put_node"])==len(order)
    assert trace.count(d["erase_root"])==1+len(links)
    vals=[va,seed,kind,root,bias+destroy["rec"]["target_va"] if destroy else 0,bias+dealloc["rec"]["target_va"],len(links),*[x for v,(l,r) in links.items() for x in (v,l,r)]]
    vals.extend(obj)
    out=[*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,order=order,inputs=vals,result=out)


def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    prior=tc.af.load_json(a.erase/"tree-erase-bulk-evidence.json",ERASE_SHA)
    ds,rows,raw,excluded=derive(data,rank,latest(a.catalog),prior,vr.latest(a.old));a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-clear-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-clear-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeClearBulkModel::Clear",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=tc.af.INSPECTION,erase_artifact=16668289600,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"tree-clear-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==31 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","erase","old","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
