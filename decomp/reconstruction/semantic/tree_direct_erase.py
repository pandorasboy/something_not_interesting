#!/usr/bin/env python3
"""Optimized tree erasure with original direct recursive traversal and
operator-delete linkage. Exact synthetic free boundary; no real allocator
or proof of arbitrary C++ element lifetimes."""
import argparse,hashlib,json,pathlib,struct,traceback
import tree_clear_bulk as cl
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
import deleting_wrapper_bulk as dw
from tree_erase_bulk import *
GROUP="68413447e5d98152482b93b54cf4f739e93e6e0d9061992faddff5e333fb3974"
DELETE=dw.DELETE
FREE=dw.FREE
def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    raw={};models={};rows={};excluded=[]
    db=p.exact(p.deps[DELETE]);assert len(db)==4 and digest(db)==dw.DELETE_SHA
    w,=struct.unpack("<I",db);assert w&0xfc000000==0x14000000 and DELETE+4*lift.sign_value(w&0x3ffffff,26)==FREE
    fr=mc.STUBS[FREE];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
    raw[DELETE]=db;raw[FREE]=image.file_bytes(FREE,16);assert words(raw[FREE])==fr["words"]
    g=p.groups[GROUP];assert len(g["members"])==27
    pending=[r for r in g["members"] if not(current[r["va"]]["machine_lift"] or current[r["va"]]["semantic_model"])]
    assert len(pending)==26
    for rr in pending:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert len(b)==76 and "::_M_erase(" in rr["name"] and "std::allocator<" in rr["name"]
        es={e["offset"]:p.binding(rr,b,e["offset"]) for e in rr["edges"]}
        assert set(es)=={36,48} and es[36]["target_va"]==v and es[48]["target_va"]==DELETE and es[48]["symbol"]=="_ZdlPv"
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<19I",*ws))==GROUP
        for e in es.values():
            at=e["branch_va"];raw[at]=image.file_bytes(at,16);assert words(raw[at])==e["words"]
        models[v]=dict(closure=[],local_calls=[(v,o,e) for o,e in es.items()],free=fr,delete_sha256=digest(db));rows[v]=rr
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;kind=1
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
    endpoint=0x23000000+FREE
    events=[[bias+endpoint,p] for p in order]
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
    addbody(DELETE);addbody(FREE)
    fr=d["free"];bindings[FREE]=fr;slots[fr["slot_va"]]=endpoint
    mem(bias+fr["slot_va"],(bias+endpoint).to_bytes(8,"little"))
    mem(bias+endpoint,b"\xc0\x03\x5f\xd6")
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
        if nbytes!=4 or (pc not in code and pc!=endpoint):return fail(("unexpected_pc",pc))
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
        if pc==endpoint:
            if len(actual)>=len(events):return fail(("extra_free",pc))
            ev=events[len(actual)];a=d["free"];p=uc.reg_read(regs[0])
            if ev!=[at,p]:return fail(("free_args",pc,p,ev))
            if trace[-4:]!=list(range(FREE,FREE+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("free_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+va+52:return fail(("free_lr",pc))
            if span(p,SIZE)&freed:return fail(("duplicate_deallocation",p))
            actual.append(ev);freed.update(span(p,SIZE))
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==DELETE:
            count=len(actual)
            if count>=len(order) or uc.reg_read(regs[0])!=order[count]:return fail(("deletion_order",pc))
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
    assert trace.count(DELETE)==trace.count(FREE)==len(order)
    assert trace.count(va)==1+len(order)
    vals=[va,seed,root,bias+endpoint,len(links),*[x for v,(l,r) in links.items() for x in (v,l,r)]]
    out=[len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),slot_reads=sorted(slot_reads),events=actual,order=order,inputs=vals,result=out)


def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,cl.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-direct-erase-fixtures.txt").open("w") as f:
        f.write("gt403-tree-direct-erase-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeDirectEraseModel::Erase",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=cl.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"tree-direct-erase-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==26 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
