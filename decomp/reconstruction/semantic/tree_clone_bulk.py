#!/usr/bin/env python3
"""Tree node clone: actual source-value pointer and verified node creation,
color copy and child reset. Successful typed synthetic allocation and
explicit nontrivial snapshot boundary; no actual ownership or unwind."""
import argparse,hashlib,json,pathlib,struct,traceback
import tree_create_bulk as cr
import vector_range_erase as vr
import job_destructor_forwarding as jd
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from tree_create_bulk import *
GROUP="cd1e400034032bf0e8eef6ac066f6aca9cbb49967f15ecd3d7d372508c3f2d21"
CREATE_SHA="a6b6ec5a7e9327e9ac1f7d9c569cb1f28e0e05743e1d684bd290ae488dd7113c"
def derive(data,rank,current,prior,old):
    cd,rs,raw,ex=cr.derive(data,rank,old)
    assert len(cd)==105 and not ex and prior["elf_sha256"]==lift.SHA and not prior["rejected"] and not prior["structural_rejections"]
    assert {m["va"] for m in prior["models"]}==set(cd)
    for m in prior["models"]:
        v=m["va"];assert json.loads(json.dumps(cd[v]))==m["descriptor"] and digest(raw[v])==m["body_sha256"] and words(raw[v])==m["words"]
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    models={};rows={};excluded=[]
    def stub(r,off):
        rec=p.binding(r,raw[r["va"]],off);at=rec["branch_va"];raw[at]=image.file_bytes(at,16);assert words(raw[at])==rec["words"];return rec
    g=p.groups[GROUP];assert len(g["members"])==25
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert len(b)==84 and "::_M_clone_node(" in rr["name"] and {e["offset"] for e in rr["edges"]}=={20,32}
        rec,create=stub(rr,20),stub(rr,32);vv,cv=rec["target_va"],create["target_va"]
        assert cv in cd and cd[cv]["kind"]==0 and current[cv]["semantic_model"]=="TreeCreateBulkModel::CreateNode"
        inner=cd[cv];assert rec["symbol"].endswith("9_M_valptrEv")
        r=p.deps[vv];vb=p.exact(r);raw[vv]=vb;assert len(vb)==36 and asm(vb,vv)[4]==("add","x0, x0, #0x20")
        addr=stub(r,20);a=addr["target_va"]
        sz,={n for n,_ in symbols[a]};assert 4<=sz<=64 and sz%4==a%4==0 and text[3]<=a<a+sz<=text[3]+text[5] and a+sz<=mc.NEXT_START.get(a,a+sz)
        ab=image.file_bytes(a,sz);raw[a]=ab
        assert addr["symbol"] in [s for _,s in symbols[a]] and "__addressof" in addr["symbol"]
        if a in p.deps:assert ab==p.exact(p.deps[a]) and not p.deps[a]["edges"]
        assert all(w&0x7c000000!=0x14000000 and w&0xfffffc1f not in (0xd61f0000,0xd63f0000) for w, in struct.iter_unpack("<I",ab))
        assert current[a]["semantic_model"]=="NonOwningHelperModel::address_of" or current[a]["machine_lift"]
        assert current[vv]["semantic_model"] or current[vv]["machine_lift"]
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in (20,32):ws[o//4]&=0xfc000000
        assert digest(struct.pack("<21I",*ws))==GROUP
        models[v]=dict(inner,create=cv,valptr=vv,closure=sorted({cv,vv,a,*inner["closure"]}),local_calls=[(v,20,rec),(v,32,create),(vv,20,addr),*inner["local_calls"]])
        rows[v]=rr
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];size=d["size"]
    node=NODE+0x1000*(seed//2);dest=node+32
    obj=bytes((seed*19+i*7)&255 for i in range(64))
    initial=bytes((seed*11+i*17)&255 for i in range(64+size))
    src=bytes((seed*13+i*23)&255 for i in range(size))
    want=bytearray(initial);want[32:32+size]=src
    source_head=bytearray((seed*29+i*13)&255 for i in range(32))
    color=(seed//2)&1;source_head[:4]=color.to_bytes(4,"little")
    want[:4]=source_head[:4];want[16:32]=bytes(16)
    regions={OBJ:obj,node:initial,SRC-32:bytes(source_head)+src}
    rd=span(SRC-32,4)|(span(SRC,size) if d["trivial"] else set())
    wr=span(node,4)|span(node+16,16)|(span(dest,size) if d["trivial"] else set())
    target_map={x["rec"]["target_va"]:x for x in (d["allocation"],d["copy"]) if x}
    events=[]
    if not kind:events.append([0,bias+d["allocation"]["rec"]["target_va"],OBJ,1,node])
    if d["copy"]:events.append([1,bias+d["copy"]["rec"]["target_va"],dest,SRC,size])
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
    args=[OBJ,SRC-32]
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None];create_sp=[None]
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
            if ev!=[k,at,*args,size if k else node]:return fail(("boundary_args",pc,args,ev))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+e["owner"]+e["off"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            if k:
                # Explicit synthetic snapshot. These are not original
                # instruction reads/writes or actual C++ copy semantics.
                assert bytes(uc.mem_read(SRC,size))==src
                uc.mem_write(dest,src)
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            if not k:uc.reg_write(regs[0],node)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==d["create"]:
            assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,SRC]
            create_sp[0]=uc.reg_read(ac.UC_ARM64_REG_SP)
        if pc==d["valptr"]:assert uc.reg_read(regs[0])==SRC-32
        if pc==d["construct"]:
            if [uc.reg_read(regs[i]) for i in (1,2)]!=[dest,SRC]:return fail(("construct_arguments",pc))
            if uc.reg_read(regs[0])!=(create_sp[0]-16):return fail(("allocator_receiver",pc))
        if pc==PLACEMENT and [uc.reg_read(regs[i]) for i in range(2)]!=[size,dest]:return fail(("placement_arguments",pc))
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
    assert reads==rd and writes==wr
    assert bytes(u.mem_read(node,len(initial)))==want and bytes(u.mem_read(OBJ,len(obj)))==obj and bytes(u.mem_read(SRC-32,size+32))==regions[SRC-32]
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(d["construct"])==trace.count(PLACEMENT)==trace.count(d["create"])==trace.count(d["valptr"])==1
    if not kind:assert u.reg_read(regs[0])==node
    vals=[va,seed,kind,size,node,bias+d["allocation"]["rec"]["target_va"] if not kind else 0,bias+d["copy"]["rec"]["target_va"] if d["copy"] else 0,color,*initial,*src]
    out=[node if not kind else 0,*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)


def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    prior=tc.af.load_json(a.create/"tree-create-bulk-evidence.json",CREATE_SHA)
    ds,rows,raw,excluded=derive(data,rank,jd.latest(a.catalog),prior,vr.latest(a.old));a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-clone-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-clone-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeCloneBulkModel::Clone",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=jd.CATALOG,inspection_artifact=tc.af.INSPECTION,create_artifact=16668967391,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"tree-clone-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==25 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","create","old","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
