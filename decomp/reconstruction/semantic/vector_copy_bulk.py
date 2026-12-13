#!/usr/bin/env python3
"""Vector copy construction and storage/implementation constructors.
Original size, allocator selection, iterator wrappers, base/impl/storage
constructor bodies execute. Exact typed _M_allocate success/null-zero
boundary and uninitialized-copy snapshot boundary, no actual nontrivial
copy, allocator, ownership, or unwind semantics."""
import argparse,hashlib,json,pathlib,struct,traceback
import job_destructor_forwarding as jd
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from vector_capacity_families import stride_of,asm
from tree_create_bulk import *
GROUP="f3e12475bb104ae116f1eac44d929af4b84e1ee28da165a09e1685e402747d95"
SOURCE=0x900100
def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    models={};rows={};raw={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        if v in p.deps:assert digest(b)==p.deps[v]["body_sha256"] and sorted(a for _,a in symbols[v])==p.deps[v]["aliases"]
        return b
    def edges(v):
        b=raw[v];out={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=v+i*4+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(b):continue
            rec=mc.STUBS.get(t);assert w&0xfc000000==0x94000000 and rec and rec["kind"]=="defined_plt"
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"];raw[t]=stub;out[i*4]=rec
        return out
    def descrow(v):
        return dict(va=v,name=current[v]["name"],size=len(raw[v]),body_sha256=digest(raw[v]),aliases=sorted(a for _,a in symbols[v]))
    def add(v,d,r):
        if current[v]["machine_lift"] or current[v]["semantic_model"]:return
        p.new(r)
        if v in models:assert models[v]==d
        else:models[v]=d;rows[v]=r
    g=p.groups[GROUP];assert len(g["members"])==53
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        es=edges(v);assert len(b)==180 and set(es)=={32,44,48,64,72,84,104,124,152,160} and es=={e["offset"]:e["binding"] for e in rr["edges"]}
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<45I",*ws))==GROUP
        try:
            sz=es[32]["target_va"];stride=stride_of(exact(sz),sz);assert 1<=stride<=1024
            assert current[sz]["semantic_model"]==f"VectorSpanModel::size (stride={stride})"
            bv=es[64]["target_va"];bb=exact(bv);be=edges(bv)
            bo=(28,40) if len(bb)==52 else (32,44)
            assert len(bb) in (52,84) and set(be)==(set(bo) if len(bb)==52 else {32,44,60,68})
            iv=be[bo[0]]["target_va"];sv=be[bo[1]]["target_va"]
            assert "::_Vector_impl::_Vector_impl(" in current[iv]["name"] and "::_M_create_storage(" in current[sv]["name"]
            ib=exact(iv);ie=edges(iv);sb=exact(sv);se=edges(sv)
            ao,=se;ar=se[ao];at=ar["target_va"];ab=exact(at);assert "::_M_allocate(" in current[at]["name"]
            allocation=dict(owner=sv,off=ao,rec=ar,target_sha256=digest(ab),target_size=len(ab))
            cp=es[124];ct=cp["target_va"];cb=exact(ct);assert "__uninitialized_copy_a" in cp["symbol"]
            copy=dict(owner=v,off=124,rec=cp,target_sha256=digest(cb),target_size=len(cb))
            def traverse(t,allowed,depth=0):
                assert depth<=5
                q=exact(t);es=edges(t)
                seen={t};calls=[]
                for off,rec in es.items():
                    target=rec["target_va"];assert allowed(rec,current[target]["name"]), (hex(t),off,rec["symbol"])
                    ss,cc=traverse(target,allowed,depth+1);assert t not in ss
                    seen|=ss;calls.append((t,off,rec));calls.extend(cc)
                return seen,calls
            impls,ic=traverse(iv,lambda rec,name:"Allocator" in name or "allocator" in name or "new_allocator" in name)
            sc=[(sv,ao,ar)]
            bc=[(bv,o,be[o]) for o in bo]+ic+sc
            root_calls=[];roots={v,bv,sv,*impls}
            for o in (32,44,48,72,84,104):
                rec=es[o];t=rec["target_va"]
                assert current[t]["semantic_model"] or current[t]["machine_lift"]
                sub,cc=traverse(t,lambda rec,name:"__normal_iterator" in name)
                roots|=sub;root_calls.append((v,o,rec));root_calls.extend(cc)
            root_calls.extend([(v,64,es[64]),(v,124,cp),*bc])
            common=dict(stride=stride,base=bv,storage=sv,impl=iv,allocate=allocation,copy=copy)
            add(v,dict(common,kind=0,closure=sorted(roots-{v}),local_calls=root_calls),rr)
            # Every new dependency credited here has its own separate entry
            # fixtures and compiled comparison, never call-graph-only credit.
            add(bv,dict(common,copy=None,kind=1,closure=sorted({sv,*impls}),local_calls=bc),descrow(bv))
            add(sv,dict(common,copy=None,kind=2,closure=[],local_calls=sc),descrow(sv))
            add(iv,dict(common,copy=None,allocate=None,kind=3,closure=sorted(impls-{iv}),local_calls=ic),descrow(iv))
        except (ValueError,KeyError,AssertionError) as e:
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),reason=str(e) or "unproved_exact_vector_contract",diagnostic=traceback.format_exc()))
    assert sum(d["kind"]==0 for d in models.values())+len(excluded)==53
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];stride=d["stride"];mode=seed//2
    count=(0,0,1,2,3,4,7,5)[mode]
    capacity=count+(mode%3)
    begin=SRC if capacity else 0
    finish=begin+count*stride
    heap=NODE+0x1000*(seed//2) if count else 0
    dest=NODE+0x1000*(seed//2)
    obj=bytes((seed*19+i*7)&255 for i in range(64))
    source=bytearray((seed*13+i*11)&255 for i in range(64))
    for o,x in ((0,begin),(8,finish),(16,begin+capacity*stride)):source[o:o+8]=x.to_bytes(8,"little")
    payload=bytes((seed*31+i*23)&255 for i in range(max(1,capacity*stride)))
    initial=bytes((seed*7+i*19)&255 for i in range(max(1,count*stride)+32))
    regions={OBJ:obj,SOURCE:bytes(source),SRC:payload,dest:initial}
    want=bytearray(obj);wd=bytearray(initial)
    # kind 0 vector copy; 1 base constructor; 2 storage; 3 impl.
    for o,x in ((0,heap if kind!=3 else 0),(8,heap+count*stride if kind==0 else heap if kind!=3 else 0),(16,heap+count*stride if kind!=3 else 0)):
        want[o:o+8]=x.to_bytes(8,"little")
    if kind==0:wd[:count*stride]=payload[:count*stride]
    rd=span(SOURCE,16) if kind==0 else set()
    allowed_rd=rd|span(OBJ,24)
    wr=span(OBJ,24)
    target_map={}
    events=[]
    if kind!=3:
        a=d["allocate"];target_map[a["rec"]["target_va"]]=a
        events.append([0,bias+a["rec"]["target_va"],OBJ,count,0,0,heap])
    if kind==0:
        c=d["copy"];target_map[c["rec"]["target_va"]]=c
        events.append([1,bias+c["rec"]["target_va"],begin,finish,heap,OBJ,heap+count*stride])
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
    args=([OBJ,SOURCE] if kind in (0,3) else [OBJ,count,SOURCE] if kind==1 else [OBJ,count])
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif s<=(wr if k==UC_MEM_WRITE else allowed_rd):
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
            ev=events[len(actual)];e=target_map[pc];a=e["rec"];k=int(kind==0 and e is d["copy"])
            args=[uc.reg_read(regs[i]) for i in range(4 if k else 2)]
            if ev[:6]!=[k,at,*args,*([0,0] if not k else [])]:return fail(("boundary_args",pc,args,ev))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+e["owner"]+e["off"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            if k:
                # Explicit synthetic snapshot. These are not original
                # instruction reads/writes or actual C++ copy semantics.
                if count:
                    assert bytes(uc.mem_read(SRC,count*stride))==payload[:count*stride]
                    uc.mem_write(dest,payload[:count*stride])
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            uc.reg_write(regs[0],ev[-1])
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==d["base"]:assert [uc.reg_read(regs[i]) for i in range(3)]==[OBJ,count,SOURCE]
        if pc==d["storage"]:assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,count]
        if pc==d["impl"]:assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,SOURCE]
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
    assert rd<=reads<=allowed_rd and writes==wr
    assert bytes(u.mem_read(OBJ,len(obj)))==want and bytes(u.mem_read(dest,len(initial)))==wd
    assert bytes(u.mem_read(SOURCE,64))==source and bytes(u.mem_read(SRC,len(payload)))==payload
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    if kind in (0,1):assert trace.count(d["base"])==1
    if kind in (0,1,2):assert trace.count(d["storage"])==1
    if kind in (0,1,3):assert trace.count(d["impl"])==1
    vals=[va,seed,kind,stride,count,capacity,begin,dest,bias+d["allocate"]["rec"]["target_va"] if kind!=3 else 0,bias+d["copy"]["rec"]["target_va"] if kind==0 else 0,*obj,*source,*payload,*initial]
    out=[*want,*wd,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,jd.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-copy-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-vector-copy-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="VectorCopyBulkModel::"+("Copy","Base","Storage","Impl")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=jd.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"vector-copy-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),kinds=dict(collections.Counter(m["descriptor"]["kind"] for m in models)))))
    assert models and len(models)==len(ds) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
