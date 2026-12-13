#!/usr/bin/env python3
"""Original tree node creation and shared allocator construct adapters.
Successful synthetic allocation at exact typed allocator-traits target;
original allocator references, placement new, value pointer and trivial
byte copies execute. Nontrivial copy constructor is an explicit exact-target
snapshot boundary, not a reconstruction of actual nontrivial construction.
No allocation failure, unwind, actual allocation or object-lifetime claim.
"""
import argparse,collections,hashlib,json,pathlib,struct,traceback
import vector_range_erase as vr
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from vector_capacity_families import asm
from vector_range_erase import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span
GROUP="74eb0ed6fcbe58a46325ac2f1235731fc1b1c28ca5d76b1dcf98286208133841"
PLACEMENT=0x1226700
PLACEMENT_SHA="12fc0f644bd5f1e0da09edfa4da9f31ec3b3e0b0a508fee115c0399929e91a7b"
OBJ=0x800100
NODE=0xa00100
SRC=0xc00100
CASES=16
digest=vr.digest
words=vr.words

def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    raw={};models={};rows={};excluded=[];constructs={}
    def exact(v,limit=65536):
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
    pb=exact(PLACEMENT);assert len(pb)==24 and digest(pb)==PLACEMENT_SHA and not edges(PLACEMENT) and current[PLACEMENT]["machine_lift"]=="generated"
    def construct(v):
        if v in constructs:return constructs[v]
        b=exact(v);es=edges(v);code=asm(b,v)
        assert ">::construct(" in current[v]["name"]
        trivial=len(b)!=116
        if trivial:
            assert len(b) in (60,64,76) and set(es)=={28};po=28;so=24
            assert current[v]["machine_lift"]
        else:
            assert set(es)=={40,64,88,96} and es[88]["symbol"]=="_ZdlPvS_" and es[96]["symbol"]=="_Unwind_Resume";po=40;so=32
        assert es[po]["target_va"]==PLACEMENT and es[po]["symbol"]=="_ZnwmPv"
        assert code[so//4][0]=="mov" and code[so//4][1].startswith("x0, #")
        size=int(code[so//4][1].split("#")[1],0);assert 1<=size<=1024
        calls=[(v,po,es[po])];copy=None
        if not trivial:
            rec=es[64];cv=rec["target_va"];cb=exact(cv)
            assert any("C1ERK" in a for _,a in symbols[cv]) and "C1ERK" in rec["symbol"]
            copy=dict(owner=v,off=64,rec=rec,size=len(cb),sha256=digest(cb))
            calls.append((v,64,rec))
        else:assert size in (8,16,40)
        d=dict(construct=v,size=size,trivial=trivial,placement_offset=po,copy=copy,closure=[PLACEMENT],local_calls=calls)
        constructs[v]=d
        return d
    g=p.groups[GROUP];assert len(g["members"])==59
    for rr in g["members"]:
        va=rr["va"];p.new(rr);b=p.exact(rr);raw[va]=b
        root=edges(va);assert set(root)=={24,44,52,68,84,92,96,108,112}
        assert root=={e["offset"]:e["binding"] for e in rr["edges"]}
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for off in root:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==GROUP
        try:
            assert "::_M_create_node(" in rr["name"]
            assert [root[o]["symbol"] for o in (84,92,96,112)]==["__cxa_end_catch","_Unwind_Resume","__cxa_begin_catch","__cxa_rethrow"]
            gv=root[24]["target_va"];gb=exact(gv);ge=edges(gv)
            assert len(gb)==40 and set(ge)=={16,24} and asm(gb,gv)[5]==("mov","x1, #1") and "::_M_get_node(" in current[gv]["name"]
            assert current[ge[16]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
            ar=ge[24];at=ar["target_va"];ab=exact(at)
            assert "__alloc_traits<" in current[at]["name"] and ">::allocate(" in current[at]["name"]
            allocation=dict(owner=gv,off=24,rec=ar,size=len(ab),sha256=digest(ab))
            av=root[44]["target_va"];ab=exact(av);ae=edges(av);assert len(ab)==64 and set(ae)=={24,36}
            assert current[ae[24]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
            vv=root[52]["target_va"];vb=exact(vv);ve=edges(vv)
            assert len(vb)==36 and set(ve)=={20} and asm(vb,vv)[4]==("add","x0, x0, #0x20")
            assert current[ve[20]["target_va"]]["semantic_model"]=="NonOwningHelperModel::address_of"
            cv=root[68]["target_va"];inner=construct(cv)
            calls=[];closure=set();visiting=set()
            def visit(v,depth):
                if v==at:return
                if v in closure:return
                assert depth<=8 and v!=va and v not in visiting
                if v==cv:
                    closure.update([cv,*inner["closure"]]);calls.extend(inner["local_calls"]);return
                n=current[v];assert n["defined_symbol"]=="1" and (n["machine_lift"] or n["semantic_model"])
                visiting.add(v);exact(v)
                for off,rec in edges(v).items():calls.append((v,off,rec));visit(rec["target_va"],depth+1)
                visiting.remove(v);closure.add(v)
            for off in (24,44,52,68):
                rec=root[off];calls.append((va,off,rec));visit(rec["target_va"],0)
            assert (gv,24,ar) in calls
            models[va]=dict(inner,kind=0,allocation=allocation,closure=sorted(closure),local_calls=calls)
            rows[va]=rr
        except (AssertionError,ValueError,KeyError) as e:
            excluded.append(dict(va=va,name=rr["name"],body_sha256=digest(b),reason="unproved_exact_construction_contract",diagnostic=traceback.format_exc()))
    # Standalone roots receive separate cases, never credit merely because
    # a helper appeared in a caller's trace.
    for v,d in sorted(constructs.items()):
        n=current[v]
        if n["machine_lift"] or n["semantic_model"]:continue
        r=p.deps[v];p.new(r)
        assert not d["trivial"] and v not in models
        models[v]=dict(d,kind=1,allocation=None);rows[v]=r
    assert len([d for d in models.values() if not d["kind"]])+len(excluded)==59
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];size=d["size"]
    node=NODE+0x1000*(seed//2);dest=node+32
    obj=bytes((seed*19+i*7)&255 for i in range(64))
    initial=bytes((seed*11+i*17)&255 for i in range(64+size))
    src=bytes((seed*13+i*23)&255 for i in range(size))
    want=bytearray(initial);want[32:32+size]=src
    regions={OBJ:obj,node:initial,SRC:src}
    rd=span(SRC,size) if d["trivial"] else set();wr=span(dest,size) if d["trivial"] else set()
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
    args=[OBJ,dest,SRC] if kind else [OBJ,SRC]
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
        if pc==d["construct"]:
            if [uc.reg_read(regs[i]) for i in (1,2)]!=[dest,SRC]:return fail(("construct_arguments",pc))
            if uc.reg_read(regs[0])!=(OBJ if kind else SP-16):return fail(("allocator_receiver",pc))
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
    assert bytes(u.mem_read(node,len(initial)))==want and bytes(u.mem_read(OBJ,len(obj)))==obj and bytes(u.mem_read(SRC,size))==src
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(d["construct"])==trace.count(PLACEMENT)==1
    if not kind:assert u.reg_read(regs[0])==node
    vals=[va,seed,kind,size,node,bias+d["allocation"]["rec"]["target_va"] if not kind else 0,bias+d["copy"]["rec"]["target_va"] if d["copy"] else 0,*initial,*src]
    out=[node if not kind else 0,*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,vr.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-create-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-create-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeCreateBulkModel::"+("CreateNode","ConstructAdapter")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=vr.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"tree-create-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),kinds=dict(collections.Counter(m["descriptor"]["kind"] for m in models)))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
