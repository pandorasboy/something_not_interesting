#!/usr/bin/env python3
"""Iterator destruction and vector erase-at-end normal-return contracts.
Run original exact iterator, size, allocator reference, range loop and PLT
closure; stop at the exact allocator-traits destroy target with explicit
nonmutating normal return. No element lifetime, allocator or unwind claim.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,struct,traceback
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc
from iterator_copy_bulk import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,lift
from vector_capacity_families import asm
CATALOG=16667981941
SUMMARY_SHA="5de77f5bca6fb8574daeff98589f527543dcdbe058ab3768f358d0cda4dbbce9"
INVENTORY_SHA="436e5a3f01ee2629936acd9c29f2eb7ac4f5f038f4985163b5a660078586b94c"
GROUPS=("57014e0cea096427dbf8657bbd567cae742ddb95db514c7a4d5dc488e156c4ad","0a3a2cfcc51e8bc5cc539e322e1a0dd79431676fe04bd820174550d5899733ac")
OBJ=0x800100
BUF=0x900100
CASES=16
def digest(b):return hashlib.sha256(b).hexdigest()
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def latest(path):
    s=tc.af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==28198
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    raw={};models={};rows={};excluded=[]
    def exact(v):
        sizes={n for n,_ in symbols[v]};assert len(sizes)==1
        size,=sizes
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        if v in p.deps:assert digest(b)==p.deps[v]["body_sha256"] and sorted(a for _,a in symbols[v])==p.deps[v]["aliases"]
        return b
    def edges(v):
        b=raw[v];es={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            assert w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(b):continue
            rec=mc.STUBS.get(t)
            assert w&0xfc000000==0x94000000 and rec and rec["kind"]=="defined_plt"
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"];raw[t]=stub
            es[4*i]=rec
        return es
    for kind,key in enumerate(GROUPS):
        g=p.groups[key];assert len(g["members"])==(45,34)[kind]
        for rr in g["members"]:
            va=rr["va"];p.new(rr);b=p.exact(rr);raw[va]=b
            root=edges(va);assert set(root)==({28,32,44,52,64} if not kind else {24,44,60})
            assert root=={e["offset"]:e["binding"] for e in rr["edges"]}
            ws=list(w for w, in struct.iter_unpack("<I",b))
            for off in root:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            try:
                if not kind:
                    assert "void std::_Destroy<__gnu_cxx::__normal_iterator<" in rr["name"]
                    loop=va;loop_edges=root;off=44
                    advance=root[52]["target_va"];ab=exact(advance)
                    op=[s for m,s in asm(ab,advance) if m=="add" and s.startswith("x1, x0, #")]
                    assert len(op)==1;stride=int(op[0].split("#")[1],0)
                    assert current[advance]["semantic_model"]==f"PointerIteratorModel::advance (stride={stride})"
                    assert current[root[28]["target_va"]]["semantic_model"]=="PointerIteratorModel::dereference_address"
                    assert current[root[32]["target_va"]]["semantic_model"]=="NonOwningHelperModel::address_of"
                else:
                    assert "::_M_erase_at_end(" in rr["name"]
                    sv=root[24]["target_va"];m=re.fullmatch(r"VectorSpanModel::size \(stride=(\d+)\)",current[sv]["semantic_model"]);assert m
                    stride=int(m[1]);loop=root[60]["target_va"];lb=exact(loop)
                    assert current[loop]["semantic_model"]=="VectorElementDestructionFamiliesModel::DestroyRange"
                    assert current[root[44]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
                    loop_edges=edges(loop);assert len(lb)==80 and set(loop_edges)=={28,40};off=40
                    assert asm(lb,loop)[12]==("add",f"x0, x0, #{hex(stride) if stride>=10 else stride}") or (asm(lb,loop)[12][0]=="add" and int(asm(lb,loop)[12][1].split("#")[1],0)==stride)
                assert 1<=stride<=4096
                rec=loop_edges[off];target=rec["target_va"];tb=exact(target)
                assert "__alloc_traits<" in current[target]["name"] and ">::destroy(" in current[target]["name"]
                closure=set();calls=[];visiting=set()
                def visit(v,depth):
                    if v==target:return
                    if v in closure:return
                    assert depth<=8 and v!=va and v not in visiting
                    n=current[v];assert n["defined_symbol"]=="1" and (n["machine_lift"] or n["semantic_model"])
                    visiting.add(v);exact(v)
                    for o,e in edges(v).items():
                        calls.append((v,o,e));visit(e["target_va"],depth+1)
                    visiting.remove(v);closure.add(v)
                for o,e in root.items():
                    calls.append((va,o,e));visit(e["target_va"],0)
                assert (loop,off,rec) in calls and target not in closure
                models[va]=dict(kind=kind,stride=stride,loop=loop,trait=rec,trait_offset=off,trait_sha256=digest(tb),trait_size=len(tb),closure=sorted(closure),local_calls=calls)
                rows[va]=rr
            except (AssertionError,ValueError,KeyError) as e:
                excluded.append(dict(va=va,name=rr["name"],body_sha256=digest(b),reason="unproved_exact_helper_contract",diagnostic=traceback.format_exc()))
    assert len(models)+len(excluded)==79
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;kind=d["kind"];stride=d["stride"]
    cap=(0,1,1,3,4,4,6,6)[mode];used=(0,0,1,2,4,4,5,6)[mode];keep=(0,0,1,0,2,4,1,5)[mode]
    start=BUF if cap else 0;end=start+used*stride;first=start+keep*stride
    obj=bytearray((seed*19+i*7)&255 for i in range(32))
    for off,value in ((0,start),(8,end),(16,start+cap*stride)):obj[off:off+8]=value.to_bytes(8,"little")
    want=bytearray(obj)
    if kind:want[8:16]=first.to_bytes(8,"little")
    payload=bytes((seed*11+i*17)&255 for i in range(max(32,cap*stride)))
    regions={OBJ:bytes(obj),BUF:payload};rd=span(OBJ,16) if kind else set();wr=span(OBJ+8,8) if kind else set()
    a=d["trait"];target=a["target_va"]
    events=[[bias+target,OBJ,p] for p in range(first,end,stride)]
    args=[OBJ,first] if kind else [first,end,OBJ]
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
    assert target not in code
    mem(bias+target,raw[target][:4])
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];links=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None]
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
        if nbytes!=4 or (pc not in code and pc!=target):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                dest=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=dest or (w&0x80000000 and edges.get(prev)!=dest):return fail(("direct_branch",prev,pc))
                if w&0x80000000:links.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not links or at!=links.pop():return fail(("bad_return",prev,pc))
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_branch",prev,pc))
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        if pc==target:
            if len(actual)>=len(events):return fail(("extra_boundary",pc))
            ev=events[len(actual)]
            if [at,uc.reg_read(regs[0]),uc.reg_read(regs[1])]!=ev:return fail(("boundary_args",pc))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not links or uc.reg_read(regs[30])!=links[-1] or links[-1]!=bias+d["loop"]+d["trait_offset"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            resume[0]=links.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==d["loop"] and [uc.reg_read(regs[i]) for i in range(3)]!=[first,end,OBJ]:return fail(("loop_arguments",pc))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(at,STOP,count=8192)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and links==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert reads==rd and writes==wr and bytes(u.mem_read(OBJ,32))==want and bytes(u.mem_read(BUF,len(payload)))==payload
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(va)==1 and trace.count(d["loop"])==1
    vals=[va,seed,kind,stride,first,end,bias+target,*obj]
    out=[*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-range-erase-fixtures.txt").open("w") as f:
        f.write("gt403-vector-range-erase-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="VectorRangeEraseModel::"+("DestroyIterators","EraseAtEnd")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"vector-range-erase-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),kinds=dict(collections.Counter(m["descriptor"]["kind"] for m in models)))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
