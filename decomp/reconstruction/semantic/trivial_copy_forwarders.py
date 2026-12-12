#!/usr/bin/env python3
"""Original trivial copy forwarders and memmove loops; exact bounded
byte transfers, including overlaps. No nontrivial object construction."""
from copy_loop_families import *
import copy_loop_families as cp
CATALOG=16623257169
INVENTORY_SHA="aa55ab44d3bce3f6a6b6a0ab14c66deca423f609edec6a19337e6cc5a1d713f9"
SUMMARY_SHA="fb206d0fe1f60910cc6cd92b8e5678e8c1837c180d515d29bae2518f0865d31d"
GROUP="59535b8fd5840a07996a26d30c44cd27d46fa648ae18e78521c52c5f0c5aec8f"
def current_catalog(path):
    s=af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==26953
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,native):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));groups={g["skeleton_sha256"]:g for g in rank["groups"]};deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    desc={};rows={};raw={};excluded=[]
    def exact(r):
        va=r["va"];size=r["size"]
        assert {n for n,_ in symbols[va]}=={size} and 4<=size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"]
        return b
    def new(r):
        n=native[r["va"]];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
    def binding(r,b,off,kind):
        e,=r["edges"];assert e["offset"]==off and e["kind"]=="call"
        rec=e["binding"];assert rec and rec["kind"]==kind and rec==stubs[e["target"]]
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and r["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        raw[rec["branch_va"]]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);return rec
    g=groups[GROUP];assert len(g["members"])==49
    for r in g["members"]:
        new(r);va=r["va"];b=exact(r);assert len(b)==56 and not r["candidate_relocated_adrp_ldr_references"]
        ws=list(struct.unpack("<14I",b));ws[10]&=0xfc000000;assert digest(struct.pack("<14I",*ws))==GROUP
        w=binding(r,b,40,"defined_plt");loop=deps[w["target_va"]];lv=loop["va"];lb=exact(loop)
        if len(loop["edges"])!=1 or not loop["edges"][0]["binding"] or loop["edges"][0]["binding"]["symbol"]!="memmove":
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),loop=lv,loop_sha256=digest(lb),reason="not_direct_trivial_memmove_loop"));continue
        assert not loop["candidate_relocated_adrp_ldr_references"]
        assert "__copy_move<false, true," in loop["name"] or "__copy_move_backward<false, true," in loop["name"]
        back="__copy_move_backward" in loop["name"];code=asm(lb,lv)
        assert code[:8]==[("stp","x29, x30, [sp, #-0x40]!"),("mov","x29, sp"),("str","x0, [x29, #0x28]"),("str","x1, [x29, #0x20]"),("str","x2, [x29, #0x18]"),("ldr","x1, [x29, #0x20]"),("ldr","x0, [x29, #0x28]"),("sub","x0, x1, x0")]
        k=next(i for i in range(8,len(code)) if code[i]==("str","x0, [x29, #0x38]"))
        arithmetic=code[8:k]
        if not arithmetic:stride=1
        else:
            op,p=arithmetic[0];p=p.split(", ");assert op=="asr" and p[1]=="x0"
            sh=int(p[2][1:],0);assert 0<=sh<=8
            if p[0]=="x0":assert len(arithmetic)==1;stride=1<<sh
            else:
                assert p[0]=="x1" and arithmetic[-1]==("mul","x0, x1, x0")
                inv=constant(arithmetic[1:-1]);assert inv&1
                stride=pow(inv,-1,1<<64)<<sh
        assert stride in (1,4,8,88)
        assert code[k+1:k+4]==[("ldr","x0, [x29, #0x38]"),("cmp","x0, xzr"),code[k+3]] and code[k+3][0]=="b.eq"
        off=loop["edges"][0]["offset"];a=binding(loop,lb,off,"import_plt");assert a["target_va"]==0 and a["symbol"]=="memmove"
        assert code[off//4][0]=="bl" and code[-2:]==[("ldp","x29, x30, [sp], #0x40"),("ret","")]
        common=dict(back=back,stride=stride,kind=1,loop=lv,assignment=a,assignment_offset=off,loop_sha256=digest(lb),wrapper_offset=40)
        assert va not in desc
        raw[va]=b;raw[lv]=lb;rows[va]=r;rows[lv]=loop
        desc[va]=dict(common,wrapper=w)
        if not(native[lv]["machine_lift"] or native[lv]["semantic_model"]):
            new(loop)
            if lv in desc:assert desc[lv]==dict(common,wrapper=None)
            else:desc[lv]=dict(common,wrapper=None)
        else:assert native[lv]["semantic_model"]=="CopyLoopFamiliesModel::PointerMemmove" and stride==8
    assert len(excluded)==4 and len(desc)==53
    return desc,rows,raw,excluded
def inspect_copy_dependencies(data,rank):
    # Inspection only. Exact bounded direct closure of the common
    # constructors and allocation copy entry points, not model credit.
    image=Image(data);text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));out={};rejected=[]
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    queue=[]
    for key,off in (("336248a282a9bce8299934014289c09dc14d4d02a3c176e77a72e7fd244d6d06",24),("aa3171e65b9735ee16d60cf495a7e04f7231c8a6eda33bb002d77fb527572cf8",68)):
        for r in groups[key]["members"]:
            e,=[e for e in r["edges"] if e["offset"]==off];queue.append((e["binding"]["target_va"],0))
    seen=set()
    while queue:
        va,depth=queue.pop(0)
        if va in seen:continue
        seen.add(va)
        sz={n for n,_ in symbols.get(va,[])}
        if len(sz)!=1:rejected.append(dict(va=va,reason="ambiguous_extent"));continue
        size=sz.pop()
        if not(4<=size<=512 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)):
            rejected.append(dict(va=va,reason="outside_bounded_extent",size=size));continue
        b=image.file_bytes(va,size);edges=[]
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            if w&0x7c000000!=0x14000000:continue
            t=va+i*4+4*lift.sign_value(w&0x3ffffff,26)
            if va<=t<va+size:continue
            rec=stubs.get(t);edges.append(dict(offset=i*4,target=t,binding=rec))
            if depth<2 and rec and rec["kind"]=="defined_plt" and not rec["symbol"].startswith(("__cxa","_Unwind")):queue.append((rec["target_va"],depth+1))
        out[va]=dict(va=va,size=size,body_sha256=digest(b),aliases=sorted(a for _,a in symbols[va]),asm=asm(b,va),edges=edges)
    return dict(elf_sha256=lift.SHA,coverage_credit=0,helpers=list(out.values()),rejected=rejected)

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;stride=d["stride"];back=d["back"];kind=d["kind"]
    n=(0,1,2,3,4,0,2,4)[mode]
    # Nontrivial assignments use disjoint regions. Memmove additionally
    # covers both overlap directions and self-copy.
    src=BUF+stride*2;dst=BUF+stride*7
    if kind and mode>=4:dst=src+{4:stride,5:0,6:-stride,7:0}[mode]
    end=src+n*stride;arg=dst+n*stride if back else dst
    length=12*stride;initial=bytes((seed*19+i*7+i//stride*13)&255 for i in range(length));want=bytearray(initial)
    events=[];a=d["assignment"];target=a["target_va"] if not kind else 0x23000000+a["branch_va"]
    if kind:
        if n:events.append([bias+target,dst,src,n*stride]);want[dst-BUF:dst-BUF+n*stride]=initial[src-BUF:src-BUF+n*stride]
    else:
        for i in (range(n-1,-1,-1) if back else range(n)):
            x=dst+i*stride;y=src+i*stride;events.append([bias+target,x,y,stride])
            # Explicit deterministic synthetic callback: byte snapshot copy.
            # Not evidence for actual nontrivial C++ assignment semantics.
            want[x-BUF:x-BUF+stride]=want[y-BUF:y-BUF+stride]
    expected=dst if back else dst+n*stride
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};edges={}
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def addbody(p):
        b=raw[p];mem(bias+p,b)
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):code[p+4*i]=w;owners[p+4*i]=p
    def addbinding(rec,owner,off,endpoint):
        p=rec["branch_va"];addbody(p);bindings[p]=rec;edges[owner+off]=p;slots[rec["slot_va"]]=endpoint
        mem(bias+rec["slot_va"],(bias+endpoint).to_bytes(8,"little"))
    addbody(va)
    if d["wrapper"]:
        addbody(d["loop"]);addbinding(d["wrapper"],va,d["wrapper_offset"],d["loop"])
    addbinding(a,d["loop"],d["assignment_offset"],target)
    # Exact first instruction of a defined target is mapped but never executed.
    mem(bias+target,raw[target][:4] if not kind else b"\xc0\x03\x5f\xd6")
    mem(BUF,initial);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in enumerate((src,end,arg)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    trace=[];actual=[];bad=[];links=[STOP];stack_written=set();slot_reads=set();resume=[None];last=[None]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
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
            ev=events[len(actual)];x,y,z=ev[1:]
            if [uc.reg_read(regs[i]) for i in range(2)]!=[x,y] or (kind and uc.reg_read(regs[2])!=z):return fail(("boundary_args",pc))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not links or uc.reg_read(regs[30])!=links[-1] or links[-1]!=bias+d["loop"]+d["assignment_offset"]+4:return fail(("boundary_lr",pc))
            actual.append(ev);uc.mem_write(x,bytes(uc.mem_read(y,z)));uc.reg_write(regs[0],x)
            resume[0]=links.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if d["wrapper"] and pc==d["loop"] and [uc.reg_read(regs[i]) for i in range(3)]!=[src,end,arg]:return fail(("wrapper_args",pc))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(at,STOP,count=8192)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and links==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert bytes(u.mem_read(BUF,length))==want and u.reg_read(regs[0])==expected
    vals=[va,seed,kind,int(back),stride,src,dst,n,bias+target,length,*initial]
    out=[expected,*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes();rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA);native=current_catalog(a.catalog)
    desc,rows,raw,excluded=derive(data,rank,native);a.out.mkdir();models=[];rejected=[]
    (a.out/"copy-constructor-dependency-inspection.json").write_text(json.dumps(inspect_copy_dependencies(data,rank),separators=(",",":"))+"\n")
    with (a.out/"trivial-copy-forwarders-fixtures.txt").open("w") as f:
        f.write("gt403-trivial-copy-forwarders-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="TrivialCopyForwardersModel::Copy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="exact original trivial byte-transfer loops and forwarding, initialized bounded source/destination intervals including overlap; synthetic memmove only, no nontrivial construction or unwind")
    (a.out/"trivial-copy-forwarders-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==53 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
