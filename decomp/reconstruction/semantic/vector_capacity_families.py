#!/usr/bin/env python3
"""Original vector growth arithmetic through exact size, max_size, allocator
traits and std::max bodies. Nonthrowing initialized logical pointer intervals
only; no allocation, exception, or actual huge array claims."""
from allocation_growth_families import *
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
SKELETON="3be5bdee0f8d985ab916bc4d964fb3b2c80a73dc7a24ef7cbb79d2e65ffb9058"
OBJ=0x800100
def asm(b,va):
    result=[(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,va)]
    if len(result)*4!=len(b):raise ValueError("undecoded_body")
    return result
def constant(ins):
    c=None
    for op,args in ins:
        p=args.split(", ")
        if op=="mov" and len(p)==2 and p[0]=="x0" and p[1].startswith("#"):c=int(p[1][1:],0)&MASK
        elif op=="movk" and c is not None and len(p) in (2,3) and p[0]=="x0":
            sh=int(p[2][5:],0) if len(p)==3 and p[2].startswith("lsl #") else 0
            c=(c&~(0xffff<<sh))|(int(p[1][1:],0)<<sh)
        elif op in ("add","sub") and c is not None and len(p)==3 and p[:2]==["x0","x0"] and p[2].startswith("#"):
            c=(c+(1 if op=="add" else -1)*int(p[2][1:],0))&MASK
        elif op in ("lsl","lsr") and c is not None and len(p)==3 and p[:2]==["x0","x0"] and p[2].startswith("#"):
            sh=int(p[2][1:],0);c=(c<<sh)&MASK if op=="lsl" else c>>sh
        else:raise ValueError("unsupported_constant:"+op+" "+args)
    if c is None:raise ValueError("missing_constant")
    return c
def constant_leaf(ins):
    """Prove a receiver-independent constant return, allowing initialized
    stack spills of unknown receiver values and known constant temporaries."""
    regs={};stack={};sp=0
    def reg(s):
        if s in ("xzr","wzr"):return 0
        if not (len(s)>=2 and s[0] in "xw" and s[1:].isdigit() and int(s[1:])<31):raise ValueError("unsupported_reg:"+s)
        v=regs.get(int(s[1:]))
        return v if s[0]=="x" or v is None else v&0xffffffff
    def setreg(s,v):
        if s in ("xzr","wzr"):return
        reg(s)
        regs[int(s[1:])]=None if v is None else v&(MASK if s[0]=="x" else 0xffffffff)
    def val(s):
        return int(s[1:],0)&MASK if s.startswith("#") else reg(s)
    def need(v):
        if v is None:raise ValueError("unknown_constant_operand")
        return v
    for i,(op,args) in enumerate(ins):
        p=args.split(", ")
        if op=="ret" and not args:
            if i!=len(ins)-1 or sp or reg("x0") is None:raise ValueError("unproven_constant_return")
            return reg("x0")
        if op in ("add","sub") and len(p)==3 and p[:2]==["sp","sp"] and p[2].startswith("#"):
            sp+=(1 if op=="add" else -1)*int(p[2][1:],0)
            if not -256<=sp<=0 or sp%16:raise ValueError("invalid_constant_frame")
            continue
        if op in ("str","ldr") and len(p) in (2,3) and p[1].startswith("[sp"):
            width=8 if p[0].startswith("x") else 4 if p[0].startswith("w") else 0
            if len(p)==2 and p[1]=="[sp]":off=0
            elif len(p)==3 and p[1]=="[sp" and p[2].startswith("#") and p[2].endswith("]"):off=int(p[2][1:-1],0)
            else:raise ValueError("unsupported_stack_address")
            at=sp+off
            if not width or at%width or not sp<=at<at+width<=0:raise ValueError("invalid_constant_spill")
            if op=="str":
                v=reg(p[0])
                for j in range(width):stack[at+j]=None if v is None else (v>>(8*j))&255
            else:
                if any(at+j not in stack for j in range(width)):raise ValueError("uninitialized_constant_spill")
                bs=[stack[at+j] for j in range(width)]
                setreg(p[0],None if None in bs else sum(x<<(8*j) for j,x in enumerate(bs)))
            continue
        if op=="nop" and not args:continue
        if op=="mov" and len(p)==2:v=val(p[1])
        elif op=="movk" and len(p) in (2,3):
            old=need(reg(p[0]));sh=int(p[2][5:],0) if len(p)==3 and p[2].startswith("lsl #") else 0
            v=(old&~(0xffff<<sh))|(int(p[1][1:],0)<<sh)
        elif op in ("add","sub","mul","udiv","lsl","lsr","and","orr") and len(p)==3:
            a,b=need(val(p[1])),need(val(p[2]))
            if op=="add":v=a+b
            elif op=="sub":v=a-b
            elif op=="mul":v=a*b
            elif op=="udiv":v=a//b if b else 0
            elif op=="lsl":v=a<<b
            elif op=="lsr":v=a>>b
            elif op=="and":v=a&b
            else:v=a|b
        else:raise ValueError("unsupported_leaf_instruction:"+op+" "+args)
        setreg(p[0],v)
    raise ValueError("missing_leaf_return")

def stride_of(b,va):
    ins=asm(b,va)
    prefix=[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("ldr","x0, [sp, #8]"),("ldr","x0, [x0, #8]"),("mov","x1, x0"),("ldr","x0, [sp, #8]"),("ldr","x0, [x0]"),("sub","x0, x1, x0")]
    if ins[:8]!=prefix or ins[-2:]!=[("add","sp, sp, #0x10"),("ret","")]:raise ValueError("unsupported_size_shape")
    mid=ins[8:-2]
    if not mid:return 1
    op,args=mid[0];p=args.split(", ")
    if op!="asr" or len(p)!=3 or p[1]!="x0" or not p[2].startswith("#"):raise ValueError("unsupported_size_shift")
    sh=int(p[2][1:],0)
    if p[0]=="x0" and len(mid)==1:return 1<<sh
    if p[0]!="x1" or mid[-1]!=("mul","x0, x1, x0"):raise ValueError("unsupported_size_division")
    inv=constant(mid[1:-1])
    if not inv&1:raise ValueError("even_inverse")
    stride=pow(inv,-1,1<<64)<<sh
    if not 1<=stride<=4096:raise ValueError("unsupported_stride")
    return stride
def derive(data,rank,native):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==SKELETON];assert g["count"]==len(g["members"])==107
    def exact(va):
        sz={n for n,_ in symbols[va]}
        if len(sz)!=1:raise ValueError("ambiguous_extent")
        size=sz.pop()
        if not (4<=size<=512 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)):raise ValueError("unsupported_extent")
        b=image.file_bytes(va,size)
        if va in deps:
            r=deps[va];assert digest(b)==r["body_sha256"] and size==r["size"] and sorted(a for _,a in symbols[va])==r["aliases"]
        return b
    desc={};rows={};raw={};excluded=[]
    for r in g["members"]:
        va=r["va"];n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"] and ">::_M_check_len(" in n["name"]
        b=exact(va);assert len(b)==208 and digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"]
        recs={e["offset"]:e["binding"] for e in r["edges"]};assert set(recs)=={28,40,76,84,96,112,132,156,180} and recs[76] is None
        assert recs[28]==recs[156]==recs[180] and recs[40]==recs[84]==recs[96]==recs[132]
        words=list(struct.unpack("<52I",b))
        for off in recs:words[off//4]&=0xfc000000
        assert digest(struct.pack("<52I",*words))==SKELETON
        size_va=recs[40]["target_va"];max_va=recs[28]["target_va"];stdmax=recs[112]["target_va"]
        local={};bindings={};edges={};slots={};leaves=[]
        def visit(p,depth):
            if p in local:return
            if depth>5 or len(local)>12:raise ValueError("closure_limit")
            body=exact(p);local[p]=body
            calls=0
            for i,(w,) in enumerate(struct.iter_unpack("<I",body)):
                pc=p+4*i
                if w&0x7c000000==0x14000000:
                    target=pc+4*lift.sign_value(w&0x3ffffff,26)
                    if p<=target<p+len(body):
                        if w&0x80000000:raise ValueError("internal_call")
                        continue
                    if p==va and i*4==76:
                        assert w&0xfc000000==0x94000000 and target==next(e["target"] for e in r["edges"] if e["offset"]==76)
                        continue
                    if w&0xfc000000!=0x94000000:raise ValueError("external_tail")
                    rec=stubs.get(target)
                    if not rec or rec["kind"]!="defined_plt":raise ValueError("unproven_call")
                    if p==va:assert recs[i*4]==rec
                    name=rec["symbol"]
                    if not any(x in name for x in ("8max_size","19_M_get_Tp_allocator","4sizeEv","_ZSt3maxIm")):raise ValueError("unrelated_dependency:"+name)
                    bindings[target]=rec;edges[pc]=target
                    assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
                    slots[rec["slot_va"]]=rec["target_va"];calls+=1
                    visit(rec["target_va"],depth+1)
                elif w&0xfffffc1f in (0xd61f0000,0xd63f0000) or w&0x9f000000 in (0x90000000,0x10000000):
                    raise ValueError("indirect_or_pc_relative_dependency")
            if not calls and any("8max_size" in a for _,a in symbols[p]):
                code=asm(body,p)
                try:limit=constant_leaf(code)
                except ValueError as ex:raise ValueError(str(ex)+"; leaf_asm="+str(code))
                leaves.append((p,limit))
        try:
            stride=stride_of(exact(size_va),size_va)
            visit(va,0)
            if len(leaves)!=1:raise ValueError("missing_unique_limit_leaf")
            limit=leaves[0][1]
            if not 1<=stride<=4096 or limit not in {MASK//stride,((1<<63)-1)//stride,0xffffffff//stride}:raise ValueError("unproven_limit_formula:"+str((stride,limit)))
        except ValueError as ex:
            excluded.append(dict(va=va,name=n["name"],body_sha256=digest(b),reason=str(ex)));continue
        for p,body in local.items():raw[p]=body
        for p,rec in bindings.items():raw[p]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        desc[va]=dict(stride=stride,limit=limit,size_va=size_va,max_va=max_va,stdmax=stdmax,limit_leaf=leaves[0][0],
            bodies=[dict(va=p,size=len(body),sha256=digest(body),aliases=sorted(a for _,a in symbols[p])) for p,body in sorted(local.items())],
            edges=sorted(edges.items()),slots=sorted(slots.items()),bindings=[rec for p,rec in sorted(bindings.items())])
        rows[va]=r
    assert len(desc)+len(excluded)==107
    return image,desc,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;stride=d["stride"];limit=d["limit"]
    safe=min(limit,((1<<63)-1)//stride)
    size,n=[(0,0),(0,1),(3,1),(3,3),(3,4),(min(safe,limit//2+1),0),(safe,limit-safe),(safe,0)][mode]
    assert 0<=size<=safe and n<=limit-size
    begin=0x1000000+seed*0x100;end=begin+size*stride
    initial=bytearray((seed*19+i*7)&255 for i in range(32));put(initial,0,begin);put(initial,8,end);put(initial,16,end)
    length=(size+max(size,n))&MASK;expected=limit if length<size or length>limit else length
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots=dict(d["slots"]);bindings={r["branch_va"]:r for r in d["bindings"]};edges=dict(d["edges"])
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    for p in [r["va"] for r in d["bodies"]]+list(bindings):
        b=raw[p];mem(bias+p,b)
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):code[p+i*4]=w;owners[p+i*4]=p
    for p,q in slots.items():mem(bias+p,(bias+q).to_bytes(8,"little"))
    mem(OBJ,bytes(initial));mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,x in saved.items():u.reg_write(regs[i],x)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],n);u.reg_write(regs[2],0x12345678);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    reads=set();slot_reads=set();stack_writes=set();trace=[];bad=[];links=[STOP];returned=[]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=span(OBJ,16):reads.update(s)
        else:return fail(("unexpected_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or pc not in code or pc==va+76:return fail(("forbidden_pc",pc))
        if trace:
            prev=trace[-1];w=code[prev]
            if w&0x7c000000==0x14000000:
                target=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=target or (w&0x80000000 and edges.get(prev)!=target):return fail(("direct_branch",prev,pc))
                if w&0x80000000:links.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not links or at!=links.pop():return fail(("bad_return",prev,pc))
                owner=owners[prev]
                if owner in (d["size_va"],d["max_va"],d["limit_leaf"]):
                    result=uc.reg_read(regs[0]);want=size if owner==d["size_va"] else limit
                    if result!=want:return fail(("dependency_result",owner,result,want))
                    returned.append([owner,result])
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=rec["target_va"]:return fail(("plt_branch",prev,pc))
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+va,STOP,count=8192)
    assert not bad and trace and trace[-1]==va+204 and links==[STOP],(hex(va),seed,bad,trace[-10:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==span(OBJ,16) and slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert bytes(u.mem_read(OBJ,32))==initial and u.reg_read(regs[0])==expected
    assert trace.count(d["size_va"])==4 and trace.count(d["stdmax"])==1
    vals=[va,seed,stride,limit,begin,end,n,*initial];out=[expected,*initial]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),slot_reads=sorted(slot_reads),dependency_returns=returned,inputs=vals,result=out,saturated=expected!=length)
def generate(a):
    data=a.elf.read_bytes();rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    summary=af.load_json(a.catalog/"catalog-summary.json",SUMMARY_SHA);assert summary["unique_modeled_dynamic_starts"]==25463
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    image,desc,rows,raw,excluded=derive(data,rank,native);a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-capacity-families-fixtures.txt").open("w") as f:
        f.write("gt403-vector-capacity-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va]
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=208,body_sha256=digest(raw[va]),model="VectorCapacityFamiliesModel::CheckLenNonthrowing",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="nonthrowing vector check length; initialized nonwrapping logical pointer interval with nonnegative signed delta; exact max_size, size and max dependency closure; no allocation, actual array extent, throw or unwind")
    (a.out/"vector-capacity-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),structural_reasons=dict(collections.Counter(r["reason"] for r in excluded)))))
    assert models and len(models)+len(excluded)==107 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
