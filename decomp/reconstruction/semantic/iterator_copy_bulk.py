#!/usr/bin/env python3
"""Bulk original iterator-copy forwarding closure. Reuse verified copy loops,
execute original iterator extraction and result reconstruction, conditional
synthetic assignment/memmove at the same exact historical target only.
No claim of real nontrivial assignment, object lifetime, or unwind semantics.
"""
import trivial_copy_forwarders as tc
import copy_loop_families as cp
from trivial_copy_forwarders import *
import avatar_transform as at
CATALOG=16665029857
SUMMARY_SHA="e5872636b2adcbd02604afb04c8948791b3a44002ae016d510d5d49633b5031f"
INVENTORY_SHA="b42925fde22cf993cde9d8b6f79b6acb6ffa2439f11ad57725b8a758366c506f"
GROUP="4356518b883a95015d0e16cb3f2f800a1fe963ea337a72154a498f767b7c753c"
COPY_SHA="12f33b2f1566e6fb9f7f1b8edf71b4702e07f961da9a089b57557c1d9cdc248b"
TRIVIAL_SHA="e6303153b51e24105438dce3c673dfbde96fdbf7b6f14bb4afa1f312835239d7"

def latest(path):
    s=af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==27993
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}

def derive(data,rank,current,copy, trivial,copy_catalog,trivial_catalog):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    raw={};models={};rows={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b;return b
    def original(r):
        v=r["va"];b=exact(v)
        assert len(b)==r["size"] and digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[v])==r["aliases"]
        return b
    # Re-derive archived copy-loop contracts rather than trusting a
    # descriptor copied from another artifact or re-crediting old roots.
    cd,cr,cb,ce=cp.derive(data,rank,copy_catalog)
    td,tr,tb,te=tc.derive(data,rank,trivial_catalog)
    known={}
    for report,descs,bs,ex in ((copy,cd,cb,ce),(trivial,td,tb,te)):
        assert report["elf_sha256"]==lift.SHA and not report["rejected"] and at.gm.canon(ex)==report["structural_rejections"]
        assert set(descs)=={m["va"] for m in report["models"]}
        for m in report["models"]:
            v=m["va"];assert v not in known and at.gm.canon(descs[v])==m["descriptor"] and digest(bs[v])==m["body_sha256"] and m["native_cases"]==16
            known[v]=descs[v]
    def edges(v,b):
        es=[]
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            assert w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(b):continue
            assert w&0xfc000000==0x94000000 and t in stubs
            rec=stubs[t];stub=image.file_bytes(t,16)
            assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            raw[t]=stub;es.append((4*i,rec))
        return es
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert len(g["members"])==74
    for r in g["members"]:
        v=r["va"];b=original(r);n=current[v]
        assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        assert "std::__copy_move_a2<" in r["name"] or "std::__copy_move_backward_a2<" in r["name"]
        es=edges(v,b)
        assert [o for o,_ in es]==[28,40,52,68,84]
        assert all(rec["kind"]=="defined_plt" for _,rec in es)
        assert [(o,rec) for o,rec in es]==[(e["offset"],e["binding"]) for e in r["edges"]]
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for off,_ in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==GROUP
        target=es[3][1]["target_va"]
        if target not in known:
            excluded.append(dict(va=v,name=r["name"],body_sha256=digest(b),target=target,reason="no_verified_copy_loop_contract"));continue
        d=known[target];loop=d["loop"];assignment=d["assignment"];kind=d["kind"]
        assert bool(d["back"])==("std::__copy_move_backward_a2<" in r["name"])
        assert current[target]["semantic_model"] and current[loop]["semantic_model"]
        calls=[(v,off,rec) for off,rec in es]
        closure=set()
        # Iterator extraction and reconstruction are exact, already verified
        # local helpers. Explore the complete direct acyclic helper closure.
        def visit(t,depth=0):
            if t in closure:return
            assert depth<=5 and current[t]["defined_symbol"]=="1" and (current[t]["machine_lift"] or current[t]["semantic_model"])
            assert t not in (v,target,loop,assignment["target_va"])
            b=exact(t);closure.add(t)
            assert len(b)<=128
            for off,rec in edges(t,b):
                assert rec["kind"]=="defined_plt"
                assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                calls.append((t,off,rec));visit(rec["target_va"],depth+1)
        for off,rec in es:
            if off!=68:visit(rec["target_va"])
        exact(target);closure.add(target)
        if target!=loop:
            assert d["wrapper"] and d["wrapper"]["target_va"]==loop
            off=d.get("wrapper_offset",36)
            assert edges(target,raw[target])==[(off,d["wrapper"])]
            calls.append((target,off,d["wrapper"]))
        exact(loop);closure.add(loop)
        assert edges(loop,raw[loop])==[(d["assignment_offset"],assignment)]
        if not kind:assert digest(exact(assignment["target_va"]))==d["assignment_sha256"]
        assert not closure&{v,assignment["target_va"]}
        models[v]=dict(d,closure=sorted(closure),local_calls=calls,copy_target=target)
        rows[v]=r
    assert len(models)+len(excluded)==74 and len(models)==73
    return models,rows,raw,excluded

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
    for own in d["closure"]:
        addbody(own)
    for own,off,rec in d["local_calls"]:
        addbinding(rec,own,off,rec["target_va"])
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
        if pc==d["loop"] and [uc.reg_read(regs[i]) for i in range(3)]!=[src,end,arg]:return fail(("wrapper_args",pc))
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
    assert trace.count(va)==1 and trace.count(d["loop"])==1
    assert all(trace.count(own+off)==1 for own,off,rec in d["local_calls"] if own==va)
    vals=[va,seed,kind,int(back),stride,src,dst,n,bias+target,length,*initial]
    out=[expected,*want,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    copy=af.load_json(a.copy/"copy-loop-families-evidence.json",COPY_SHA)
    trivial=af.load_json(a.trivial/"trivial-copy-forwarders-evidence.json",TRIVIAL_SHA)
    ds,rows,raw,excluded=derive(data,rank,latest(a.catalog),copy,trivial,cp.load_catalog(a.copy_catalog),tc.current_catalog(a.trivial_catalog))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"iterator-copy-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-iterator-copy-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="IteratorCopyBulkModel::Copy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,copy_artifact=16617007027,trivial_artifact=16623298519,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"iterator-copy-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:10]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","copy","trivial","copy-catalog","trivial-catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
