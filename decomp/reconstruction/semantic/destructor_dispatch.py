#!/usr/bin/env python3
"""Normal-return destructor entry contracts in independently sharded families.
Original receiver reads, null handling, member address arithmetic and ordered
calls. Exact typed nonmutating destructor/deallocation boundaries only; no
actual lifetime, unwind, lock release, refcount or allocator semantics.
"""
import argparse,csv,json,pathlib,struct,traceback,re
from ordered_tree_single_erase import (
    Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,OBJ,STACK,SP,STOP,MASK,RANK_SHA)
CATALOG=16748304170
SUMMARY_SHA="b39c1f1655249ef07ee21254e8704979931059dcfc78bc370f7dd388f657d134"
INVENTORY_SHA="1c3ae9229d7c0fd464c276d1b2ea6839a9e2c306c184e839dd81fed6f9234aa0"
CASES=16
# size, skeleton, candidate count, first/second/cleanup/unwind call offsets
GROUPS={
 "owned":(60,"b23ecc4ecf3f38781c6e8be61f517268f949ac04aec4e7cb16aa9a2cd9cfd661",34,36,44,0,0),
 "member16":(72,"af76a1742b08948a13d8260d8f9b2e2f741348b0dd0f321f7988ac4e026fd152",25,24,32,48,56),
 "member8":(72,"a5d8c934dfd38a1bb853a69765fb3dd90ad0f6528c6f9e581a987ec65ca993c6",32,24,32,48,56),
 "member32":(80,"904b6b30b93faa7bfb796960c5f5073208f4721e3c07064795f99ae9530fce19",21,24,36,56,64),
}
DEFERRED_DIRECT={0x1226fb4,0x1227418,0x1227460}
def words(raw):return [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
def derive(data,rank,current,group):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    size,sha,count,first,second,cleanup,unwind=GROUPS[group]
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    g=next(g for g in rank["groups"] if g["skeleton_sha256"]==sha)
    selected={r["va"]:r for r in g["members"] if current[r["va"]]["defined_symbol"]=="1" and not current[r["va"]]["machine_lift"] and not current[r["va"]]["semantic_model"]}
    assert len(selected)==count
    out={};excluded=[];deferred=[]
    def exact(v):
        n,={n for n,_ in symbols[v]};assert n>=4 and n%4==v%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=nxt.get(v,v+n)
        raw=image.file_bytes(v,n);row=current[v]
        b=dict(va=v,name=row["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw))
        assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
        assert v in saved and all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        return b,raw
    for v,row in sorted(selected.items()):
        try:
            b,raw=exact(v);assert b["size"]==size and "~" in b["name"] and any(re.search(r"D[12]Ev$",a) for a in b["aliases"])
            assert len(list(dis.disasm(raw,v)))*4==size
            es={};bs={};ws=[w for w, in struct.iter_unpack("<I",raw)]
            for i,w in enumerate(ws):
                pc=v+4*i
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+size:
                    assert w&0xfc000000==0x14000000
                    continue
                assert w&0xfc000000==0x94000000
                rec=stubs.get(t)
                if rec:
                    assert rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"]
                    assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                    bs[4*i]=rec
                es[4*i]=dict(offset=4*i,target=t,kind="call",binding=rec,aliases=[]);ws[i]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
            assert set(es)==({first,second} if group=="owned" else {first,second,cleanup,unwind})
            assert es=={e["offset"]:e for e in row["edges"]}
            if set(bs)!=set(es):
                assert group=="member8" and v in DEFERRED_DIRECT
                deferred.append(dict(va=v,reason="non-exported direct string destructor needs separate FDE closure proof",edges=list(es.values())))
                continue
            targets=[]
            for off in (first,second):
                rec=bs[off];target=rec["target_va"];tb,tr=exact(target)
                if group=="owned" and off==second:
                    assert rec["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and current[target]["semantic_model"]=="RootDeleteChainsModel::Delete"
                else:
                    assert "~" in tb["name"] and re.search(r"D[12]Ev$",rec["symbol"])
                    if group=="owned":
                        assert b["name"].startswith("std::auto_ptr<") and b["name"].endswith(">::~auto_ptr()")
                        assert tb["name"].split("::~")[0].replace(" ","")==b["name"][14:-14].replace(" ",""),(b["name"],tb["name"])
                targets.append(dict(tb,entry_word=words(tr[:4])[0],site=v+off,binding=rec))
            if group!="owned":
                assert bs[cleanup]==bs[second] and bs[unwind]["symbol"]=="_Unwind_Resume"
                assert current[bs[unwind]["target_va"]]["name"]=="_Unwind_Resume"
            out[v]=dict(root=v,group=group,body=dict(b,words=words(raw)),targets=targets,bindings=list(bs.values()),
                        calls={v+k:e["target"] for k,e in es.items()},normal_sites=[v+first,v+second],
                        excluded_sites=[] if group=="owned" else [v+cleanup,v+unwind])
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=v,name=row["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)+len(deferred)==count
    return out,excluded,deferred

def fixture(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);group=d["group"]
    receiver=OBJ+0x100*(seed//2)
    pointee=0 if seed//2%2==0 else 0xd00100+0x100*(seed//2)
    buf=bytearray((seed*19+i*7)&255 for i in range(128))
    if group=="owned":buf[:8]=pointee.to_bytes(8,"little")
    regions={receiver:bytes(buf)}
    if pointee:regions[pointee]=bytes((seed*13+i*11)&255 for i in range(128))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls=d["calls"];dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for ins in dis.disasm(raw,v):
            assert ins.address not in code
            code[ins.address]=(ins.mnemonic,ins.op_str);owners[ins.address]=v
    body(root,d["body"]["words"])
    endpoints={}
    for t in d["targets"]:
        v=t["va"]
        if v not in endpoints:body(v,[t["entry_word"]]);endpoints[v]=t
    for rec in d["bindings"]:
        v=rec["branch_va"]
        if v in bindings:assert bindings[v]==rec;continue
        body(v,rec["words"]);bindings[v]=rec
        target=rec["target_va"]
        assert slots.get(rec["slot_va"],target)==target;slots[rec["slot_va"]]=target
        mem(bias+rec["slot_va"],(bias+target).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,reg in enumerate(regs):u.reg_write(reg,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],receiver);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];reads=set();slot_reads=set();stack_writes=set();returns=[STOP];events=[];last=[None];bad=[];resume=[None]
    allowed=span(receiver,8) if group=="owned" else set()
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=allowed:reads.update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and at==returns.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            assert pc not in d["excluded_sites"]
            if pc in endpoints:
                site=returns[-1]-bias-4;assert site in d["normal_sites"]
                t=d["targets"][d["normal_sites"].index(site)];rec=t["binding"]
                assert t["va"]==pc and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1]
                arg=uc.reg_read(regs[0])
                assert len(events)<2 and site==d["normal_sites"][len(events)]
                events.append([pc,arg])
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(3):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and trace.count(root)==1
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==allowed and slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==b and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,list(GROUPS).index(group),receiver,pointee,d["targets"][0]["va"],d["targets"][1]["va"]]
    result=[len(events),*(x for e in events for x in e)]
    return dict(va=root,seed=seed,inputs=inputs,result=result,events=events,trace=trace,reads=sorted(reads),slot_reads=sorted(slot_reads))
def generate(a):
    data=a.elf.read_bytes()
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA));assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29644
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    rank=json.loads(pinned(a.inspection,RANK_SHA));ds,excluded,deferred=derive(data,rank,current,a.group)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"destructor_dispatch_fixtures.txt").open("w") as f:
        f.write("gt403-destructor-dispatch-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,group=a.group,
        models=models,cases=cases,structural_rejections=excluded,rejected=rejected,deferred=deferred,
        coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"destructor_dispatch_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:4]+rejected[:4]:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects, {len(deferred)} deferred")
    assert len(models)==GROUPS[a.group][2]-(3 if a.group=="member8" else 0) and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--group",choices=GROUPS,required=True)
    generate(p.parse_args())
