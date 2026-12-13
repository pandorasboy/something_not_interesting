#!/usr/bin/env python3
"""Bounded spare-capacity vector append through the original allocator adapter.
The concrete element construction is an explicit typed snapshot boundary.
No actual constructors, allocation, ownership, service behavior or growth."""
import argparse,csv,json,pathlib,struct,traceback
from deque_map_capacity import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,CATALOG,SUMMARY_SHA,INVENTORY_SHA)
INSPECTION=16691310001
INSPECT_SHA="30220234ba385d5980528a1d45acea3d287e330d9ecb4096e70e2394ca092063"
GROUP="24ed2cf5318f116a359ca5094bb06b780ff7d56523facd46431d189ba6331229"
ADAPTER="8898d14ae137a2cc6390d775bc8a65d01630284c43bca1f4099a7587203f1a3e"
SRC=0x900100
DATA=0xa00100
CASES=32

def derive(data,inspection,current):
    assert digest(data)==lift.SHA==inspection["elf_sha256"] and inspection["coverage_credit"]==0 and inspection["source_catalog_artifact"]==CATALOG
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]}
    selected={v for v,r in current.items() if r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"] and r["symbol_extent_bytes"]=="120" and r["name"].startswith("std::vector<") and ">::push_back(" in r["name"]}
    assert selected==set(inspection["roots"]) and len(selected)==106
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=4096 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def edges(b):
        v=b["va"];size=b["size"];es={}
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es[off]=rec
        if v in saved:assert es=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es
    out={};excluded=[]
    for root in sorted(selected):
        try:
            b=exact(root)
            assert b["size"]==120 and b["name"].endswith(" const&)")
            es=edges(b);assert set(es)=={60,92,108}
            ws=[int(w,16) for w in b["words"]]
            assert ws[18]&0xffc003ff==0x91000001
            stride=(ws[18]>>10)&4095;assert 1<=stride<=512
            ws[18]&=0xffc003ff
            for off in es:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<30I",*ws))==GROUP
            adapter=es[60]["target_va"];ab=exact(adapter)
            assert ab["size"]==44 and ab["name"].startswith("void __gnu_cxx::__alloc_traits<") and ">::construct<" in ab["name"]
            ae=edges(ab);assert set(ae)=={32}
            words=[int(w,16) for w in ab["words"]];words[8]&=0xfc000000
            assert digest(struct.pack("<11I",*words))==ADAPTER
            target=ae[32]["target_va"];tb=exact(target)
            assert tb["name"].startswith(("__gnu_cxx::new_allocator<","ubiservices::ContainerAllocator<"))
            assert ">::construct(" in tb["name"] and tb["size"] in (60,64,116)
            # Exact same concrete element type in the two excluded full
            # capacity callees and their root receiver specialization.
            receiver=b["name"].split("::push_back(")[0]
            dead=[]
            for off,suffix in ((92,"::end()"),(108,"::_M_insert_aux(")):
                e=es[off];t=exact(e["target_va"]);assert t["name"].startswith(receiver+suffix)
                dead.append(dict(owner=root,offset=off,binding=e,body=t))
            out[root]=dict(root=root,stride=stride,adapter=adapter,predicate=target,predicate_body=tb,predicate_binding=ae[32],
                boundary_sites=[adapter+32],bodies=[ab,b],bindings=[es[60],ae[32]],
                calls=sorted(((root+60,es[60]["branch_va"]),(adapter+32,ae[32]["branch_va"]))),excluded=dead)
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded

def replay(d,seed):
    root=d["root"];stride=d["stride"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    count=mode%4;capacity=count+1+mode//4
    begin=DATA;end=begin+count*stride;limit=begin+capacity*stride
    src=SRC+8*(seed&1)
    obj=struct.pack("<3Q",begin,end,limit)
    payload=bytes((seed*19+i*7)&255 for i in range(capacity*stride))
    source=bytes((seed*11+i*23)&255 for i in range(stride))
    snapshot=bytes((seed*31+i*13+0x52)&255 for i in range(stride))
    regions={OBJ:obj,DATA:payload,src:source}
    final={OBJ:struct.pack("<3Q",begin,end+stride,limit),DATA:payload[:count*stride]+snapshot+payload[(count+1)*stride:],src:source}
    rd=span(OBJ+8,16);wr=span(OBJ+8,8)
    expected=[[OBJ,end,src,stride]]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for i in dis.disasm(raw,v):
            assert i.address not in code
            code[i.address]=(i.mnemonic,i.op_str);owners[i.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    comp=d["predicate"];body(comp,d["predicate_body"]["words"][:1])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate((OBJ,src)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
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
            assert pc not in {e["owner"]+e["offset"] for e in d["excluded"]}
            
            if pc==comp:
                r=d["predicate_binding"];assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1] and returns[-1]-bias-4 in d["boundary_sites"]
                args=[uc.reg_read(regs[i]) for i in range(3)]
                assert args==[OBJ,end,src]
                assert end+stride<=limit and bytes(uc.mem_read(src,stride))==source
                assert not events
                # A nonthrowing supplied output snapshot, not an actual
                # constructor or a claim that nontrivial values copy bytes.
                uc.mem_write(end,snapshot)
                ev=args+[stride];assert ev==expected[len(events)]
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and trace.count(root)==1 and trace.count(d["adapter"])==1
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,stride,count,capacity,begin,src,*payload,*source,*snapshot]
    output=[*struct.unpack("<3Q",final[OBJ]),*final[DATA],*events[0]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    inspection=json.loads(pinned(a.inspection,INSPECT_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29235
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,inspection,native);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"vector_spare_append_fixtures.txt").open("w") as f:
        f.write("gt403-vector-spare-append-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"vector_spare_append_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==106
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
