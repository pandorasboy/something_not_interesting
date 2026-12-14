#!/usr/bin/env python3
"""Optimized std::string ordered tree position lookup. Execute original
pointer/length arithmetic, branches and predecessor/successor FDEs. The
relocation-backed memcmp import is a bounded synthetic byte comparison.
No mutation, construction, allocation or arbitrary string lifetime.
"""
import argparse,csv,json,pathlib,struct,traceback,sys
from ordered_tree_single_erase import Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,OBJ,STACK,SP,STOP,MASK,SUMMARY_SHA,INVENTORY_SHA
from ordered_tree_position import PREDECESSOR,PREDECESSOR_SHA,KEY,NODE

def put(b,o,v,n=8):b[o:o+n]=v.to_bytes(n,"little")
from ordered_tree_hint import SUCCESSOR,SUCCESSOR_SHA
CATALOG=16737820884
RANK_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
CASES=32
MEMCMP=0x938cc0
ENDPOINT=0x24000000
STR=0xc00100
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    def new(v):
        r=current[v];return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    selected={v:int("::_M_get_insert_hint_unique_pos(" in r["name"]) for v,r in current.items()
        if new(v) and r["name"].startswith("std::_Rb_tree<std::basic_string<char, ") and
        (("::_M_get_insert_unique_pos(" in r["name"] and r["symbol_extent_bytes"]=="304") or
         ("::_M_get_insert_hint_unique_pos(" in r["name"] and r["symbol_extent_bytes"]=="568"))}
    assert list(selected.values()).count(0)==13 and list(selected.values()).count(1)==11
    sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
    from fde_batch import fde_extents
    fdes,_=fde_extents(data,text,symbols)
    fbody={}
    for v,n,h in ((PREDECESSOR,112,PREDECESSOR_SHA),(SUCCESSOR,96,SUCCESSOR_SHA)):
        assert fdes[v]["size"]==n and current[v]["defined_symbol"]=="0" and v not in symbols
        raw=image.file_bytes(v,n);assert digest(raw)==h and len(list(dis.disasm(raw,v)))*4==n
        fbody[v]=dict(va=v,name=current[v]["name"],size=n,aliases=[],body_sha256=h,words=words(raw),fde=fdes[v],coverage_credit=0)
        for i,w in enumerate(map(lambda x:int(x,16),words(raw))):
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000==0x14000000:
                assert not w&0x80000000 and v<=v+4*i+4*lift.sign_value(w&0x3ffffff,26)<v+n
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert size==(568 if selected[v] else 304) and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);b=dict(va=v,name=current[v]["name"],size=size,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),words=words(raw))
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def scan(b):
        v=b["va"];es={};bindings={};calls={};fallback=[]
        for i,x in enumerate(b["words"]):
            w=int(x,16);pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),4*i)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+b["size"]:continue
            assert w&0xfc000000==0x94000000,(hex(v),hex(pc),hex(t))
            calls[pc]=t
            if t in fbody:
                es[4*i]=dict(offset=4*i,target=t,kind="call",binding=None,aliases=[])
                continue
            assert t in stubs,(hex(v),hex(pc),hex(t),list(dis.disasm(image.file_bytes(v,b["size"]),v)))
            rec=stubs[t];assert words(image.file_bytes(t,16))==rec["words"]
            es[4*i]=dict(offset=4*i,target=t,kind="call",binding=rec,aliases=[])
            bindings[t]=rec
            if rec["kind"]=="import_plt":
                assert rec["symbol"]=="memcmp",rec
            else:
                q=rec["target_va"];assert selected[v]==1 and selected[q]==0 and rec["symbol"] in [a for _,a in symbols[q]]
                assert current[q]["name"].split("::_M_get_insert_unique_pos(")[0]==b["name"].split("::_M_get_insert_hint_unique_pos(")[0]
                fallback.append(q)
        if v in saved:assert es=={e["offset"]:e for e in saved[v]["edges"]}
        assert len(set(fallback))==selected[v] and sum(rec["kind"]=="import_plt" for rec in bindings.values())==1,(hex(v),calls,bindings)
        assert PREDECESSOR in calls.values(), (hex(v),calls,bindings)
        if selected[v]:assert SUCCESSOR in calls.values()
        return bindings,calls,fallback
    out={};excluded=[]
    for v,kind in sorted(selected.items(),key=lambda x:(x[1],x[0])):
        try:
            b=exact(v);bindings,calls,fb=scan(b)
            bodies={v:b,PREDECESSOR:fbody[PREDECESSOR]}
            if kind:
                inner=out[fb[0]];bodies.update({x["va"]:x for x in inner["bodies"]});bodies[SUCCESSOR]=fbody[SUCCESSOR]
                for rec in inner["bindings"]:bindings[rec["branch_va"]]=rec
                calls.update(dict(inner["calls"]))
            out[v]=dict(root=v,kind=kind,fallback=fb[0] if fb else 0,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=v,name=current[v]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==24
    return out,excluded
def fixture(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=0 if mode==0 else 1 if mode in (1,2,3) else 7
    keys=[20] if n==1 else [10,20,30,40,50,60,70] if n else []
    query,hidx=((0,-1),(20,0),(15,0),(25,0),(75,-1),(30,-1),(35,3),(25,2),(25,4),(45,3),(55,4),(65,3),(10,0),(70,6),(5,0),(75,0))[mode]
    # Lexical order of these snapshots matches their scalar rank, while
    # the prefix length and trailing byte vary. Mode 0 includes empty key.
    def keybytes(rank):
        if rank==0:return b""
        if mode%3==0:return bytes([rank+128,0,rank%7])
        if mode%3==1:return b"prefix"+bytes([rank])+bytes([0])*(rank%3)
        return bytes([rank])
    nodes=[NODE+0x100*i for i in range(n)]
    sentinel=OBJ+8;links={};parents={};hint=nodes[hidx] if hidx>=0 else sentinel
    def build(lo,hi,parent):
        if lo>=hi:return 0
        mid=(lo+hi)//2;v=nodes[mid];parents[v]=parent
        links[v]=(build(lo,mid,v),build(mid+1,hi,v));return v
    start=build(0,n,sentinel)
    obj=bytearray((seed*19+i*7)&255 for i in range(64))
    put(obj,8,0,4);put(obj,16,start);put(obj,24,nodes[0] if n else sentinel);put(obj,32,nodes[-1] if n else sentinel);put(obj,40,n)
    regions={OBJ:bytes(obj)};strings={};keyaddr={}
    def string(addr,rank,index):
        s=keybytes(rank);p=STR+0x100*index+24
        header=struct.pack("<QQq",len(s),len(s),0)
        regions[p-24]=header+s+b"\0";strings[p]=s;keyaddr[addr]=p
        return p
    qp=string(KEY,query,0);regions[KEY]=struct.pack("<Q",qp)
    for i,v in enumerate(nodes):
        b=bytearray((seed*17+i*23+j*7)&255 for j in range(96))
        put(b,0,1,4);put(b,8,parents[v]);put(b,16,links[v][0]);put(b,24,links[v][1]);put(b,32,string(v+32,keys[i],i+1))
        regions[v]=bytes(b)
    allowed=span(OBJ+8,4)|span(OBJ+16,32)|span(KEY,8)
    allowed|=set().union(*(span(p,4)|span(p+8,32) for p in nodes))
    allowed|=set().union(*(span(p-24,8) for p in strings))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls=dict(d["calls"]);dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for ins in dis.disasm(raw,v):
            assert ins.address not in code
            code[ins.address]=(ins.mnemonic,ins.op_str);owners[ins.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    for rec in d["bindings"]:
        p=rec["branch_va"];body(p,rec["words"]);bindings[p]=rec
        target=ENDPOINT if rec["kind"]=="import_plt" else rec["target_va"]
        assert slots.get(rec["slot_va"],target)==target;slots[rec["slot_va"]]=target
        mem(bias+rec["slot_va"],(bias+target).to_bytes(8,"little"))
    mem(bias+ENDPOINT,b"\xc0\x03\x5f\xd6")
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,reg in enumerate(regs):u.reg_write(reg,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(OBJ,hint,KEY) if d["kind"] else (OBJ,KEY)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];reads=set();slot_reads=set();stack_writes=set();returns=[STOP];events=[];last=[None];bad=[];resume=[None]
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
            assert size==4 and (pc in code or pc==ENDPOINT or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc==ENDPOINT:
                rec=bindings[owners[last[0]]];assert rec["symbol"]=="memcmp" and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1] and calls[returns[-1]-bias-4]==rec["branch_va"]
                a,b,nc=[uc.reg_read(regs[i]) for i in range(3)]
                assert a in strings and b in strings and nc==min(len(strings[a]),len(strings[b]))
                aa=bytes(uc.mem_read(a,nc));bb=bytes(uc.mem_read(b,nc));assert aa==strings[a][:nc] and bb==strings[b][:nc]
                diff=next((x-y for x,y in zip(aa,bb) if x!=y),0);events.append([a,b,nc,diff&0xffffffff])
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],diff&0xffffffff);resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(32):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and trace.count(root)==1
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==b and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    def encoded(p):
        s=strings[p];return [p,len(s),*s]
    vals=[root,seed,d["kind"],OBJ,KEY,start,sentinel,hint,n,*encoded(qp)]
    for v in nodes:vals.extend([v,*links[v],*encoded(keyaddr[v+32])])
    result=[u.reg_read(regs[0]),u.reg_read(regs[1]),len(events),*(x for e in events for x in e)]
    return dict(va=root,seed=seed,inputs=vals,result=result,events=events,trace=trace,reads=sorted(reads),slot_reads=sorted(slot_reads))
def generate(a):
    data=a.elf.read_bytes()
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA));assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29566
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    ds,excluded=derive(data,rank,current);a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"ordered_tree_string_position_fixtures.txt").open("w") as f:
        f.write("gt403-ordered-tree-string-position-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,models=models,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"ordered_tree_string_position_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:4]+rejected[:4]:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(models)==24 and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
