#!/usr/bin/env python3
"""Frontier188ae exact character range copy and FileInstance cleanup. Original bounded helper closure; explicit disjoint memcpy and tracked single owned allocation free boundary. No allocator implementation, arbitrary ownership, or full string lifetime claim."""
import argparse,csv,json,pathlib,re,struct,subprocess,traceback
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16885785508
INV_SHA="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
SUMMARY_SHA="d44537b90be73d1a9073a824afa61d5563f479281abf405c5ba66f3efc53d60a"
TRANSITION_SHA="8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUPS=("f1eaefede556cdbd19d7edfbff137561aa51ca0829d85dc12fc6783e3880edfc","b00955723d2010a5e75fbdb7c8b3d40f6acb0272ac6c532377e2ae33c809c87b")
ROOTS={0x1642eac,0x1667d40,0xaac0d4,0xaac104}
PARENT=16906278999
PARENT_SHA="50d095d5a019aff17b4d5dc14fc6c3fa6da93156a0fd315e08ce0256399bfb0c"
PARENT_SUMMARY="7deb70eaf340da44246a8714048187dd98d7ff5f91d92f034bc94c29338bf06d"
EXCLUDED={0x1777564,0x177758c}
BUF=0x710100;OBJ=0x720100;ARG=0x730100;MASK=(1<<64)-1
def read(i):
    raw=pinned(i/"catalog"/"native-functions.tsv",INV_SHA)
    entries=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in entries}
    assert len(entries)==len(current)==57572
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA));t=json.loads(pinned(i/"catalog"/"catalog188-transition.json",TRANSITION_SHA))
    assert len(defined)==s["defined_dynamic_starts"]==t["defined_starts"]==48120 and len(base)==s["unique_modeled_dynamic_starts"]==t["new_modeled"]==30855
    assert s["elf_sha256"]==t["elf_sha256"]==lift.SHA and t["result_inventory_sha256"]==INV_SHA
    assert t["exact_delta"]==307 and t["new_native_compiled_cases"]==9824 and t["lost_prior_roots"]==t["duplicate_roots"]==0 and set(t["retained_excluded_roots"])==EXCLUDED and not base&EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==255 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8160
    assert summary["verified_union_count"]==31110 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58




COPYROOTS={0x1642eac,0x1667d40}
CLEANROOTS={0xaac0d4,0xaac104}
M_COPY=0x15b5db4;ASSIGN=0x14063b8;COPY=0x1406494;ARRAY_DELETE=0x1776dcc;DELETE=0x1776dc8
COUNTS=(0,1,2,3,7,8,15,16,31,32,63,64,0,1,9,47)
def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);descs={}
    expected={M_COPY:(72,{40:ASSIGN,60:COPY}),ASSIGN:(36,{}),COPY:(60,{None:"memcpy"}),ARRAY_DELETE:(4,{0:DELETE}),DELETE:(4,{0:"free"})}
    for mode,group in enumerate(GROUPS):
        g=proof.groups[group];rs=CLEANROOTS if mode else COPYROOTS
        assert {r["va"] for r in g["members"]}==rs and g["size"]==(48 if mode else 56)
        for rr in g["members"]:
            root=rr["va"];proof.new(rr);bodies={};bindings={};calls={};visiting=set()
            def visit(v):
                if v in bodies:return
                assert v not in visiting;visiting.add(v)
                sz,={n for n,_ in symbols[v]};assert v in defined and sz==int(current[v]["symbol_extent_bytes"]) and 4<=sz<=72 and sz%4==0 and v+sz<=mc.NEXT_START.get(v,v+sz) and text[3]<=v<v+sz<=text[3]+text[5]
                b=image.file_bytes(v,sz);assert not image.overlaps_reloc(v,sz)
                rankrow=rr if v==root else proof.deps.get(v)
                if rankrow:assert proof.exact(rankrow)==b
                asm=list(dis.disasm(b,v));assert 4*len(asm)==sz
                aliases=sorted(a for _,a in symbols[v]);edges={}
                for x in asm:
                    off=x.address-v;w,=struct.unpack_from("<I",b,off)
                    assert x.mnemonic not in ("br","blr","adrp","adr") and w&0x9f000000 not in (0x90000000,0x10000000)
                    if x.mnemonic not in ("b","bl"):continue
                    target=int(x.op_str[1:],0)
                    if v<=target<v+sz:continue
                    rec=mc.STUBS[target]
                    assert words(image.file_bytes(target,16))==rec["words"]
                    if rankrow:
                        e,=[e for e in rankrow["edges"] if e["offset"]==off];assert e["binding"]==rec
                    assert x.mnemonic==("b" if v in (ARRAY_DELETE,DELETE) else "bl")
                    if rec["kind"]=="defined_plt":
                        t=rec["target_va"];assert rec["symbol"] in [a for _,a in symbols[t]]
                        edges[off]=t;visit(t)
                    else:
                        assert rec["kind"]=="import_plt" and rec["target_va"]==0 and rec["symbol"] in ("memcpy","free")
                        edges[off]=rec["symbol"]
                    calls[x.address]=target;bindings[target]=rec
                if v==root:
                    assert sz==(48 if mode else 56) and edges==({24:ARRAY_DELETE} if mode else {44:M_COPY})
                    assert all((a.startswith("_ZN12FileInstance") if mode else "13_S_copy_chars" in a) for a in aliases)
                    if mode:assert aliases==(["_ZN12FileInstance4KillEv"] if v==0xaac0d4 else ["_ZN12FileInstanceD1Ev","_ZN12FileInstanceD2Ev"])
                else:
                    assert v in base and v in expected and sz==expected[v][0]
                    want=expected[v][1]
                    if None in want:assert list(edges.values())==[want[None]]
                    else:assert edges==want
                    assert aliases==({M_COPY:["_ZNSbIcSt11char_traitsIcEN11ubiservices18ContainerAllocatorIcEEE7_M_copyEPcPKcm"],ASSIGN:["_ZNSt11char_traitsIcE6assignERcRKc"],COPY:["_ZNSt11char_traitsIcE4copyEPcPKcm"],ARRAY_DELETE:["_ZdaPv"],DELETE:["_ZdlPv"]}[v])
                if rankrow:assert len(edges)==len(rankrow["edges"]) and not rankrow["indirect_sites"] and not rankrow["candidate_relocated_adrp_ldr_references"]
                bodies[v]=dict(va=v,name=current[v]["name"],size=sz,aliases=aliases,body_sha256=digest(b),words=words(b),asm=[[x.mnemonic,x.op_str] for x in asm],edges=edges)
                visiting.remove(v)
            visit(root)
            assert set(bodies)==({root,ARRAY_DELETE,DELETE} if mode else {root,M_COPY,ASSIGN,COPY})
            descs[root]=dict(root=root,name=rr["name"],mode=mode,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
    return descs
def replay(d,seed):
    root=d["root"];mode=d["mode"];m=seed//2;bias=0x40000000+((seed&1)<<32)
    n=COUNTS[m] if not mode else 0
    src=BUF+16*(m%4);dst=OBJ+16*(m%4);owned=ARG+16*(m%4) if mode and m%2 else 0
    initial=bytearray((seed*19+j*7)&255 for j in range(160));source=bytes((seed*31+j*13)&255 for j in range(160))
    # Payload is 128 bytes, 16 guard bytes on either side.
    if mode:struct.pack_into("<Q",initial,16,owned);struct.pack_into("<I",initial,24,0x12345678^m)
    before=bytes(initial);wanted=bytearray(before)
    if mode:wanted[16:28]=bytes(12)
    else:wanted[16:16+n]=source[16:16+n]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};imports={};trace=[];reads=set();writes=set();ird=set();iwr=set();slot_reads=set();stack_writes=set();stack_reads=set();events=[];links=[STOP];last=[None];bad=[];resume=[None];entries=[]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for x in dis.disasm(raw,v):assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"]);bstarts={b["va"] for b in d["bodies"]}
    for v,r in bindings.items():
        body(v,r["words"])
        target=r["target_va"] if r["kind"]=="defined_plt" else 0x23000000+v
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],struct.pack("<Q",bias+target))
        if r["kind"]=="import_plt":body(target,["d65f03c0"]);imports[target]=r
    mem(dst-16,before);mem(src-16,source)
    alloc=bytes((seed*11+j*17)&255 for j in range(160))
    if owned:mem(owned-16,alloc)
    live={owned} if owned else set()
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)]
    if mode:args[0]=dst
    else:args[:3]=[dst,src,src+n]
    args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    flags=m<<28;u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=span(dst,8) if mode else span(src,n)
    allowed_wr=(span(dst+8,4)|(span(dst,8) if owned else set())) if mode else span(dst,n)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,length,val,_):
        s=span(at,length)
        if SP-0x100<=at and at+length<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,length))
            else:stack_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):(writes if k==UC_MEM_WRITE else reads).update(s)
        else:fail(("unexpected_access",k,at,length))
    def transition(prev,pc,at):
        op,opargs=code[prev]
        if op in ("b","bl"):
            t=int(opargs[1:],0);assert pc==t
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(opargs.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,length,_):
        pc=at-bias
        try:
            assert length==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in bstarts:
                entries.append(pc)
                if pc==M_COPY or pc==COPY:assert [u.reg_read(regs[i]) for i in range(3)]==[dst,src,n]
                if pc==ASSIGN:assert [u.reg_read(regs[i]) for i in range(2)]==[dst,src]
                if pc in (ARRAY_DELETE,DELETE):assert u.reg_read(regs[0])==owned!=0
            if pc in imports:
                r=imports[pc];sym=r["symbol"];assert not events and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert u.reg_read(regs[16])==bias+r["slot_va"] and u.reg_read(regs[17])==at and u.reg_read(regs[30])==links[-1]
                a,b,c=(u.reg_read(regs[i]) for i in range(3))
                if mode:
                    assert sym=="free" and a==owned and live=={a}
                    # Explicit ownership ledger transition, not allocator
                    # execution. No access to freed storage is admitted.
                    live.remove(a);events.append([1,a,0,0]);ret=0x6a000000+seed*32
                else:
                    assert sym=="memcpy" and [a,b,c]==[dst,src,n] and not span(a,c)&span(b,c)
                    if c:u.mem_write(a,bytes(u.mem_read(b,c)))
                    ird.update(span(b,c));iwr.update(span(a,c));events.append([0,a,b,c]);ret=a
                for j in range(19):u.reg_write(regs[j],0x6a000000+seed*32+j)
                u.reg_write(regs[0],ret)
                resume[0]=links.pop();last[0]=None;u.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(2):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=256)
        assert not bad,(hex(root),seed,bad,trace)
        if resume[0] is None:break
        next_pc=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links and not live
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and [u.reg_read(r) for r in regs][19:]==args[19:]
    assert [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads|ird==allowed_rd and writes|iwr==allowed_wr
    expected_events=([[1,owned,0,0]] if owned else []) if mode else ([] if n==1 else [[0,dst,src,n]])
    expected_entries=([root,ARRAY_DELETE,DELETE] if owned else [root]) if mode else [root,M_COPY,ASSIGN if n==1 else COPY]
    assert events==expected_events and entries==expected_entries,(hex(root),seed,events,entries)
    if mode:
        root_trace=list(range(root,root+24,4))+([root+24,root+28] if owned else [])+list(range(root+32,root+48,4))
        assert [pc for pc in trace if owners[pc]==root]==root_trace
        assert reads==span(dst,8) and writes==allowed_wr and not ird and not iwr
        assert stack_writes==stack_reads==span(SP-32,8)|span(SP-16,16)
    else:
        assert [pc for pc in trace if owners[pc]==root]==list(range(root,root+56,4))
        ct=list(range(M_COPY,M_COPY+32,4))+ (list(range(M_COPY+32,M_COPY+48,4)) if n==1 else list(range(M_COPY+48,M_COPY+64,4)))+list(range(M_COPY+64,M_COPY+72,4))
        assert [pc for pc in trace if owners[pc]==M_COPY]==ct
        assert reads==(span(src,1) if n==1 else set()) and writes==(span(dst,1) if n==1 else set())
        assert ird==(span(src,n) if n!=1 else set()) and iwr==(span(dst,n) if n!=1 else set())
    want_slots=set().union(*(span(bias+r["slot_va"],8) for v,r in bindings.items() if v in trace))
    assert slot_reads==want_slots
    assert bytes(u.mem_read(dst-16,160))==wanted and bytes(u.mem_read(src-16,160))==source
    if owned:assert bytes(u.mem_read(owned-16,160))==alloc
    for s,t in slots.items():assert bytes(u.mem_read(bias+s,8))==struct.pack("<Q",bias+t)
    assert all(a==b or STACK+j in stack_writes for j,(a,b) in enumerate(zip(stack,bytes(u.mem_read(STACK,len(stack))))))
    inputs=[root,seed,bias,n,dst,src,owned,*before,*source]
    result=[len(reads),len(writes),len(ird),len(iwr),len(events),len(live),*bytes(u.mem_read(dst-16,160))]
    return dict(va=root,seed=seed,inputs=inputs,result=result,trace=trace,entries=entries,reads=sorted(reads),writes=sorted(writes),import_reads=sorted(ird),import_writes=sorted(iwr),slot_reads=sorted(slot_reads),stack_reads=sorted(stack_reads),stack_writes=sorted(stack_writes),events=events,gp_in=args,gp_out=[u.reg_read(r) for r in regs],simd=[str(x) for x in q],flags_in=flags,flags_out=u.reg_read(ac.UC_ARM64_REG_NZCV))
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"range_copy_cleanup_fixtures.txt").open("w") as f:
            f.write("gt403-range-copy-cleanup-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"range_copy_cleanup_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
