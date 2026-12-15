#!/usr/bin/env python3
"""HttpStreamEntity complete non-deleting destruction, actual Queue and deque
element/base destruction and primary vptr stores. Valid initialized map with
eight slots, one to three live nodes, empty and nonempty ranges. Typed
nonthrowing node/map allocator-release boundaries only; no actual heap free."""
import argparse,csv,json,pathlib,struct,traceback
import deque_http_destroy as hd
from deque_http_destroy import *
PARENT=16867479786
PARENT_SHA="607ca9e7729b26be8be8a8e1a4b8d30b082a79f12ad88a1525e3d784fa3746ba"
PARENT_SUMMARY="c7ddd1c1eede8d2fe5486dcd2c91612beff5091fc7353d322a0c2e897a7e171a"
INSPECTION=16867470740
INS_SHA="43ee53bd70fbc6e6eb11ad04200ecc61000743cddb4354c6531dcc109e08cc5b"
ROOT=0x16ab474;QUEUE=0x14261dc;FULL=0x1518818;ENTITY=0x141fa7c;REF=rb.REF;OUTER=OBJ-16
ROOTS=(ROOT,ENTITY)
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==214 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6848
    assert summary["verified_union_count"]==30762 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert set(ROOTS)<=defined-base-set(ledger) and FULL in ledger and not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    c,b,oldledger,r,old=hd.read(i)
    assert c==current and b==base and r==rank and all(ledger[v]==row for v,row in oldledger.items())
    data=(i/"libgrowtopia.so").read_bytes()
    d=hd.derive(data,current,base,oldledger,rank,old,0)
    assert d["roots"]=={FULL:2} and all(x["va"] in base|set(ledger) for x in d["bodies"])
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"member-teardown-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and ROOT in ins["roots"]
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    hist={m["va"]:m for g in old["groups"] for m in g["members"]};hist.update({m["va"]:m for m in old["bounded_direct_dependencies"]})
    rows={x["va"]:x for x in ins["bodies"]};dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    assert ROOT in {m["va"] for m in proof.groups[GROUP]["members"]}
    spec={ROOT:({44:QUEUE,52:ENTITY},[72,88,96],20),QUEUE:({16:FULL},[],None),ENTITY:({36:REF},[56],16),REF:({},[48],16)}
    bindings={x["branch_va"]:x for x in d["bindings"]};calls=dict(d["calls"]);bodies={x["va"]:x for x in d["bodies"]}
    for v,(active,skip,ao) in spec.items():
        row=rows[v];raw=proof.exact(saved.get(v) or hist.get(v) or row)
        assert v in ROOTS or v in base|set(ledger)
        assert current[v]["defined_symbol"]=="1" and int(current[v]["symbol_extent_bytes"])==len(raw)==row["size"] and current[v]["name"]==row["name"] and sha(raw)==row["body_sha256"]
        assert [[x.mnemonic,x.op_str] for x in dis.disasm(raw,v)]==row["asm"]
        assert all(a.endswith(("D1Ev","D2Ev")) for a in row["aliases"])
        es={e["offset"]:e["binding"] for e in row["edges"]};assert set(es)==set(active)|set(skip)
        for off,rec in es.items():
            assert rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt" and words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            assert int.from_bytes(raw[off:off+4],"little")&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(int.from_bytes(raw[off:off+4],"little")&0x3ffffff,26)==rec["branch_va"]
            if off in active:
                assert rec["target_va"]==active[off];calls[v+off]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            else:d["dead"].append(v+off)
        if ao is not None:
            rr=saved.get(v) or hist.get(v) or row
            if v!=ENTITY:d["vptrs"][v]=proof.vptr(rr,raw,ao,ao+4)
            else:
                # Abstract-base vtable can be omitted from concrete virtual
                # dispatch tables. Establish exact ELF identity independently.
                ref,=[x for x in rr["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==ao+4]
                aw,lw=struct.unpack_from("<II",raw,ao)
                assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
                imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                got=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
                gp=rb.exact_pointer(image,got,proof.vt);assert gp and gp["binding"]!="external_symbol_identity"
                owner="ubiservices::HttpEntity";sym=gp["symbol"];tab=proof.vt[sym];at=tab["va"]
                assert got==ref["slot"] and sym==ref["symbol"]=="_ZTVN11ubiservices10HttpEntityE" and at==ref["symbol_va"]
                assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner and tab["size"]>=32 and at%8==0
                rt="_ZTI"+sym[4:];types=rb.unique_defined(image,"_ZTI");tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
                assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
                assert tr and tr["binding"]!="external_symbol_identity" and rt in proof.types,(hex(v),"abstract RTTI",tr)
                assert struct.unpack_from("<II",raw,ao+8)==(0x91004021,0xf9000001)
                slots=[]
                for off in (16,24):
                    rel=rb.relocation(image,at+off)
                    if rel is None:
                        assert image.file_bytes(at+off,8)==bytes(8) and not image.overlaps_reloc(at+off,8)
                        slots.append(dict(slot=at+off,zero=True))
                    else:
                        target=image.defined_function(rel,set(symbols))
                        assert target and any(a.endswith(("D0Ev","D1Ev","D2Ev")) and a[:-4] in [x[:-4] for x in rr["aliases"]] for _,a in symbols[target[0]])
                        slots.append(dict(slot=at+off,target=target[0]))
                d["vptrs"][v]=dict(owner=owner,got=got,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,abstract_destructor_slots=slots,store_offset=ao+12)
        if v==ROOT:
            proof.new(saved[v]);assert len(raw)==112 and rb.normalized(raw,20,24,list(es))==GROUP and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume" and row["asm"][10]==["add","x0, x0, #0x10"]
        if v==QUEUE:assert len(raw)==28 and row["asm"][3]==["ldr","x0, [x29, #0x18]"]
        if v==ENTITY:
            proof.new(saved.get(v) or hist.get(v) or row);assert len(raw)==68 and es[56]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
        if v==REF:assert len(raw)==60 and es[48]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
        bodies[v]=dict(va=v,name=row["name"],size=len(raw),aliases=row["aliases"],body_sha256=sha(raw),words=words(raw),edges=[dict(e,kind="call") for e in row["edges"]])
    d["paths"]=[proof.path(d["vptrs"][a]["rtti"],d["vptrs"][b]["rtti"]) for a,b in ((ROOT,ENTITY),(ENTITY,REF))]
    assert all(d["paths"])
    d.update(roots={ROOT:2,ENTITY:2},bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),dead=sorted(set(d["dead"])))
    return d
def replay(d,root,kind,seed):
    lane=d["lane"];_,_,_,_,_,stride,ptrs,member=ROWS[lane];n=512//stride;sw=stride//8;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    ranges=((0,0),(2,3),(3,4),(n-1,n-1),(n-2,n),(n-1,n+1),(n-3,n+3),(n-2,2*n+2),(n-1,2*n),(0,n-1),(n+1,n+3),(2*n+1,2*n+2),(n+2,n+2),(n-2,2*n+1),(n-1,n),(2*n,2*n+2))
    lo,hi=ranges[mode];assert 0<=lo<=hi<3*n
    cut=lo+(hi-lo)//2 if kind==3 else lo
    if kind==5:lo=mode%(3*n);hi=lo+1;cut=lo
    start=cut if kind==3 else lo
    def it(i):
        j,k=divmod(i,n);return [BLOCKS[j]+k*stride,BLOCKS[j],BLOCKS[j]+n*stride,MAP+8*(j+2)]
    assert root in ROOTS and kind==2
    initobj=[MAP,8,*it(lo),*it(hi)]
    mapwords=[0]*8
    for j in range(lo//n,hi//n+1):mapwords[j+2]=BLOCKS[j]
    initial_outer=[bias+d["vptrs"][root]["point"],0]
    regions={OUTER:pack(initial_outer+initobj),A:pack(it(cut)),B:pack(it(hi)),MAP:pack(mapwords)}
    vp=bias+d["vptrs"][member]["point"] if member else 0
    finalvp=bias+d["vptrs"][rb.REF]["point"] if member else 0
    initial=[];count=[2,3,7]
    for j in range(3*n):
        row=[(seed*0x100000001+j*0x9e3779b9+k*0x71234567)&MASK for k in range(sw)]
        if member:row[1]=vp
        for p in ptrs:
            v=0 if mode in (0,3,12) or (j+p//8+mode)%4==0 else CTRL[(j+p//8+mode)%3]
            row[p//8]=v
            if v:count[CTRL.index(v)]+=1
        initial.extend(row)
    for j,p in enumerate(BLOCKS):regions[p]=pack(initial[j*n*sw:(j+1)*n*sw])
    for p,c in zip(CTRL,count):
        q=bytearray((seed+j*11)&255 for j in range(32));struct.pack_into("<I",q,8,c);regions[p]=bytes(q)
    want={p:bytearray(b) for p,b in regions.items()}
    rd=set();wr=span(OUTER,8);expected=[];released=set()
    finalouter=bias+d["vptrs"][REF]["point"]
    struct.pack_into("<Q",want[OUTER],0,finalouter)
    if kind==0:rd=span(A,32)|span(B,32)
    elif kind==1:
        rd=span(A,8)|span(A+24,8)|span(B,8)|span(B+24,8)
        if start//n!=hi//n:rd|=span(A+16,8)|span(B+8,8)
    elif kind==2:rd=span(OBJ,80)
    elif kind==3:rd=span(A,32)|span(OBJ+48,32)
    elif kind==4:rd=span(OBJ+16,64)
    if kind!=5:
        for j in range(start//n+1,hi//n):rd|=span(MAP+8*(j+2),8)
    if kind==2:
        for j in range(lo//n,hi//n+1):rd|=span(MAP+8*(j+2),8);expected.append([1,OBJ,BLOCKS[j],n])
        expected.append([3,SP-0x30-0x20-0x70-0x28,MAP,8])
    if kind in (3,4):
        for j in range(start//n+1,hi//n+1):rd|=span(MAP+8*(j+2),8);expected.append([1,OBJ,BLOCKS[j],n])
        wr|=span(OBJ+48,32);want[OBJ][48:80]=pack(it(start))
    order=list(range(start,hi)) if start//n==hi//n or kind==5 else list(range((start//n+1)*n,(hi//n)*n))+list(range(start,(start//n+1)*n))+list(range((hi//n)*n,hi))
    if root==ENTITY:rd=set();expected=[];order=[]
    elem_events=[];smart_events=[];dec_events=[]
    for j in order:
        block,k=divmod(j,n);p=BLOCKS[block];off=k*stride
        elem_events.append(p+off+(8 if kind==5 else 0))
        if member:wr|=span(p+off+8,8);struct.pack_into("<Q",want[p],off+8,finalvp)
        for o in ptrs:
            at=p+off+o;smart_events.append(at);rd|=span(at,8);wr|=span(at,8);struct.pack_into("<Q",want[p],off+o,0)
            q=initial[j*sw+o//8]
            if q:
                dec_events.append(q);rd|=span(q+8,4);wr|=span(q+8,4)
                c,=struct.unpack_from("<I",want[q],8);assert c>=2;struct.pack_into("<I",want[q],8,c-1)
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]};allbounds=dict(d["boundaries"])
    active=set();todo=[root];bindings={};calls={};boundaries={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            site=t+e["offset"]
            if site not in allcalls:continue
            b=allbindings[allcalls[site]];calls[site]=b["branch_va"];bindings[b["branch_va"]]=b
            if site in allbounds:boundaries[site]=allbounds[site]
            else:todo.append(b["target_va"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None];elements=[];smart=[];dec=[];vptr_events=[];entries=[]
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
    for v in sorted(active):body(v,bodies[v]["words"])
    targets={}
    for site,e in boundaries.items():
        b=e["body"];v=b["va"]
        if v not in targets:body(v,b["words"][:1]);targets[v]=e
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
    vptr_slots={}
    for v,p in d["vptrs"].items():
        if v in active:
            assert p["got"] not in slots;slots[p["got"]]=p["table"];vptr_slots[v+p["store_offset"]-8]=p["got"]
    for s,t in slots.items():mem(bias+s,(bias+t).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(OUTER,)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if s&released:fail(("access_after_release",k,at,size));return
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
            assert pc not in d["dead"]
            if pc in (ROOT,QUEUE,FULL,ENTITY,REF):
                entries.append([pc,uc.reg_read(regs[0])])
            for v,q in d["vptrs"].items():
                if pc==v+q["store_offset"]:
                    assert uc.reg_read(regs[0])==OUTER and uc.reg_read(regs[1])==bias+q["point"]
                    vptr_events.append([pc,uc.reg_read(regs[1])])
            if pc==d["element"]:elements.append(uc.reg_read(regs[1]))
            if pc in d["smarts"]:smart.append(uc.reg_read(regs[0]))
            if pc==bs.DECREF:dec.append(uc.reg_read(regs[0]))
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)];assert [k,x,y,z]==plan,([k,x,y,z],plan)
                assert elements==elem_events and smart==smart_events and dec==dec_events
                events.append([k,x,y,z]);released.update(span(y,z*(stride if k==1 else 8)))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],0);resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=100000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert entries==([[ROOT,OUTER],[QUEUE,OBJ],[FULL,OBJ]] if root==ROOT else [])+[[ENTITY,OUTER],[REF,OUTER]]
    assert vptr_events==[[v+d['vptrs'][v]['store_offset'],bias+d['vptrs'][v]['point']] for v in ((ROOT,ENTITY,REF) if root==ROOT else (ENTITY,REF))]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(sorted(reads^rd),sorted(writes^wr))
    assert trace.count(root)==1 and elements==elem_events and smart==smart_events and dec==dec_events,(elements,elem_events,smart,smart_events,dec,dec_events)
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings),*(span(bias+vptr_slots[p],8) for p in trace if p in vptr_slots))
    assert all(bytes(u.mem_read(p,len(b)))==want[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,kind,n,sw,lo,hi,cut,int(bool(member)),finalvp,len(ptrs),*ptrs,OBJ,MAP,SP,*BLOCKS,*CTRL,*count,*initial_outer,finalouter,*initobj,*initial]
    result=unpack(bytes(u.mem_read(OUTER,96)))+[x for p in BLOCKS for x in unpack(bytes(u.mem_read(p,n*stride)))]+[struct.unpack("<I",bytes(u.mem_read(p+8,4)))[0] for p in CTRL]+[len(events),*[x for e in events for x in e],len(elements),*elements]
    return dict(va=root,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,elements=elements,smart=smart,dec=dec,entries=entries,vptr_events=vptr_events)
def generate(a):
    a.out.mkdir()
    try:
        d=derive(a.inputs)
    except Exception:
        (a.out/"http_stream_destroy_structural_failure.txt").write_text(traceback.format_exc())
        raise
    cases=[];models=[];rejected=[]
    with (a.out/"http_stream_destroy_fixtures.txt").open("w") as f:
        f.write("gt403-http-stream-destroy-v1\n")
        for v,k in d["roots"].items():
            try:batch=[replay(d,v,k,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,descriptor=d,models=models,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"http_stream_destroy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==len(d["roots"]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);generate(p.parse_args())
