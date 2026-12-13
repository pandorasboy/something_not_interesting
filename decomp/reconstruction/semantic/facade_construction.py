#!/usr/bin/env python3
"""Initialized FacadeInternal/ProfileClient lookup, null-populations header
and FacadeInterface construction. Execute exact normal original bodies,
typed pointer/refcount operations and singleton relocation, then the original
empty String allocation closure. Initialized disjoint synthetic regions,
null/non-null session/population controls, nonoverflowing positive counts.
No lazy client creation, nonempty populations, real global state, network
operation, concurrent mutation or unwind equivalence."""
from http_default_construction import *
import http_default_construction as hd
CLIENT=0x1521f1c
POP_HEADER=0x14a8d0c
FACADE=0x14a929c
SINGLETON_SLOT=31424648
SINGLETON=32643056
FAC=0xd10100
MANAGER=0xd20100
PROFILE=0xd30100
INSTANCES=0xd40100
SESSION=0xd50100
POPULATION=0xd60100
ROOTS={CLIENT:0,POP_HEADER:1,FACADE:2}
GRAPH={
 CLIENT:{28:0x156d3d4,192:0x156d42c},
 POP_HEADER:{32:0x1541bc8,60:hd.DEFAULT_STRING},
 FACADE:{28:0x151ff40,44:0x1454afc,56:0x1541d1c,68:0x1414ee0,80:0x1541d54,96:0x1454cf0,108:POP_HEADER},
 0x151ff40:{48:0x1406290,60:0x15608cc},
 0x1454afc:{20:0x15218a4},
 0x1541d1c:{28:0x15938b0,44:0x1565830},
 0x1541d54:{28:0x156076c,44:0x156034c},
 0x1454cf0:{24:CLIENT},
 0x15938b0:{124:0x140614c},
 0x156076c:{124:0x140614c},
}
DEAD={
 CLIENT:[60,72,80,132,148,164,176,184,216,236,244],
 POP_HEADER:[72,92,96,112,124,132,180,188,200,212,232,244,256,268,276,284,296,304,312,328,348,360,364,380,392,416,428,444,460,476,484],
 FACADE:[128,148,164,172],
}
def derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,typed,current,current_old,leaf,calls,http):
    hd_desc,_,raw,edges,slots,bindings,proof=hd.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,typed,current,current_old,leaf,calls)
    assert http["common"]==canon(proof) and not http["rejected"] and {m["va"] for m in http["models"]}==set(hd_desc)
    for m in http["models"]:
        v=m["va"];assert m["descriptor"]==canon(hd_desc[v]) and m["body_sha256"]==digest(raw[v]) and m["native_cases"]==16
    image,text,symbols=cs.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    rows={r["va"]:r for r in typed["bodies"]};models={};shared_bodies=set()
    for v in ROOTS:p.new(rows[v])
    for v,k in ROOTS.items():
        seen=set();pending=[v];dead=[]
        while pending:
            own=pending.pop()
            if own in seen:continue
            if own==hd.DEFAULT_STRING:
                seen.update(hd_desc[own]["closure"]);dead.extend(hd_desc[own]["dead_sites"]);continue
            if own in hd_desc[hd.DEFAULT_STRING]["closure"]:continue
            seen.add(own);r=rows[own];b=p.exact(r);assert not r["indirect"] and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
            if own not in ROOTS:assert current[own]["machine_lift"] or current[own]["semantic_model"]
            if own in raw:assert raw[own]==b
            raw[own]=b
            es={e["offset"]:p.binding(r,b,e["offset"]) for e in r["edges"]};active=GRAPH.get(own,{})
            assert set(es)==set(active)|set(DEAD.get(own,[])),(hex(own),set(es),set(active))
            for off,rec in es.items():
                if off not in active:dead.append(own+off);continue
                t=active[off];assert rec["kind"]=="defined_plt" and rec["target_va"]==t and rec["symbol"] in [a for _,a in symbols[t]]
                at=rec["branch_va"];stub=image.file_bytes(at,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
                if at in raw:assert raw[at]==stub and bindings[at]==rec
                raw[at]=stub;bindings[at]=rec;edges[own+off]=at
                assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==t;slots[rec["slot_va"]]=t
                pending.append(t)
        shared_bodies|=seen
        d=dict(hd_desc[hd.DEFAULT_STRING]);d.update(kind=k,closure=sorted(seen),dead_sites=sorted(set(dead)))
        models[v]=d
    v=0x1414ee0;b=raw[v]
    aw,lw,deref,ret=struct.unpack("<4I",b)
    assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0xf9400000 and deref==0xf9400000 and ret==0xd65f03c0
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((v)&~4095)+(imm<<12)+8*((lw>>10)&4095)==SINGLETON_SLOT
    rel=relocation(image,SINGLETON_SLOT);assert rel and rel.kind==1025 and rel.addend==0
    sym=image.symbols[rel.symbol];assert sym["section"]!=0 and sym["va"]==SINGLETON and sym["name"]=="_ZN11ubiservices16InstancesManager10s_instanceE" and image.segment(SINGLETON,8)
    ref,=[r for r in rows[v]["candidate_relocated_adrp_ldr_references"] if r["load_offset"]==4]
    assert ref["slot"]==SINGLETON_SLOT and ref["symbol_va"]==SINGLETON and ref["symbol"]==sym["name"]
    assert SINGLETON_SLOT not in slots or slots[SINGLETON_SLOT]==SINGLETON;slots[SINGLETON_SLOT]=SINGLETON
    return models,{v:rows[v] for v in ROOTS},raw,edges,slots,bindings,dict(http_common=proof,singleton=dict(slot=SINGLETON_SLOT,target=SINGLETON,symbol=sym["name"],relocation_type=rel.kind,symbol_index=rel.symbol),active_graph=GRAPH,excluded_edges=DEAD,closure=[dict(va=v,size=len(raw[v]),body_sha256=digest(raw[v]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]) for v in sorted(shared_bodies)])
def fixture(va,d,seed,raw,edges,slots,bindings):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    heap=HEAP+(seed%4)*8;sent=bias+SENT;internal=heap+24;reentrant=mode in (4,6)
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(128))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,0x40c00000,4);put(node,40,4000+seed)
    facade=bytearray((seed*19+i*11)&255 for i in range(208));manager=bytearray((seed*13+i*9)&255 for i in range(112));profile=bytearray((seed*7+i*3)&255 for i in range(72));instances=bytearray((seed*5+i*17)&255 for i in range(256));session=bytearray((seed*7+i*11)&255 for i in range(32));population=bytearray((seed*17+i*3)&255 for i in range(32))
    session_ptr=SESSION if mode&1 else 0;pop_ptr=POPULATION if mode&2 else 0
    count=(1,3,7,17,99,0x7ffffffb,0x7ffffffc,0x7ffffffe)[mode]
    put(facade,8,count,4);put(facade,0x60,PROFILE);put(facade,0xc0,MANAGER)
    put(manager,0x60,session_ptr);put(profile,0x28,0);put(instances,0xf0,pop_ptr)
    put(session,8,count,4);put(population,8,count,4)
    singleton=bias+SINGLETON
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),sent:bytes(32),FAC:bytes(facade),MANAGER:bytes(manager),PROFILE:bytes(profile),INSTANCES:bytes(instances),SESSION:bytes(session),POPULATION:bytes(population),singleton:INSTANCES.to_bytes(8,"little")}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];allocations=[]
    def store(p,v,n=8):
        at,=[a for a,x in expected.items() if a<=p<p+n<=a+len(x)]
        put(expected[at],p-at,v,n);wr.update(span(p,n))
    def allocate():
        size=24;total=size+28;h=heap
        allocations.append((h,size));events.extend([(1,bias+MUTEX,0,0,0),(2,total,0,0,h),(3,h,0,24,h),(5,bias+MUTEX,0,0,0)])
        for off,val,n in ((0,h,8),(8,total,4),(12,4,4),(16,0x40c00000,4),(20,0,4)):store(h+off,val,n)
        rd.update(span(bias+G,32));wr.update(span(bias+G,24))
        for off,inc in ((0,1),(8,1),(16,size)):put(expected[bias+G],off,get(g,off)+inc)
        rd.update(span(h+8,4)|span(COUNTER+36,1))
        if reentrant:
            rd.update(span(COUNTER+32,4));wr.update(span(COUNTER+32,4));put(expected[COUNTER],32,get(counter,32,4)+size+4,4)
        else:
            rd.update(span(h+12,8)|span(COUNTER+56,8)|span(NODE+16,8)|span(NODE+32,4)|span(NODE+40,8))
            wr.update(span(COUNTER+36,1)|span(NODE+40,8));put(expected[NODE],40,get(node,40)+size)
    def retain(p):
        if p:rd.update(span(p+8,4));store(p+8,count+1,4)
    if kind==0:
        rd|=span(FAC+0x60,8)
        args=[FAC,FAC+0x60]
    else:
        dest=HANDLE if kind==1 else HANDLE+24
        if kind==2:
            retain(FAC);store(HANDLE,FAC)
            rd|=span(HANDLE,8)|span(FAC+0xc0,8)|span(MANAGER+0x60,8)|span(HANDLE+8,8)|span(singleton,8)|span(INSTANCES+0xf0,8)|span(HANDLE+16,8)|span(FAC+0x60,8)
            retain(session_ptr);retain(pop_ptr);store(HANDLE+8,session_ptr);store(HANDLE+16,pop_ptr)
        allocate();store(internal,bias+d["internal_point"]);store(internal+8,1,4);store(internal+16,sent+24);store(dest,internal)
        rd|=span(internal+8,4)|span(dest,8)|span(PROFILE+0x28,8)
        args=[PROFILE+0x28] if kind==1 else [HANDLE,FAC]
    result=PROFILE if kind==0 else HANDLE if kind==1 else 0
    # Isolated original instruction execution; only permitted roots/core/PLT
    # are executable. No raw image mapping or external allocator execution.
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owner={};ep={};slot_bytes=set();stack_writes=set();reads=set();writes=set();slot_reads=set();trace=[];actual_events=[];copy_events=[];length_events=[];bad=[];freed=set();links=[STOP];last=[None]
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    for p,b in regions.items():mem(p,b)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    # Only current root + common dependency code, not other family members.
    for p in sorted(CORE|set(d["closure"])|set(bindings)):
        b=raw[p];mem(bias+p,b)
        for i,(word,) in enumerate(struct.iter_unpack("<I",b)):code[p+4*i]=word;owner[p+4*i]=p
    for p,value in slots.items():mem(bias+p,(bias+value).to_bytes(8,"little"));slot_bytes|=span(bias+p,8)
    for p,rec in bindings.items():
        if rec["kind"]=="import_plt":
            q=0x23000000+p;mem(bias+q,b"\xc0\x03\x5f\xd6");ep[q]=rec;code[q]=0xd65f03c0
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+i+seed for i in range(19,30)}
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    if kind==1:u.reg_write(regs[8],HANDLE)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(regs[30],STOP)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if s&freed:return fail(("post_free",hex(at),n))
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",hex(at),n))
            return
        if k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s);return
        allow=wr if k==UC_MEM_WRITE else rd
        if not s<=allow:return fail(("unexpected_access",k,hex(at),n,hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias)))
        (writes if k==UC_MEM_WRITE else reads).update(s)
    def insn(uc,at,n,_):
        pc=at-bias
        if pc not in code or n!=4 or pc in FORBIDDEN:return fail(("forbidden_pc",hex(pc)))
        w=code[pc];prev=last[0]
        if prev is not None:
            pw=code[prev]
            if pw&0x7c000000==0x14000000:
                target=prev+4*lift.sign_value(pw&0x3ffffff,26)
                if pc!=target or (pw&0x80000000 and edges.get(prev)!=target):return fail(("direct_edge",hex(prev),hex(pc)))
                if pw&0x80000000:links.append(bias+prev+4)
            elif pw==0xd65f03c0:
                if not links or at!=links.pop():return fail(("return",hex(prev),hex(pc)))
            elif pw&0xfffffc1f==0xd61f0000:
                p=owner[prev];rec=bindings.get(p)
                if not rec or prev!=p+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_edge",hex(prev),hex(pc)))
            else:
                op=lift.decode(pw)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_edge",hex(prev),hex(pc)))
                elif pc!=prev+4:return fail(("nonsequential",hex(prev),hex(pc)))
        trace.append(pc);last[0]=pc
        if pc==A:
            if [uc.reg_read(regs[j])&0xffffffff for j in range(4)]!=[24,4,0,0x40c00000]:return fail(("alloc_forward",seed))
        if pc==0x151cf48 and [uc.reg_read(regs[j]) for j in range(6)]!=[24,4,2,0x40c00000,bias+0x187e340,0x25]:return fail(("typed_alloc_arguments",seed))
        if pc==hd.EMPTY and uc.reg_read(regs[0])!=0:return fail(("not_empty",seed))
        if pc==0x1406290:
            want=FAC if kind==2 and trace.count(0x1406290)==1 else internal
            if uc.reg_read(regs[0])!=want:return fail(("inc_receiver",seed,want))
        if pc==CLIENT and [uc.reg_read(regs[j]) for j in range(2)]!=[FAC,FAC+0x60]:return fail(("client_arguments",seed))
        if pc==POP_HEADER and (uc.reg_read(regs[0]),uc.reg_read(regs[8]))!=(PROFILE+0x28,HANDLE if kind==1 else HANDLE+24):return fail(("header_arguments",seed))
        if pc==hd.DEFAULT_STRING and uc.reg_read(regs[0])!=(HANDLE if kind==1 else HANDLE+24):return fail(("string_receiver",seed))
        if pc not in ep:return
        rec=ep[pc];lr=uc.reg_read(regs[30]);site=lr-bias-4
        if site not in IMPORTS or IMPORTS[site][1:]!=(rec["symbol"],rec["branch_va"]) or trace[-5:-1]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("import_identity",hex(pc),hex(site)))
        if len(actual_events)>=len(events):return fail(("extra_import",site))
        id,x,y,z,r=events[len(actual_events)]
        if id!=IMPORTS[site][0] or uc.reg_read(regs[0])!=x:return fail(("import_argument",id,x,uc.reg_read(regs[0])))
        if id==3:
            if (uc.reg_read(regs[1]),uc.reg_read(regs[2]))!=(y,z) or not span(x,z)<=wr:return fail(("memset_arguments",x,y,z))
            uc.mem_write(x,bytes(z));writes.update(span(x,z))
        if id==4:return fail(("unexpected_terminal_release",site))
        actual_events.append((id,x,y,z,r));uc.reg_write(regs[0],r)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,insn)
    u.emu_start(bias+va,STOP,count=16384)
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events and not set(trace)&set(d["dead_sites"])
    assert trace.count(CLIENT)==int(kind!=1) and trace.count(POP_HEADER)==int(kind!=0) and trace.count(FACADE)==int(kind==2)
    assert trace.count(hd.DEFAULT_STRING)==trace.count(hd.CONTENT)==trace.count(hd.EMPTY)==int(kind!=0)
    assert trace.count(A)==int(kind!=0) and trace.count(F)==0
    assert trace.count(0x1414ee0)==int(kind==2)
    assert trace.count(0x1406290)==int(kind!=0)+int(kind==2)
    assert trace.count(0x140614c)==(int(bool(session_ptr))+int(bool(pop_ptr)) if kind==2 else 0)
    if kind!=2:assert u.reg_read(regs[0])==result
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc==hd.CONTENT+32:expected_slots|=span(bias+d["internal_got"],8)
        if pc==0x1414ee4:expected_slots|=span(bias+SINGLETON_SLOT,8)
        for site,slot in d["vptr_loads"]:
            if pc==site:expected_slots|=span(bias+slot,8)
        if pc==cow.REF+28:expected_slots|=span(bias+d["ref_got"],8)
        if pc in (0x15b5b4c,):expected_slots|=span(bias+SENT_SLOT,8)
        if pc==0x155ea08:expected_slots|=span(bias+TERMINAL_SLOT,8)
        if pc in (0x1401118,0x1401128,0x14011a0,0x14011b0):expected_slots|=span(bias+0x1df9270,8)
        if pc in (0x1401134,0x1401144):expected_slots|=span(bias+0x1dfc260,8)
        if pc in (0x1401154,0x1401164):expected_slots|=span(bias+0x1dfd400,8)
        if pc in (0x1401b04,0x1401cc0):expected_slots|=span(bias+0x1dff458,8)
    assert slot_reads==expected_slots
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in expected.items())
    vals=[va,seed,kind,bias,heap,int(reentrant),bias+d["internal_point"],*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA)
    prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA)
    extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    dep=load_json(a.dependencies/"string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    atomic=load_json(a.atomic/"string-cow-atomic-inspection.json",cow.ATOMIC_SHA)
    prev=load_json(a.previous/"custom-cow-string-families-evidence.json","53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c")
    alloc=load_json(a.allocation/"custom-string-allocation-evidence.json","4ae246b7a2b5fde47c57c5ba4e7b746763d3ce08855e8e7cca8add974e6120dc")
    strings=load_json(a.strings/"string-error-constructors-evidence.json","13383a0220d91a24c649ae83acb6f0ce998ae707f85600e1962c20a2a8b30b46")
    leaf=load_json(a.leaf/"manifest.json","4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303")
    calls=load_json(a.calls/"closure-manifest.json","b8a8048ed388327a7a8d7d6f9fe0b241b4ba0ecf18df325f4469aec02b2a6699")
    typed=load_json(a.typed/"typed-async-dependency-inspection.json",ts.TYPED_SHA)
    http=load_json(a.http/"http-default-construction-evidence.json","1ef336f408e1dd28e2ad929d7e64ab0d115b4224a0f7b98d6a506a8d9088b163")
    desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,alloc,cow.current(a.old),strings,typed,hd.current170(a.current170),ts.current169(a.current),leaf,calls,http)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"facade-construction-fixtures.txt").open("w") as f:
        f.write("gt403-facade-construction-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="FacadeConstructionModel::"+("GetInitializedClient","NullPopulationsHeader","Construct")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=hd.CATALOG,inspection_artifact=INSPECTION,typed_artifact=16638981106,http_artifact=16641985722,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"facade-construction-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==3 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","current","current170","old","inspection","closure","fde","dependencies","atomic","previous","allocation","strings","leaf","calls","typed","http","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
