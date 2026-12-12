#!/usr/bin/env python3
"""Empty custom string construction, String::InternalContent, default String,
HttpHeader, HttpResponse and typed HttpResponse storage. Exact original
sentinel, map header and typed vtables, successful bounded allocator imports.
No network I/O, arbitrary map contents, nonempty fill construction, unwind,
actual concurrent execution or terminal object lifetime claims."""
from async_private_construction import *
import string_error_constructors as se
import typed_async_storage as ts
import typed_async_dependency_inspection as ti
EMPTY=0x15b5a68
CONTENT=0x14471ac
DEFAULT_STRING=0x14432b4
HEADER=0x14b21d8
RESPONSE=0x14b2958
STORAGE=0x1570314
ROOTS={EMPTY:0,CONTENT:1,DEFAULT_STRING:2,HEADER:3,RESPONSE:4,STORAGE:5}
DEAD={EMPTY:[128,152,164,176,184,204],CONTENT:[84,92],DEFAULT_STRING:[120,128],HEADER:[92,100],RESPONSE:[104,112],STORAGE:[68,76],0x1514c7c:[48]}
CATALOG=16640118330
def current170(path):
    s=load_json(path/"catalog-summary.json","a24fb98a08caf4ffe8b67ad0a4fafa13aeace16b8ca8996201f11c0c0df5c7f8")
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==27904
    inv=path/"native-functions.tsv";assert digest(inv.read_bytes())=="9c2b449c885de7edfbced70745ea434a8e9b749d9db2961f5275440c72d8441a"
    with inv.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,typed,current,current_old,leaf,calls):
    ds,_,raw,edges,slots,bindings,proof=se.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old)
    assert strings["common"]==canon(proof) and not strings["rejected"] and {m["va"] for m in strings["models"]}==set(ds)
    for m in strings["models"]:
        v=m["va"];assert m["descriptor"]==canon(ds[v]) and m["body_sha256"]==digest(raw[v]) and m["native_cases"]==16
    assert canon(ti.scan(data,rank,current_old))==typed
    image,text,symbols=cs.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current);types=unique_defined(image,"_ZTI")
    rows={r["va"]:r for r in inspection["bodies"]};rows.update({r["va"]:r for r in typed["bodies"]})
    lm={m["va"]:m for m in leaf};cm={m["va"]:m for m in calls}
    def exact(v):
        if v in rows:
            r=rows[v];b=p.exact(r);assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        else:
            m=cm.get(v) or lm[v];b=image.file_bytes(v,m["size"])
            assert {s for s,_ in symbols[v]}=={len(b)} and sorted(a for _,a in symbols[v])==m["aliases"]
            assert 4<=len(b)<=1024 and len(b)%4==0 and text[3]<=v<v+len(b)<=text[3]+text[5] and v+len(b)<=mc.NEXT_START.get(v,v+len(b))
            assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
            assert current[v]["machine_lift"]
        if v in raw:assert raw[v]==b
        raw[v]=b;return b
    def point(v,owner):
        ao=28;b=exact(v);aw,lw=struct.unpack_from("<II",b,ao)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        gp=exact_pointer(image,slot,p.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];at=p.vt[sym]["va"];assert ed.virt.demangle([sym])[sym]=="vtable for "+owner and p.vt[sym]["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        ref,=[x for x in rows[v]["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==ao+4]
        assert ref["slot"]==slot and ref["symbol"]==sym and ref["symbol_va"]==at
        assert slot not in slots or slots[slot]==at;slots[slot]=at
        return dict(owner=owner,got=slot,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,load=v+ao+4)
    ip=point(CONTENT,"ubiservices::String::InternalContent");rp=point(RESPONSE,"ubiservices::HttpResponse");tp=point(STORAGE,"ubiservices::AsyncResult<ubiservices::HttpResponse>::InternalResult")
    assert ip["point"]==ds[STRING]["internal_point"]
    ref=proof["prior_cow"]["ref"];paths=[p.path(q["rtti"],ref["rtti"]) for q in (ip,tp)];assert all(paths)
    for v in ROOTS:p.new(rows[v])
    # Original normal-path graph, including exact stateless constructor
    # helpers from historical machine manifests. The allocator core was
    # independently re-derived above. Dead branches are excluded by site.
    models={};shared_bodies=set()
    for v,k in ROOTS.items():
        seen=set();pending=[v];dead=[]
        while pending:
            own=pending.pop()
            if own in seen or own in CORE:continue
            seen.add(own);b=exact(own);n=current[own]
            if own not in ROOTS:assert n["machine_lift"] or n["semantic_model"],(hex(own),n["name"])
            for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
                off=i*4;site=own+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
                if w&0x7c000000!=0x14000000:continue
                branch=site+4*lift.sign_value(w&0x3ffffff,26)
                if own<=branch<own+len(b):continue
                assert w&0xfc000000==0x94000000
                rec=mc.STUBS[branch]
                if own in rows:
                    e,=[e for e in rows[own]["edges"] if e["offset"]==off];assert e["binding"]==rec
                if off in DEAD.get(own,[]):dead.append(site);continue
                assert rec["kind"]=="defined_plt" and rec["target_va"] in symbols and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                t=rec["target_va"];stub=image.file_bytes(branch,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
                if branch in raw:assert raw[branch]==stub
                raw[branch]=stub;assert branch not in bindings or bindings[branch]==rec;bindings[branch]=rec
                assert site not in edges or edges[site]==branch;edges[site]=branch
                assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==t;slots[rec["slot_va"]]=t
                pending.append(t)
        shared_bodies|=seen
        models[v]=dict(kind=k,closure=sorted(seen),dead_sites=sorted(dead),internal_point=ip["point"],internal_got=ip["got"],response_point=rp["point"],storage_point=tp["point"],ref_got=ref["got"],vptr_loads=[(x["load"],x["got"]) for x in (rp,tp)])
    assert all(v in raw for v in ROOTS)
    return models,{v:rows[v] for v in ROOTS},raw,edges,slots,bindings,dict(prior_string=proof,points=[ip,rp,tp],rtti_paths=paths,closure=[dict(va=v,size=len(raw[v]),body_sha256=digest(raw[v]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]) for v in sorted(shared_bodies)])
def fixture(va,d,seed,raw,edges,slots,bindings):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    heap=HEAP+(seed%4)*8;sent=bias+SENT;internal=heap+24;reentrant=mode in (4,6)
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(128))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,0x40c00000,4);put(node,40,4000+seed)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),sent:bytes(32)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];allocations=[]
    def store(p,v,n=8):
        at=HEAP if HEAP<=p<p+n<=HEAP+256 else HANDLE
        assert at<=p<p+n<=at+len(expected[at])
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
    def content(p,adopted):
        store(p,bias+d["internal_point"]);store(p+8,int(adopted),4);store(p+16,sent+24)
    def string(p):
        allocate();content(internal,True);store(p,internal);rd.update(span(internal+8,4)|span(p,8))
    def header(p):
        m=p+8
        store(m+8,0,4);store(m+16,0);store(m+24,m+8);store(m+32,m+8);store(m+40,0)
        string(p+0x38)
    def response(p):
        store(p,bias+d["response_point"]);header(p+8);store(p+0x48,0,4);store(p+0x4c,0,4);store(p+0x50,0);rd.update(span(p+0x50,8))
    if kind==1:content(HANDLE,False)
    elif kind==2:string(HANDLE)
    elif kind==3:header(HANDLE)
    elif kind==4:response(HANDLE)
    elif kind==5:
        store(HANDLE,bias+d["storage_point"]);store(HANDLE+8,0,4);response(HANDLE+16)
    args=[0,seed*13&255,HANDLE+112] if kind==0 else [HANDLE]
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
        if pc==EMPTY and uc.reg_read(regs[0])!=0:return fail(("not_empty",seed))
        if pc==0x1406290 and uc.reg_read(regs[0])!=internal:return fail(("inc_receiver",seed))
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
    assert trace.count(EMPTY)==1 and trace.count(CREATE)==trace.count(F)==0
    assert trace.count(CONTENT)==int(kind>=1) and trace.count(DEFAULT_STRING)==int(kind>=2)
    assert trace.count(HEADER)==int(kind>=3) and trace.count(RESPONSE)==int(kind>=4) and trace.count(STORAGE)==int(kind==5)
    assert trace.count(A)==trace.count(0x1406290)==trace.count(0x122962c)==int(kind>=2)
    assert trace.count(0x1562420)==int(kind>=4)
    if kind==0:assert u.reg_read(regs[0])==sent+24
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc==CONTENT+32:expected_slots|=span(bias+d["internal_got"],8)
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
    vals=[va,seed,kind,bias,heap,int(reentrant),bias+d["internal_point"],bias+d["response_point"],bias+d["storage_point"],*[x for b in regions.values() for x in b]]
    out=[sent+24 if kind==0 else 0,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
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
    desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,alloc,cow.current(a.old),strings,typed,current170(a.current170),ts.current169(a.current),leaf,calls)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"http-default-construction-fixtures.txt").open("w") as f:
        f.write("gt403-http-default-construction-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="HttpDefaultConstructionModel::"+("EmptyRep","Content","String","Header","Response","Storage")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,typed_artifact=16638981106,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"http-default-construction-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==6 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","current","current170","old","inspection","closure","fde","dependencies","atomic","previous","allocation","strings","leaf","calls","typed","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
