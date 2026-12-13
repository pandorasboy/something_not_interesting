#!/usr/bin/env python3
"""Normal-return typed job destructor forwarding and exact auto_ptr dispatch.
Original job/derived job, HTTP-result and FacadeInterface wrappers execute.
Member and already verified JobAsyncWait/base teardown are explicit typed
nonmutating boundaries; exact primary virtual D0 slots, not real deletion.
No ownership, lifetime, actual member teardown, terminal release or unwind."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import tree_clear_bulk as cl
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from vector_capacity_families import asm
CATALOG=16672883053
SUMMARY_SHA="a71a279043b463f7fc3da20cbbc8dfb8f17b09e8c5455e8ab155ef0b80ed106b"
INVENTORY_SHA="3ea5716282d5a7eb09ff33a77ecc9671c5c37e646afa9f30fa77dd8654192c43"
INS_SHA="0cd50c7747502d1d2842521d94760be8a5dd51ca0b3ea89bd54c758ddd7542ed"
JOB_GROUP="a9c1d63f35c35f5c1ee202423c461c314ecab187eb5e782833abd4c83e82bcc0"
DERIVED_GROUP="1f3937379ec7293433bfa3084c3cfdeaa37bbab807ecb9fa015cd59b91c00b97"
HTTP=0x1516854;FACADE=0x142779c;AUTO=(0x1566c48,0x1519410)
OBJ=0x800100;SIZE=512;POINTEES=(0xa00100,0xb00100)
def canon(v):return json.loads(json.dumps(v))
def latest(path):
    s=tc.af.load_json(path/"catalog-summary.json",SUMMARY_SHA);assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==28790
    f=path/"native-functions.tsv";assert digest(f.read_bytes())==INVENTORY_SHA
    with f.open() as t:return {int(r["elf_va"],16):r for r in csv.DictReader(t,delimiter="\t")}
def derive(data,rank,current,inspection):
    assert digest(data)==lift.SHA and inspection["elf_sha256"]==lift.SHA and inspection["coverage_credit"]==0
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    ir={r["va"]:r for r in inspection["bodies"]};raw={};models={};rows={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=65536 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        for r in (p.deps.get(v),ir.get(v)):
            if r:assert r["size"]==size and digest(b)==r["body_sha256"] and r["aliases"]==sorted(a for _,a in symbols[v])
        return b
    def call(r,o):
        v=r["va"];rec=p.binding(r,raw[v],o);t=rec["target_va"];tb=exact(t)
        assert rec["symbol"] in [a for _,a in symbols[t]]
        at=rec["branch_va"];raw[at]=image.file_bytes(at,16);assert words(raw[at])==rec["words"]
        return dict(owner=v,off=o,rec=rec,target_sha256=digest(tb),target_size=len(tb))
    def point(r):
        # D1-only HTTP implementation must still resolve its actual
        # primary slot. Do not fabricate a D2 alias.
        v=r["va"];b=raw[v];owner=r["name"].rsplit("::~",1)[0]
        if not all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"]):raise ValueError("not_non_deleting_destructor")
        ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==20 and x["load_offset"]==24]
        aw,lw=struct.unpack_from("<II",b,20)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        got=((v+20)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
        gp=rb.exact_pointer(image,got,p.vt);t=p.tables.get(owner)
        if not gp or not t or t["rtti_evidence"]=="null_rtti" or gp["binding"]=="external_symbol_identity" or gp["symbol"]!=t["vtable_symbol"]:raise ValueError("unproved_primary_vtable")
        assert gp["symbol"]==ref["symbol"] and p.vt[gp["symbol"]]["va"]==ref["symbol_va"]==t["vtable_va"]
        assert image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8) and t["address_point"]==t["vtable_va"]+16
        ss=[s for s in t["slots"].values() if s["target_va"]==v]
        assert all(image.defined_function(rb.relocation(image,s["slot_va"]),set(symbols))[0]==v for s in ss)
        owner_slots=[]
        if not ss:
            # The separately exported HTTP D1 body is invoked through an
            # exact direct PLT, not via a primary destructor slot. Prove the
            # stored table by its owner RTTI and actual same-owner destructor
            # slot aliases, without asserting this entry is a virtual target.
            if v!=HTTP:raise ValueError("no_primary_destructor_slot")
            prefix=tuple(a[:-4] for a in r["aliases"])
            for s in t["slots"].values():
                q=s["target_va"]
                if any(a.endswith(("D0Ev","D1Ev","D2Ev")) and a[:-4] in prefix for _,a in symbols[q]):
                    assert image.defined_function(rb.relocation(image,s["slot_va"]),set(symbols))[0]==q
                    owner_slots.append(s)
            assert owner_slots,(owner,"no_same_owner_destructor_slot")
        assert struct.unpack_from("<II",b,28)==(0x91004021,0xf9000001)
        return dict(got=got,table=t["vtable_va"],point=t["address_point"],rtti="_ZTI"+gp["symbol"][4:],relocation=gp,primary_slots=ss,same_owner_slots=owner_slots)
    def boundary(c):
        assert c["rec"]["symbol"].endswith(("D1Ev","D2Ev"))
        return c
    def autos(v,owner):
        rr=ir[v];b=exact(v);assert len(b)==68 and digest(b)=="1994d749c1d4c2e37661e9c12f9d4052e56eed7469b607876aa523bd5cc15e34" and not rr["edges"]
        assert all(a.endswith(("D1Ev","D2Ev")) for a in rr["aliases"])
        # Abstract RestErrorHandler does not itself have a concrete primary
        # table in the inventory. Select a real derived primary table only
        # with a unique zero-offset RTTI path back to the exact pointee type.
        rt="_ZTIN11ubiservices"+str(len(owner.split("::")[-1]))+owner.split("::")[-1]+"E"
        assert rt in p.types
        candidates=[]
        for concrete,t in sorted(p.tables.items(),key=lambda x:(x[0]!=owner,x[0])):
            if t["rtti_evidence"]=="null_rtti":continue
            path=p.path("_ZTI"+t["vtable_symbol"][4:],rt)
            if not path:continue
            if image.file_bytes(t["vtable_va"],8)!=bytes(8) or image.overlaps_reloc(t["vtable_va"],8):continue
            slot=t["address_point"]+8
            target,kind=image.defined_function(rb.relocation(image,slot),set(symbols))
            if target is None:continue
            aliases=sorted(a for _,a in symbols[target])
            if not any(a.endswith("D0Ev") for a in aliases):continue
            if current[target]["name"]!=concrete+"::~"+concrete.split("::")[-1]+"()":continue
            tb=exact(target)
            candidates.append(dict(va=v,point=t["address_point"],slot=slot,target=target,relocation_kind=kind,aliases=aliases,target_sha256=digest(tb),target_size=len(tb),concrete=concrete,rtti_path=path))
        assert candidates,(owner,"no_concrete_primary_D0")
        return candidates[0]
    av=[autos(v,o) for v,o in zip(AUTO,("ubiservices::RestErrorHandler","ubiservices::HttpRequest"))]
    fr=ir[FACADE];b=exact(FACADE);assert len(b)==136 and digest(b)=="d9fde470c70c009730837f3c4616545f12f353f57531358197b4f29a1c769c9c"
    fs=[boundary(call(fr,o)) for o in (24,36,48,56)]
    hr=ir[HTTP];b=exact(HTTP);assert len(b)==112 and digest(b)=="50d874c0904dc071276899a6942a0eb39911eb3c80b7f0fd6bb6b8b961d5422c"
    hp=point(hr);hs=[boundary(call(hr,o)) for o in (44,52)]
    def add(rr,d):
        p.new(rr);rows[rr["va"]]=rr;models[rr["va"]]=d
    def reject(rr,e):
        excluded.append(dict(va=rr["va"],name=rr["name"],body_sha256=rr["body_sha256"],reason=str(e) or "unproved_exact_contract"))
    for j,v in enumerate(AUTO):add(ir[v],dict(kind=0,index=j,auto=av))
    add(fr,dict(kind=1,facade=fs))
    add(hr,dict(kind=2,http=hs,http_point=hp))
    jobs={}
    g=p.groups[JOB_GROUP];assert len(g["members"])==64
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=exact(v);assert len(b)==208 and rb.normalized(b,20,24,[e["offset"] for e in rr["edges"]])==JOB_GROUP
        try:
            q=point(rr);cs=[call(rr,o) for o in (44,56,68,80,88)]
            assert [x["rec"]["target_va"] for x in cs[:4]]==[*AUTO,HTTP,FACADE]
            br=cs[4]["rec"];t=br["target_va"]
            if current[t]["semantic_model"]!="JobAsyncDestructorsModel::Destroy":raise ValueError("unverified_JobAsyncWait_base")
            assert br["symbol"].endswith("D2Ev") and current[t]["name"].startswith("ubiservices::JobAsyncWait<")
            rt="_ZTI"+br["symbol"][3:-4]+"E"
            # RTTI name is computed from actual base primary table instead
            # of relying on the constructor's demangled template spelling.
            bt=p.tables.get(current[t]["name"].rsplit("::~",1)[0])
            if not bt:raise ValueError("unproved_base_table")
            path=p.path(q["rtti"],"_ZTI"+bt["vtable_symbol"][4:])
            if not path:raise ValueError("unproved_JobAsyncWait_zero_offset_path")
            d=dict(kind=3,job=v,job_point=q,job_calls=cs,auto=av,facade=fs,http=hs,http_point=hp,base_path=path)
            add(rr,d);jobs[v]=d
        except (ValueError,KeyError,AssertionError) as e:reject(rr,e)
    g=p.groups[DERIVED_GROUP];assert len(g["members"])==29
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=exact(v);assert len(b)==112 and rb.normalized(b,20,24,[e["offset"] for e in rr["edges"]])==DERIVED_GROUP
        try:
            q=point(rr);cs=[boundary(call(rr,44)),call(rr,52)];t=cs[1]["rec"]["target_va"]
            if t not in jobs:raise ValueError("unverified_typed_job_base")
            path=p.path(q["rtti"],jobs[t]["job_point"]["rtti"])
            if not path:raise ValueError("unproved_derived_zero_offset_path")
            word,=struct.unpack_from("<I",b,40);assert word&0xffc003ff==0x91000000
            off=(word>>10)&4095;assert 0xe0<=off<=SIZE-8
            add(rr,dict(jobs[t],kind=4,derived_point=q,derived_calls=cs,member_offset=off,derived_path=path,derived_auto=cs[0]["rec"]["target_va"]==AUTO[1]))
        except (ValueError,KeyError,AssertionError) as e:reject(rr,e)
    assert len(models)+len(excluded)==97
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];mode=seed//2
    obj=bytearray((seed*19+i*7)&255 for i in range(SIZE));regions={OBJ:obj};want=bytearray(obj)
    rd=set();wr=set();calls=[];bodies={va};slots={};planned=[];virtual={};boundaries={};vstores=[]
    def store(off,q):
        slots[q["got"]]=q["table"];wr.update(span(OBJ+off,8))
        want[off:off+8]=(bias+q["point"]).to_bytes(8,"little")
        vstores.append([OBJ+off,bias+q["point"]])
    def local(c):calls.append(c);bodies.add(c["rec"]["target_va"])
    def boundary(c,off):
        calls.append(c);t=c["rec"]["target_va"]
        boundaries.setdefault(t,[]).append(c);planned.append([0,bias+t,OBJ+off])
    def auto(j,off,derived=False):
        a=d["auto"][j];v=a["va"];bodies.add(v)
        active=bool(mode&(4 if derived else (1<<j)))
        ptr=(0xd00100 if derived else POINTEES[j]) if active else 0
        obj[off:off+8]=ptr.to_bytes(8,"little");want[off:off+8]=obj[off:off+8];rd.update(span(OBJ+off,8))
        if active:
            blob=bytearray((seed*13+i*11+j)&255 for i in range(64));blob[:8]=(bias+a["point"]).to_bytes(8,"little")
            regions[ptr]=blob;rd.update(span(ptr,8));slots[a["slot"]]=a["target"];virtual[a["target"]]=a
            planned.append([1,bias+a["target"],ptr])
        return a["target"]
    def facade(off):
        for c,o in zip(d["facade"],(24,16,8,0)):boundary(c,off+o)
    def http(off):
        store(off,d["http_point"])
        for c,o in zip(d["http"],(16,0)):boundary(c,off+o)
    if kind==0:auto(d["index"],0)
    elif kind==1:facade(0)
    elif kind==2:http(0)
    else:
        if kind==4:
            store(0,d["derived_point"])
            if d["derived_auto"]:local(d["derived_calls"][0]);auto(1,d["member_offset"],True)
            else:boundary(d["derived_calls"][0],d["member_offset"])
            local(d["derived_calls"][1])
        store(0,d["job_point"]);cs=d["job_calls"]
        for c in cs[:4]:local(c)
        auto(0,0xd8);auto(1,0xd0);http(0xb8);facade(0x98);boundary(cs[4],0)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};edges={};bindings={}
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,bytes(b))
    def addbody(p):
        if p in owners:return
        b=raw[p];mem(bias+p,b)
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=p+4*i;assert pc not in code;code[pc]=w;owners[pc]=p
    for p in bodies:addbody(p)
    for c in calls:
        rec=c["rec"];p=rec["branch_va"];addbody(p);bindings[p]=rec;edges[c["owner"]+c["off"]]=p
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"];slots[rec["slot_va"]]=rec["target_va"]
    for t in {*boundaries,*virtual}:assert t not in code;mem(bias+t,raw[t][:4])
    for p,t in slots.items():mem(bias+p,(bias+t).to_bytes(8,"little"))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+bytes(b)+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None];stores=[]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif s<=(wr if k==UC_MEM_WRITE else rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
            if k==UC_MEM_WRITE:stores.append([at,value&((1<<(8*n))-1)]);assert n==8
        else:return fail(("unexpected_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or (pc not in code and pc not in boundaries and pc not in virtual):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                t=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=t or (w&0x80000000 and edges.get(prev)!=t):return fail(("direct_branch",prev,pc))
                if w&0x80000000:retlinks.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not retlinks or at!=retlinks.pop():return fail(("bad_return",prev,pc))
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_branch",prev,pc))
            elif w&0xfffffc1f==0xd63f0000:
                a=virtual.get(pc)
                if not a or prev!=a["va"]+56 or uc.reg_read(regs[1])!=at:return fail(("virtual_identity",prev,pc))
                retlinks.append(bias+prev+4)
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        if pc in boundaries or pc in virtual:
            k=int(pc in virtual);arg=uc.reg_read(regs[0]);ev=[k,at,arg]
            if len(actual)>=len(planned) or ev!=planned[len(actual)]:return fail(("boundary_event",ev))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1]:return fail(("boundary_lr",pc))
            if not k:
                cs=[c for c in boundaries[pc] if retlinks[-1]==bias+c["owner"]+c["off"]+4];assert len(cs)==1
                rec=cs[0]["rec"]
                if trace[-4:]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_plt_identity",pc))
            actual.append(ev)
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(planned)+1):
        resume[0]=None;u.emu_start(at,STOP,count=16384)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==planned and retlinks==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and stores==vstores
    expected_slots=set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    expected_slots|=set().union(*(span(bias+p,8) for p in slots if p not in {x["slot_va"] for x in bindings.values()}))
    assert slot_reads==expected_slots
    assert bytes(u.mem_read(OBJ,SIZE))==want
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items() if p!=OBJ)
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    # Independent C++ receives exact target identities, not a preplanned
    # event list as input. It computes receiver offsets and branch order.
    target=lambda c:bias+c["rec"]["target_va"]
    a=[bias+x["target"] for x in d.get("auto",[])] or [0,0]
    f=[target(c) for c in d.get("facade",[])] or [0]*4
    h=[target(c) for c in d.get("http",[])] or [0]*2
    vals=[va,seed,kind,d.get("index",0),d.get("member_offset",0),int(d.get("derived_auto",False)),bias+d["derived_point"]["point"] if kind==4 else 0,bias+d["job_point"]["point"] if kind>=3 else 0,bias+d["http_point"]["point"] if kind>=2 else 0,target(d["derived_calls"][0]) if kind==4 else 0,target(d["job_calls"][4]) if kind>=3 else 0,*a,*f,*h,*obj]
    out=[*want,len(actual),*[x for e in actual for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),vptr_stores=stores,events=actual,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    inspected=tc.af.load_json(a.tracked/"tracked-job-avatar-inspection.json",INS_SHA)
    ds,rows,raw,excluded=derive(data,rank,latest(a.catalog),inspected);a.out.mkdir();models=[];rejected=[]
    with (a.out/"job-destructor-forwarding-fixtures.txt").open("w") as f:
        f.write("gt403-job-destructor-forwarding-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="JobDestructorForwardingModel::"+("AutoPtr","Facade","HttpResult","Job","DerivedJob")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=tc.af.INSPECTION,tracked_artifact=16671392390,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"job-destructor-forwarding-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:10]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)==len(ds) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","tracked","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
