#!/usr/bin/env python3
"""Actual two-member derived Job D1/D2 wrapper and original shared Job base.
Exact typed synthetic nonmutating normal-return member teardown boundaries,
including those already present in the base proof. Original auto_ptr dispatch,
HTTP and facade wrappers execute. No real destruction, heap or unwind claim."""
import argparse,csv,json,pathlib,struct,traceback
import job_destructor_forwarding as old_job
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from vector_capacity_families import asm
GROUP="6de114aefcb65a0e59b3cfd69ea135f01ce53b25eb59063727394f4400b54201"
PARENT=16855252280
PARENT_SHA="9898aa91a3d751f4d4f6c2c8807d37ee6278989a9b1f71e64c586803c4fd6595"
PARENT_SUMMARY="9a341b751d1bd4d84a02c4d5f85ecd2e248b216a93a1326bdb36e1f0c6200fdb"
OBJ=old_job.OBJ;SIZE=old_job.SIZE;POINTEES=old_job.POINTEES
CASES=32
JSON_JOB=0x16a2050
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==56 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==1792
    assert summary["verified_union_count"]==30604 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    # Freshly reproduce the historical shared base contract using its exact
    # original catalog, rank, inspection and proof, without modifying it.
    historical=old_job.latest(i/"jobcatalog")
    hr=old_job.tc.af.load_json(i/"old"/"scale-family-evidence.json",old_job.tc.af.INSPECT_SHA)
    ins=old_job.tc.af.load_json(i/"tracked"/"tracked-job-avatar-inspection.json",old_job.INS_SHA)
    old_models,old_rows,raw,old_excluded=old_job.derive(data,hr,historical,ins)
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    g=p.groups[GROUP];pending=[r for r in g["members"] if r["va"] not in base and r["va"] not in ledger]
    assert len(pending)==15 and not {r["va"] for r in pending}&baseline.EXCLUDED
    models={};rejected=[];records={}
    def exact(v):
        assert v in defined and v in symbols
        n,={x for x,_ in symbols[v]};assert n==int(current[v]["symbol_extent_bytes"]) and 4<=n<=65536 and n%4==v%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n)
        if v in raw:assert raw[v]==b
        raw[v]=b
        return b
    def call(rr,off):
        v=rr["va"];rec=p.binding(rr,raw[v],off);t=rec["target_va"];tb=exact(t)
        assert rec["symbol"] in [a for _,a in symbols[t]]
        at=rec["branch_va"];raw[at]=image.file_bytes(at,16);assert words(raw[at])==rec["words"]
        return dict(owner=v,off=off,rec=rec,target_sha256=digest(tb),target_size=len(tb))
    for rr in pending:
        v=rr["va"];p.new(rr);b=exact(v);assert b==p.exact(rr) and len(b)==144 and rb.normalized(b,20,24,[e["offset"] for e in rr["edges"]])==GROUP
        try:
            q=p.vptr(rr,b,20,24)
            assert struct.unpack_from("<II",b,28)==(0x91004021,0xf9000001)
            es={e["offset"]:e["binding"] for e in rr["edges"]};assert set(es)=={44,56,64,84,104,120,128}
            cs=[call(rr,o) for o in (44,56,64)]
            for off in (84,104,120,128):p.binding(rr,b,off)
            assert es[56]==es[104] and es[64]==es[120] and es[84]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[128]["symbol"]=="_Unwind_Resume"
            assert all(c["rec"]["symbol"].endswith(("D1Ev","D2Ev")) for c in cs)
            t=cs[2]["rec"]["target_va"]
            assert t in base and current[t]["semantic_model"]=="JobDestructorForwardingModel::Job" and cs[2]["rec"]["symbol"].endswith("D2Ev")
            assert t in old_models and old_models[t]["kind"]==3 and raw[t]==p.exact(old_rows[t])
            path=p.path(q["rtti"],old_models[t]["job_point"]["rtti"])
            if not path:raise ValueError("unproved_derived_zero_offset_path")
            offs=[]
            for pos in (40,52):
                w,=struct.unpack_from("<I",b,pos);assert w&0xffc003ff==0x91000000
                offs.append((w>>10)&4095)
            assert offs==[0xf8,0xe0]
            members=[c["rec"]["target_va"] for c in cs[:2]]
            assert all(m in base or m in ledger for m in members)
            if v==JSON_JOB:
                assert members[0]==0x15533c0 and ledger[members[0]]["model"]=="AutoPtrFrontierModel::DestroyVirtual"
                assert ledger[members[0]]["native_compiled_cases"]=="32"
                assert json.loads(ledger[members[0]]["callbacks"])==["synthetic_primary_D0:_ZN11ubiservices4JsonD0Ev"]
            d=dict(old_models[t],kind=5,derived_point=q,derived_calls=cs,member_offsets=offs,derived_path=path,dead_calls=[call(rr,o) for o in (84,104,120,128)])
            models[v]=d;records[v]=dict(va=v,name=rr["name"],size=rr["size"],aliases=rr["aliases"],body_sha256=rr["body_sha256"],words=words(b))
        except (ValueError,KeyError,AssertionError) as e:
            rejected.append(dict(va=v,name=rr["name"],reason=str(e) or "unproved_exact_contract",diagnostic=traceback.format_exc()))
    return models,raw,records,rejected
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
        if kind==5:
            store(0,d["derived_point"])
            boundary(d["derived_calls"][0],d["member_offsets"][0])
            boundary(d["derived_calls"][1],d["member_offsets"][1])
            local(d["derived_calls"][2])
        else:raise AssertionError("not a two-member derived Job")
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
    vals=[va,seed,*d["member_offsets"],bias+d["derived_point"]["point"],bias+d["job_point"]["point"],bias+d["http_point"]["point"],target(d["derived_calls"][0]),target(d["derived_calls"][1]),target(d["job_calls"][4]),*a,*f,*h,*obj]
    out=[*want,len(actual),*[x for e in actual for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),vptr_stores=stores,events=actual,inputs=vals,result=out)
def generate(a):
    a.out.mkdir()
    try:ds,raw,records,excluded=derive(a.inputs)
    except Exception:
        (a.out/"job_two_member_structural_failure.txt").write_text(traceback.format_exc())
        raise
    models=[];rejected=[];cases=[]
    with (a.out/"job_two_member_fixtures.txt").open("w") as f:
        f.write("gt403-job-two-member-v1\n")
        for va,d in sorted(ds.items()):
            try:batch=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,diagnostic=traceback.format_exc()));continue
            for vals,e in batch:print(*(f"{v:x}" for v in vals),file=f);cases.append(dict(va=va,**e))
            models.append(va)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,inspection_artifact=baseline.RANK,models=models,descriptors=ds,records=records,cases=cases,rejected=rejected,structural_rejections=excluded,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"job_two_member_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded+rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(models)==15 and len(cases)==15*CASES and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
