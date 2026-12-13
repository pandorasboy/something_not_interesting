#!/usr/bin/env python3
"""Exact deleting-destructor D0 forwarding contract.
Original D0 wrapper and original operator delete/free PLT chain execute.
D1/D2 is an explicit typed normally-returning nonmutating boundary;
free is synthetic, never real object lifetime or heap destruction.
Different-owner D2 requires a unique zero-offset RTTI path or exact alias.
"""
import argparse,collections,hashlib,json,pathlib,struct,traceback
import vector_range_erase as vr
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from vector_range_erase import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span
GROUP="9f0eb8ce3d059e9dc15f4625e8dbb62ae0c847c2e65cd9b649c5f69adf70b659"
DELETE=0x1776dc8
DELETE_SHA="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
FREE=0x94dac0
OBJ=0x800100
CASES=16
digest=vr.digest
words=vr.words

def derive(data,rank,current):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    raw={};models={};rows={};excluded=[]
    def exact(v,limit=65536):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=limit and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        if v in p.deps:assert digest(b)==p.deps[v]["body_sha256"] and sorted(a for _,a in symbols[v])==p.deps[v]["aliases"]
        return b
    def stub(v,off,link):
        w,=struct.unpack_from("<I",raw[v],off);assert w&0xfc000000==(0x94000000 if link else 0x14000000)
        target=v+off+4*lift.sign_value(w&0x3ffffff,26)
        rec=mc.STUBS.get(target)
        if not rec:return None
        b=image.file_bytes(target,16);assert words(b)==rec["words"];raw[target]=b
        return rec
    db=exact(DELETE);assert len(db)==4 and digest(db)==DELETE_SHA and {a for _,a in symbols[DELETE]}=={"_ZdlPv"}
    fr=stub(DELETE,0,False);assert fr==p.deps[DELETE]["edges"][0]["binding"] and fr["branch_va"]==FREE and fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
    g=p.groups[GROUP];assert len(g["members"])==487
    pending=[r for r in g["members"] if not(current[r["va"]]["machine_lift"] or current[r["va"]]["semantic_model"])]
    assert len(pending)==137
    for rr in pending:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert len(b)==36
        ws=list(struct.unpack("<9I",b));ws[4]&=0xfc000000;ws[8]&=0xfc000000
        assert digest(struct.pack("<9I",*ws))==GROUP
        try:
            if not all(a.endswith("D0Ev") for a in rr["aliases"]):raise ValueError("not_deleting_destructor")
            d=stub(v,16,True);de=stub(v,32,False)
            if not d or not de:raise ValueError("unresolved_direct_destructor_or_delete")
            assert d==rr["edges"][0]["binding"] and de==rr["edges"][1]["binding"]
            if d["kind"]!="defined_plt" or not d["symbol"].endswith(("D1Ev","D2Ev")):raise ValueError("not_exact_typed_destructor_target")
            if de["kind"]!="defined_plt" or de["target_va"]!=DELETE or de["symbol"]!="_ZdlPv":raise ValueError("not_original_operator_delete")
            t=d["target_va"];tb=exact(t);aliases=sorted(a for _,a in symbols[t])
            assert d["symbol"] in aliases and current[t]["defined_symbol"]=="1"
            roots={a[:-4] for a in rr["aliases"]};target_owners={a[:-4] for a in aliases if a.endswith(("D1Ev","D2Ev"))}
            path=None
            if not roots<=target_owners:
                # The exact direct branch alone does not establish a valid
                # complete-object-to-base receiver. Require primary RTTI
                # evidence and a unique nonvirtual zero-offset path.
                ro=rr["name"].rsplit("::~",1)[0];to=current[t]["name"].rsplit("::~",1)[0]
                rt=p.tables.get(ro);tt=p.tables.get(to)
                if not rt or not tt or rt["rtti_evidence"]=="null_rtti" or tt["rtti_evidence"]=="null_rtti":raise ValueError("unproved_primary_RTTI")
                path=p.path("_ZTI"+rt["vtable_symbol"][4:],"_ZTI"+tt["vtable_symbol"][4:])
                if not path:raise ValueError("unproved_unique_zero_offset_RTTI_path")
            models[v]=dict(destructor=d,delete=de,free=fr,destructor_sha256=digest(tb),destructor_size=len(tb),destructor_aliases=aliases,rtti_path=path,same_owner_alias=roots<=target_owners)
            rows[v]=rr
        except (ValueError,KeyError,AssertionError) as e:
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),reason=str(e) or "unproved_exact_extent",diagnostic=traceback.format_exc()))
    assert len(models)+len(excluded)==137
    return models,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);base=OBJ+0x100*(seed//2);des=d["destructor"];de=d["delete"];fr=d["free"]
    target=des["target_va"];endpoint=0x23000000+FREE
    # Vary receiver addresses and initialized bytes; wrapper itself must
    # not inspect or mutate the pointee, and the callback is not executed.
    obj=bytes((seed*19+i*7)&255 for i in range(128))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    for p in (va,des["branch_va"],de["branch_va"],DELETE,FREE):mem(bias+p,raw[p])
    mem(bias+target,raw[target][:4])
    mem(bias+endpoint,b"\xc0\x03\x5f\xd6")
    slots={des["slot_va"]:target,de["slot_va"]:DELETE,fr["slot_va"]:endpoint}
    assert len(slots)==3
    for p,t in slots.items():mem(bias+p,(bias+t).to_bytes(8,"little"))
    mem(base-16,bytes([0xa5])*16+obj+bytes([0x5a])*16);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,v in saved.items():u.reg_write(regs[i],v)
    u.reg_write(regs[0],base);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,v in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),v)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    planned=list(range(va,va+20,4))+list(range(des["branch_va"],des["branch_va"]+16,4))+[target]+list(range(va+20,va+36,4))+list(range(de["branch_va"],de["branch_va"]+16,4))+[DELETE]+list(range(FREE,FREE+16,4))+[endpoint]
    trace=[];events=[];bad=[];written=set();slot_reads=set();resume=[None]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:written.update(s)
            elif not s<=written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        else:return fail(("unexpected_pointee_or_other_access",k,at,n))
    def step(uc,at,n,_):
        pc=at-bias
        if n!=4 or len(trace)>=len(planned) or pc!=planned[len(trace)]:return fail(("unexpected_trace",pc))
        trace.append(pc)
        if pc in (target,DELETE,endpoint):
            rec=des if pc==target else de if pc==DELETE else fr
            lr=bias+va+20 if pc==target else STOP
            if uc.reg_read(regs[0])!=base or uc.reg_read(regs[30])!=lr or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity_or_receiver",pc))
            if pc!=DELETE:
                events.append([0 if pc==target else 1,at,base])
                if pc==target:
                    for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                    resume[0]=lr;uc.emu_stop();return
                if uc.reg_read(ac.UC_ARM64_REG_SP)!=SP or any(uc.reg_read(regs[i])!=v for i,v in saved.items()):return fail(("tail_call_frame_not_restored",pc))
                # Synthetic free returns directly to original caller.
                resume[0]=STOP;uc.emu_stop();return
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(bias+va,STOP,count=256)
    assert not bad and resume[0]==bias+va+20,(bad,trace)
    resume[0]=None;u.emu_start(bias+va+20,STOP,count=256)
    assert not bad and resume[0]==STOP and trace==planned,(bad,trace)
    assert events==[[0,bias+target,base],[1,bias+endpoint,base]]
    assert slot_reads==allowed_slots and bytes(u.mem_read(base,128))==obj
    assert bytes(u.mem_read(base-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(base+128,16))==bytes([0x5a])*16
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    vals=[va,seed,base,bias+target,bias+endpoint]
    out=[x for e in events for x in e]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,slot_reads=sorted(slot_reads),events=events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,vr.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"deleting-wrapper-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-deleting-wrapper-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="DeletingWrapperBulkModel::DestroyThenDelete",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=vr.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"deleting-wrapper-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),same_owner=sum(m["descriptor"]["same_owner_alias"] for m in models))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
