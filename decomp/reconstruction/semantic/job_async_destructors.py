#!/usr/bin/env python3
"""Concrete JobAsync/JobAsyncWait destruction and embedded AsyncResultInternal.
Reuse independently verified AsyncResult releases, prove each new exact D1/D2
and concrete RTTI path. Abstract Job is closure-only, never standalone credit.
Nonterminal distinct controls, null parent, no delete/unwind/parent detachment.
"""
import argparse,json,pathlib,struct,traceback
import async_result_destructors as ar
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined
sd=rb.sd
BASE=ar.BASE
JOB=0x143ec48
REF=rb.REF
GROUPS=("5cd69053ce0f65bd4ddead8477032c872b15e235b338b31fb69139f41370c330",
        "c0ab18935515362bb3ecd164184874e39ccc214064d19e1d5a7d4e91899f0431")
PRIOR_SHA="cd2845e0611ced327c7c85e158eeac3f478f869bf054b5a7a87790813bc491fc"
SIZE=256
IMPL=(0xa00100,0xb00100)
CTRL=(0xc00100,0xd00100)
digest=rb.digest

def derive(data,rank,native,old,helpers,prior):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    ad,raw,_,common,_=ar.derive(image,text,symbols,rank,old,helpers)
    bd,br,_,_=rb.derive(image,text,symbols,rank,old)
    assert prior["elf_sha256"]==mc.lift.SHA and prior["common"]==json.loads(json.dumps(common))
    assert {m["va"] for m in prior["models"]}==set(ad)
    for m in prior["models"]:
        v=m["va"]
        assert m["descriptor"]==json.loads(json.dumps(ad[v])) and m["native_cases"]==16
        assert m["body_sha256"]==digest(raw[v])
        assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]
    assert not prior["rejected"] and prior["native_cases"]==1136
    raw.update(br)
    p=rb.Proof(image,text,symbols,rank,native)
    models={};rows={};rejected=[]

    def reject(r,reason):
        rejected.append(dict(va=r["va"],name=r["name"],body_sha256=r["body_sha256"],reason=str(reason)))

    def nondeleting(r,ao,lo,calls):
        b=p.exact(r)
        es={e["offset"]:e["binding"] for e in r["edges"]}
        assert set(es)==set(calls)
        for k in es:assert p.binding(r,b,k)==es[k]
        assert all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"]) and any(a.endswith("D2Ev") for a in r["aliases"])
        assert struct.unpack_from("<II",b,lo+4)==(0x91004021,0xf9000001)
        raw[r["va"]]=b
        return b,es

    def path(a,b):
        q=p.path(a["rtti"],b["rtti"])
        if not q:raise ValueError("unproved_unique_zero_offset_RTTI_path")
        return q

    # Job's abstract primary table was rejected as a standalone concrete
    # destructor. Prove only its original address-point store as a subobject.
    jr=p.deps[JOB];jb,je=nondeleting(jr,16,20,[36,56])
    assert len(jb)==68 and digest(jb)=="b0030164550d9cfbb9d7383f74237ec3bf25ce48085ce897680b6d8cd84acf01"
    assert je[36]["target_va"]==REF and je[56]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
    assert rb.normalized(jb,16,20,[36,56])==rb.GROUP
    jref,=[x for x in jr["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==16 and x["load_offset"]==20]
    aw,lw=struct.unpack_from("<II",jb,16)
    assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    got=((JOB+16)&~4095)+(imm<<12)+8*((lw>>10)&4095)
    assert got==jref["slot"] and jref["symbol"]=="_ZTVN11ubiservices3JobE"
    gp=exact_pointer(image,got,p.vt)
    jt=p.vt[jref["symbol"]];rt="_ZTIN11ubiservices3JobE"
    ty=unique_defined(image,"_ZTI")
    jp=None;job_blocker=None
    try:
        if not gp or gp["symbol"]!=jref["symbol"] or gp["binding"]=="external_symbol_identity":raise ValueError("unproved_Job_GOT")
        if jt["va"]!=jref["symbol_va"] or jt["size"]<24 or image.file_bytes(jt["va"],8)!=bytes(8) or image.overlaps_reloc(jt["va"],8):raise ValueError("unproved_Job_zero_offset_table")
        tr=exact_pointer(image,jt["va"]+8,{rt:ty.get(rt)})
        if not tr or tr["symbol"]!=rt or tr["binding"]=="external_symbol_identity" or rt not in p.types:raise ValueError("unproved_Job_RTTI")
        jp=dict(got=got,table=jt["va"],point=jt["va"]+16,rtti=rt,relocation=gp,rtti_relocation=tr,store_offset=28)
        jp["ref_path"]=path(jp,bd[REF]["chain"][0])
    except ValueError as e:
        jp=None;job_blocker=str(e)
    shared=dict(async_common=common,ref=bd[REF]["chain"][0],job=jp,job_ref=je[36],job_blocker=job_blocker)

    def admit(r,d):
        p.new(r)
        v=r["va"]
        if v in models:assert models[v]==d
        else:models[v]=d;rows[v]=r

    def member(r):
        b,es=nondeleting(r,16,20,[36,56])
        assert len(b)==68 and rb.normalized(b,16,20,[36,56])==rb.GROUP
        assert es[56]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
        iv=es[36]["target_va"]
        if iv not in ad or ad[iv]["kind"]!=1:raise ValueError("inner_AsyncResult_not_verified")
        if not es[36]["symbol"].endswith("D2Ev"):raise ValueError("not_base_D2_binding")
        v=p.vptr(r,b,16,20)
        d=dict(kind=0,member=r["va"],member_point=v,inner=iv,inner_binding=es[36],inner_descriptor=ad[iv],member_path=path(v,ad[iv]["outer_vptr"]))
        admit(r,d)
        return d

    g=p.groups[GROUPS[0]];assert len(g["members"])==70
    for r in g["members"]:
        if not r["name"].startswith("ubiservices::JobAsync<"):
            reject(r,"different_class");continue
        es={e["offset"]:e["binding"] for e in r["edges"]}
        assert es[44] and es[44]["kind"]=="defined_plt"
        mr=p.deps[es[44]["target_va"]]
        try:
            d=member(mr)
        except ValueError as e:
            reject(mr,e);reject(r,"unproved_member");continue
        try:
            if jp is None:raise ValueError(job_blocker)
            b,es=nondeleting(r,20,24,[44,52,72,88,96])
            assert len(b)==112 and rb.normalized(b,20,24,list(es))==GROUPS[0]
            assert es[52]==es[88] and es[52]["target_va"]==JOB and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
            v=p.vptr(r,b,20,24)
            admit(r,dict(d,kind=1,jobasync=r["va"],jobasync_point=v,jobasync_path=path(v,jp),member_binding=es[44],job_binding=es[52]))
        except ValueError as e:reject(r,e)
    g=p.groups[GROUPS[1]];assert len(g["members"])==67
    for r in g["members"]:
        try:
            b,es=nondeleting(r,20,24,[44,52,72,88,96])
            assert len(b)==112 and rb.normalized(b,20,24,list(es))==GROUPS[1]
            assert es[44]["target_va"]==BASE and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
            j=es[52]["target_va"]
            if j not in models or models[j]["kind"]!=1:raise ValueError("unproved_concrete_JobAsync_base")
            d=models[j];v=p.vptr(r,b,20,24)
            admit(r,dict(d,kind=2,wait=r["va"],wait_point=v,wait_path=path(v,d["jobasync_point"]),wait_member_binding=es[44],wait_base_binding=es[52]))
        except ValueError as e:reject(r,e)
    # Duplicate member starts are legitimate shared dependencies, not extra credit.
    return models,raw,rows,shared,rejected

def fixture(va,d,seed,raw,shared):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ
    mode=seed//2;kind=d["kind"];off=0 if kind==0 else 0x48
    ac=shared["async_common"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    impl=[bytearray((i*11+seed*7+j)&255 for i in range(128)) for j in range(2)]
    ctrl=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    count=(2,3,7,17,0x7ffffffd,0x7ffffffe,0x7fffffff,31)[mode]
    for j in range(2):
        sd.put(impl[j],0,bias+ac["internal_vptr"]["point"],8)
        sd.put(impl[j],8,count,4);sd.put(impl[j],0x68,0,8)
        sd.put(ctrl[j],8,2+seed+j,4)
    sd.put(obj,off,bias+d["member_point"]["point"],8)
    sd.put(obj,off+8,IMPL[0],8)
    sd.put(obj,off+16,CTRL[0] if mode>=2 else 0,8)
    if kind:sd.put(obj,0,bias+d["jobasync_point"]["point"],8)
    if kind==2:
        sd.put(obj,0,bias+d["wait_point"]["point"],8)
        sd.put(obj,0x88,bias+ac["base_vptr"]["point"],8);sd.put(obj,0x90,IMPL[1],8)
    expected=bytearray(obj);ei=[bytearray(x) for x in impl];ec=[bytearray(x) for x in ctrl]
    rd=set();wr=set();slots={};closure={};bindings={};order=[]
    def addbody(v):
        if v!=va:closure[v]=raw[v]
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;addbody(rec["target_va"])
    def point(v,q,offset):
        addbody(v);slots[q["got"]]=q["table"]
        sd.put(expected,offset,bias+q["point"],8);wr.update(sd.span(base+offset,8))
        order.append(v+q["store_offset"])
    def smart(s,active):
        stub(s["exchange"])
        if active:stub(s["decref"]);stub(s["decrement"])
    def async_base(offset,j):
        point(BASE,ac["base_vptr"],offset)
        for rec in (ac["base_get"],ac["getter"],ac["base_ne"],ac["base_inner"]):stub(rec)
        smart(ac["inner_smart"],True)
        rd.update(sd.span(base+offset+8,8)|sd.span(IMPL[j]+0x68,8)|sd.span(IMPL[j]+8,4))
        wr.update(sd.span(base+offset+8,8)|sd.span(IMPL[j]+8,4))
        sd.put(expected,offset+8,0,8);sd.put(ei[j],8,count-1,4)
    if kind==2:
        point(va,d["wait_point"],0);stub(d["wait_member_binding"]);async_base(0x88,1);stub(d["wait_base_binding"])
    if kind:
        point(d["jobasync"],d["jobasync_point"],0);stub(d["member_binding"])
    point(d["member"],d["member_point"],off)
    stub(d["inner_binding"]);inner=d["inner_descriptor"]
    point(d["inner"],inner["outer_vptr"],off);stub(inner["member_binding"]);smart(inner["member_smart"],mode>=2)
    rd.update(sd.span(base+off+16,8));wr.update(sd.span(base+off+16,8));sd.put(expected,off+16,0,8)
    if mode>=2:
        rd.update(sd.span(CTRL[0]+8,4));wr.update(sd.span(CTRL[0]+8,4));sd.put(ec[0],8,sd.get(ctrl[0],8,4)-1,4)
    stub(inner["base_binding"]);async_base(off,0)
    if kind:
        stub(d["job_binding"]);point(JOB,shared["job"],0)
        stub(shared["job_ref"]);point(REF,shared["ref"],0)
    regions={base:bytes(obj),**{v:bytes(b) for v,b in zip(IMPL,impl)},**{v:bytes(b) for v,b in zip(CTRL,ctrl)}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and not fpsr and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected
    for v,b in [*zip(IMPL,ei),*zip(CTRL,ec)]:assert bytes(u.mem_read(v,len(b)))==b
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    # Stores from two invocations of BASE must occur in order, not merely appear.
    pos=0
    for pc in order:pos=trace.index(pc,pos)+1
    assert trace.count(ar.bs.DECREF)==trace.count(ar.bs.DEC)==1+(kind==2)+(mode>=2)
    assert ar.bs.DECREF+60 not in trace
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    inputs=[va,seed,kind,bias+ac["base_vptr"]["point"],bias+shared["ref"]["point"],*obj,*impl[0],*impl[1],*ctrl[0],*ctrl[1]]
    result=[*expected,*ei[0],*ei[1],*ec[0],*ec[1]]
    return inputs+result,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=inputs,result=result)

def generate(a):
    data=a.elf.read_bytes()
    rank=ar.af.load_json(a.inspection/"scale-family-evidence.json",ar.af.INSPECT_SHA)
    helpers=ar.af.load_json(a.helpers/"async-base-helper-inspection.json",ar.HELPER_SHA)
    prior=ar.af.load_json(a.prior/"async-result-destructors-evidence.json",PRIOR_SHA)
    models,raw,rows,shared,excluded=derive(data,rank,tc.current_catalog(a.catalog),rb.current_catalog(a.old),helpers,prior)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"job-async-destructors-fixtures.txt").open("w") as f:
        f.write("gt403-job-async-destructors-v1\n")
        for va,d in sorted(models.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="JobAsyncDestructorsModel::Destroy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=tc.CATALOG,prior_artifact=16621642304,common=shared,models=accepted,rejected=rejected,structural_rejections=excluded,native_cases=len(accepted)*16,domain=__doc__,coverage_credit=0)
    (a.out/"job-async-destructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:10]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(accepted),kinds={k:sum(m["descriptor"]["kind"]==k for m in accepted) for k in range(3)},native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),job_blocker=shared["job_blocker"])))
    assert accepted and len(accepted)==len(models) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","inspection","helpers","prior","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
