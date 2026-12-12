#!/usr/bin/env python3
"""Concrete JobAsync constructors, original Job base state and typed
AsyncResultInternal copy closure. Both Job::Step default/nondefault branches,
two image biases, nonnull Internal and optional distinct member control,
positive nonoverflowing reference counts; no allocation or unwind."""
import argparse,json,pathlib,struct,traceback,re
import async_result_copy_families as ac
import refcounted_base_destructors as rb
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined
from vector_capacity_families import asm
sd=rb.sd
GROUP="73b4b2ac4d3b95182a32564b0aad184b181deaff97a85fcf9cb59a6cb971d85a"
JOB=0x143eb30
REF=0x14061c8
ROOT=0x14061b8
DESC=0x143d738
GET=0x143de20
STEP_INIT=0x143f478
STEP_DEFAULT=0x143f2ec
WAIT=0x143ef9c
STATE=0x143ef2c
SET_STEP=0x143f05c
STEP_COPY=0x143f508
STEP=0xe00100
SIZE=256
PRIOR_SHA="cb87a3d56252b3aeedb99f3438d05bf58d79755d5103e50b417d0e78f48ae0f6"
digest=rb.digest

def derive(data,rank,native,inspection,prior,leaf):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    ad,raw,_,common,_=ac.derive(data,image,text,symbols,rank,native,inspection)
    assert prior["elf_sha256"]==mc.lift.SHA and prior["common"]==json.loads(json.dumps(common))
    assert {m["va"] for m in prior["models"]}==set(ad)
    for m in prior["models"]:
        v=m["va"];assert m["descriptor"]==json.loads(json.dumps(ad[v])) and m["native_cases"]==16
        assert m["body_sha256"]==digest(raw[v]) and m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]
    assert prior["native_cases"]==2224 and not prior["rejected"]
    p=rb.Proof(image,text,symbols,rank,native);types=unique_defined(image,"_ZTI");lm={m["va"]:m for m in leaf}
    models={};rows={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);assert native[v]["defined_symbol"]=="1" and int(native[v]["symbol_extent_bytes"])==size
        if v in p.deps:assert b==p.exact(p.deps[v])
        raw[v]=b;return b
    def leaf_body(v):
        b=exact(v);m=lm[v]
        assert native[v]["machine_lift"]=="generated" and m["size"]==len(b) and m["aliases"]==sorted(s for _,s in symbols[v])
        assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
        return b
    def binding(v,b,off,target=None):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000
        t=v+off+4*mc.lift.sign_value(w&0x3ffffff,26);rec=mc.STUBS[t]
        assert rec["kind"]=="defined_plt" and rec["symbol"] in [s for _,s in symbols[rec["target_va"]]]
        if target is not None:assert rec["target_va"]==target
        if v in p.deps:assert rec==p.binding(p.deps[v],b,off)
        return rec
    def point(v,b,ao,owner):
        w,l=struct.unpack_from("<II",b,ao);assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);got=((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=exact_pointer(image,got,p.vt)
        if not gp or gp["binding"]=="external_symbol_identity":raise ValueError("unproved_GOT")
        sym=gp["symbol"];tab=p.vt[sym]
        if ed.virt.demangle([sym])[sym]!="vtable for "+owner:raise ValueError("unproved_owner")
        at=tab["va"];assert tab["size"]>=24 and at%8==0
        if image.file_bytes(at,8)!=bytes(8) or image.overlaps_reloc(at,8):raise ValueError("unproved_zero_offset_table")
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        if not tr or tr["binding"]=="external_symbol_identity" or rt not in p.types:raise ValueError("unproved_RTTI")
        assert struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        return dict(owner=owner,got=got,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,store_offset=ao+12)
    def path(a,b):
        q=p.path(a["rtti"],b["rtti"])
        if not q:raise ValueError("unproved_zero_offset_RTTI")
        return q
    def aliases(r):
        a=r["aliases"]
        if len(a)!=2 or not all(re.search(r"C[12]ERK",s) for s in a) or len({re.sub(r"C[12]E","C_E",s) for s in a})!=1:raise ValueError("ambiguous_constructor_aliases")
    jb=exact(JOB);assert len(jb)==280 and native[JOB]["name"]=="ubiservices::Job::Job(char const*, ubiservices::Job::Step const&, unsigned long long)"
    assert not native[JOB]["machine_lift"] and not native[JOB]["semantic_model"]
    job_point=point(JOB,jb,44,"ubiservices::Job")
    ref=exact(REF);assert len(ref)==56 and native[REF]["machine_lift"]=="closed_call_local_binding"
    ref_point=point(REF,ref,24,"ubiservices::RefCountedObject");ref_path=path(job_point,ref_point)
    root=leaf_body(ROOT);assert len(root)==16
    jb_calls={o:binding(JOB,jb,o,t) for o,t in ((36,REF),(104,STEP_INIT),(136,STEP_DEFAULT),(160,WAIT),(196,STEP_INIT),(208,SET_STEP),(224,WAIT),(236,SET_STEP),(252,0x1406230),(260,None))}
    assert jb_calls[260]["symbol"]=="_Unwind_Resume"
    assert jb_calls[36]["symbol"].endswith("C2Ev")
    ref_root=binding(REF,ref,16,ROOT)
    for v,n in ((STEP_INIT,72),(STEP_DEFAULT,104),(STATE,32),(STEP_COPY,68)):assert len(leaf_body(v))==n
    wait=exact(WAIT);step=exact(SET_STEP);assert len(wait)==48 and len(step)==72
    assert native[WAIT]["machine_lift"]==native[SET_STEP]["machine_lift"]=="closed_call_local_binding"
    wait_state=binding(WAIT,wait,24,STATE);step_copy=binding(SET_STEP,step,24,STEP_COPY)
    getd=exact(DESC);get=exact(GET);assert len(getd)==32 and len(get)==36
    assert native[DESC]["machine_lift"]=="bulk_closed_local_binding" and native[GET]["machine_lift"]=="closed_call_local_binding"
    desc_get=binding(DESC,getd,16,GET);get_deref=binding(GET,get,20);dv=get_deref["target_va"]
    assert "SmartPtr" in get_deref["symbol"] and "8Internal" in get_deref["symbol"] and len(leaf_body(dv))==24
    assert asm(raw[dv],dv)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("ldr","x0, [sp, #8]"),("ldr","x0, [x0]"),("add","sp, sp, #0x10"),("ret","")]
    # The default Step stores an image-relative description pointer; it
    # never dereferences that pointer here. Preserve exact address provenance.
    w,l=struct.unpack_from("<II",jb,176);assert w&0x9f00001f==0x90000000 and l&0xffc003ff==0x91000003
    imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
    default_desc=((JOB+176)&~4095)+(imm<<12)+((l>>10)&4095)
    assert not image.overlaps_reloc(default_desc,1) and image.file_bytes(default_desc,1)
    shared=dict(copy_common=common,job_point=job_point,ref_point=ref_point,ref_path=ref_path,job_calls=jb_calls,ref_root=ref_root,wait_state=wait_state,step_copy=step_copy,desc_get=desc_get,get_deref=get_deref,default_desc=default_desc,default_desc_words=[f"{w:08x}",f"{l:08x}"],helper_bodies=[dict(va=v,body_sha256=digest(raw[v]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]) for v in (JOB,REF,ROOT,STEP_INIT,STEP_DEFAULT,STATE,STEP_COPY,WAIT,SET_STEP,DESC,GET,dv)])
    g=p.groups[GROUP];assert len(g["members"])==69
    for r in g["members"]:
        v=r["va"];p.new(r);b=p.exact(r);raw[v]=b;assert len(b)==132 and rb.normalized(b,64,68,[36,56,92,108,116])==GROUP
        es={e["offset"]:e["binding"] for e in r["edges"]};assert set(es)=={36,56,92,108,116}
        for off in es:assert p.binding(r,b,off)==es[off]
        assert es[36]["target_va"]==DESC and es[56]["target_va"]==JOB and es[108]["target_va"]==0x143ec48 and es[116]["symbol"]=="_Unwind_Resume"
        iv=es[92]["target_va"]
        try:
            aliases(r)
            if iv not in ad or ad[iv]["kind"]!=1:raise ValueError("unproved_AsyncResultInternal_copy")
            owner=r["name"].split("::JobAsync(",1)[0]
            vp=point(v,b,64,owner)
            models[v]=dict(point=vp,job_path=path(vp,job_point),get=es[36],job=es[56],member=iv,member_binding=es[92],member_descriptor=ad[iv]);rows[v]=r
        except ValueError as e:excluded.append(dict(va=v,name=r["name"],body_sha256=digest(b),reason=str(e)))
    assert len(models)+len(excluded)==69
    return models,raw,rows,shared,excluded

def fixture(va,d,seed,raw,s):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;off=0x48
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));src=bytearray((i*11+seed*7)&255 for i in range(128))
    ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    step=bytearray(40)
    # No member-function invocation. Test all four short-circuit predicates
    # and default states with nonzero even adjustment words.
    patterns=[(0,0,0,0),(bias+WAIT,0,0,0),(0,1,0,0),(0,0,bias+WAIT,0),(0,0,0,1),(0,0x124,0,0x80),(bias+WAIT,2,bias+SET_STEP,4),(0,0x200,0,0x400)]
    for i,x in enumerate((*patterns[mode],0xf00100+seed*8)):sd.put(step,8*i,x,8)
    default=not(patterns[mode][0] or patterns[mode][1]&1 or patterns[mode][2] or patterns[mode][3]&1)
    ptrs=[ac.CTRL[0],ac.CTRL[1] if mode&1 else 0]
    counts=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31)
    for j,c in enumerate(ctrls):
        sd.put(c,8,counts[mode]-j if counts[mode]>1 else 1,4)
        sd.put(src,8+8*j,ptrs[j],8)
    # Description getter only reads this pointer; no C string access.
    sd.put(ctrls[0],16,0xf10100+seed*8,8)
    member=d["member_descriptor"];cm=s["copy_common"]
    sd.put(src,0,bias+member["outer_point"]["point"],8)
    timeout=(seed*0x102030405+0x123456789)&0xffffffffffffffff
    want=bytearray(obj);wc=[bytearray(x) for x in ctrls]
    sd.put(want,0,bias+d["point"]["point"],8);sd.put(want,8,0,4);sd.put(want,12,1,4);sd.put(want,16,timeout,8)
    if default:
        for i,x in enumerate((0x30,1,0,0,bias+s["default_desc"])):sd.put(want,0x18+8*i,x,8)
    else:want[0x18:0x40]=step
    sd.put(want,0x40,0,4);sd.put(want,0x44,0,1);sd.put(want,0x45,0,1)
    sd.put(want,off,bias+member["outer_point"]["point"],8)
    rd=sd.span(ac.SOURCE+8,16)|sd.span(base+off+8,16)|sd.span(ac.CTRL[0]+16,8)|sd.span(STEP,32 if default else 40)
    wr=sd.span(base,0x46)|sd.span(base+off,24)
    for j,ptr in enumerate(ptrs):
        sd.put(want,off+8+8*j,ptr,8)
        if ptr:rd|=sd.span(ptr+8,4);wr|=sd.span(ptr+8,4);sd.put(wc[j],8,sd.get(wc[j],8,4)+1,4)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raw[rec["target_va"]]
    def smart(rec,active):
        stub(rec["copy"]);stub(rec["exchange"])
        if active:stub(rec["compare_exchange"])
    for q in (s["job_point"],s["ref_point"],d["point"],cm["base_point"],member["inner_point"],member["outer_point"]):slots[q["got"]]=q["table"]
    stub(d["get"]);stub(s["desc_get"]);stub(s["get_deref"]);stub(d["job"])
    for o in (36,104,136,160 if default else 224,208 if default else 236):stub(s["job_calls"][o])
    # Step initializer is the same exact original target for both calls.
    if default:assert s["job_calls"][104]==s["job_calls"][196]
    for rec in (s["ref_root"],s["wait_state"],s["step_copy"]):stub(rec)
    stub(d["member_binding"]);stub(member["outer_call"]);stub(member["inner_base"]);stub(cm["base_call"]);smart(cm["base_smart"],True);stub(member["inner_member"]);smart(member["member_smart"],bool(ptrs[1]))
    regions={base:bytes(obj),ac.SOURCE:bytes(src),STEP:bytes(step),**{p:bytes(c) for p,c in zip(ac.CTRL,ctrls)}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[base,ac.SOURCE,STEP,timeout],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and not fpsr and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(ac.SOURCE,128))==src and bytes(u.mem_read(STEP,40))==step
    for p,c in zip(ac.CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(ac.CAS)==sum(bool(p) for p in ptrs) and trace.count(STEP_INIT)==1+default
    assert (JOB+196 in trace)==default and (JOB+236 in trace)==(not default)
    assert not set(trace)&{va+108,va+116,JOB+252,JOB+260}
    stores=[REF+s["ref_point"]["store_offset"],JOB+s["job_point"]["store_offset"],va+d["point"]["store_offset"],ac.BASE+cm["base_point"]["store_offset"],member["inner"]+member["inner_point"]["store_offset"],d["member"]+member["outer_point"]["store_offset"]]
    assert [pc for pc in trace if pc in stores]==stores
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
    inputs=[va,seed,bias+d["point"]["point"],bias+member["outer_point"]["point"],bias+s["default_desc"],timeout,*obj,*src,*step,*ctrls[0],*ctrls[1]]
    result=[*want,*src,*step,*wc[0],*wc[1]]
    return inputs+result,dict(seed=seed,bias=bias,default_step=default,trace=trace,stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,inputs=inputs,result=result)

def generate(a):
    data=a.elf.read_bytes()
    rank=ac.af.load_json(a.inspection/"scale-family-evidence.json",ac.af.INSPECT_SHA)
    inspection=ac.af.load_json(a.dependencies/"copy-constructor-dependency-inspection.json",ac.INSPECT_SHA)
    prior=ac.af.load_json(a.prior/"async-result-copy-families-evidence.json",PRIOR_SHA)
    leaf=json.loads((a.leaf/"manifest.json").read_bytes())
    models,raw,rows,shared,excluded=derive(data,rank,ac.current_catalog(a.catalog),inspection,prior,leaf)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"job-async-constructors-fixtures.txt").open("w") as f:
        f.write("gt403-job-async-constructors-v1\n")
        for va,d in sorted(models.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="JobAsyncConstructorsModel::Construct",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=ac.CATALOG,prior_artifact=16623542495,leaf_artifact=16325867956,common=shared,models=accepted,rejected=rejected,structural_rejections=excluded,native_cases=len(accepted)*16,domain=__doc__,coverage_credit=0)
    (a.out/"job-async-constructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:5]+rejected[:5]:print(x)
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert accepted and len(accepted)==len(models) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","dependencies","prior","leaf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
