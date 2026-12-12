#!/usr/bin/env python3
"""Original AsyncResult copy construction and derived forwarding constructors.
Execute exact vptr writes, original SmartPtr atomic snapshot/increment and
exchange closures. Distinct initialized source/destination, null or distinct
positive nonoverflowing controls, uncontended compare/exchange only."""
import argparse,csv,hashlib,json,pathlib,struct,traceback,re
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
from vector_capacity_families import asm
from trivial_copy_forwarders import current_catalog,CATALOG,af
sd=rb.sd
GROUP="336248a282a9bce8299934014289c09dc14d4d02a3c176e77a72e7fd244d6d06"
BASE=0x1407a04
BASE_SMART=0x151131c
CAS=0x140614c
SAMPLE_SMART=0x151138c
SAMPLE_COPY=0x155de74
INSPECT_SHA="ac5f49e06b766ee01271c9e46f15786c66a103444274379b64e857ff0a43ef6b"
SOURCE=0x900100
CTRL=(0xa00100,0xb00100)
SIZE=128
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(data,image,text,symbols,rank,native,inspection):
    assert inspection==json.loads(json.dumps(tc.inspect_copy_dependencies(data,rank))) and inspection["coverage_credit"]==0
    p=rb.Proof(image,text,symbols,rank,native)
    indexed={r["va"]:r for r in inspection["helpers"]}
    raw={};desc={};rows={};excluded=[];common={}
    types=unique_defined(image,"_ZTI");vt=unique_defined(image,"_ZTV")
    def exact(v):
        sizes={s for s,_ in symbols[v]};assert len(sizes)==1
        size=sizes.pop();assert 4<=size<=1024 and size%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size)
        if v in indexed:
            assert b==p.exact(indexed[v]) and asm(b,v)==[tuple(x) for x in indexed[v]["asm"]]
        raw[v]=b;return b
    def binding(v,b,off,rec=None):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000
        t=v+off+4*mc.lift.sign_value(w&0x3ffffff,26);actual=mc.STUBS[t]
        if rec is not None:assert rec==actual
        assert actual["kind"]=="defined_plt" and actual["symbol"] in [a for _,a in symbols[actual["target_va"]]]
        return actual
    def norm(b,off):
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in off:ws[o//4]&=0xfc000000
        return digest(struct.pack("<"+"I"*len(ws),*ws))
    def point(v,b,ao,lo,owner):
        w,l=struct.unpack_from("<II",b,ao);assert lo==ao+4 and w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);slot=((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
        got=exact_pointer(image,slot,vt)
        if not got or got["binding"]=="external_symbol_identity":raise ValueError("unproved_GOT")
        sym=got["symbol"];table=vt[sym]
        if ed.virt.demangle([sym])[sym]!="vtable for "+owner:raise ValueError("unproved_exact_class_name")
        at=table["va"];assert table["size"]>=24 and at%8==0
        if image.file_bytes(at,8)!=bytes(8) or image.overlaps_reloc(at,8):raise ValueError("unproved_zero_offset_primary_table")
        rtti="_ZTI"+sym[4:];t=exact_pointer(image,at+8,{rtti:types.get(rtti)})
        if not t or t["binding"]=="external_symbol_identity" or rtti not in p.types:raise ValueError("unproved_RTTI")
        assert struct.unpack_from("<I",b,lo+4)[0]==0x91004021 and struct.unpack_from("<I",b,lo+8)[0]==0xf9000001
        return dict(owner=owner,got=slot,table=at,point=at+16,rtti=rtti,relocation=got,rtti_relocation=t,store_offset=lo+8)
    def aliases(v):
        a=[s for _,s in symbols[v]]
        if len(a)!=2 or not all(re.search(r"C[12]ERKS[0-9A-Z_]*$",s) for s in a) or len({re.sub(r"C[12]E","C_E",s) for s in a})!=1:raise ValueError("ambiguous_copy_constructor_aliases")
    def owner(r,cls):
        a=r["name"].split("::"+cls+"(",1)
        assert len(a)==2 and a[0].startswith("ubiservices::")
        return a[0]
    sm=exact(SAMPLE_SMART);cm=exact(SAMPLE_COPY);assert len(sm)==56 and len(cm)==176
    sm_norm=norm(sm,[28,44]);cm_norm=norm(cm,[124])
    cas=exact(CAS);assert len(cas)==60 and native[CAS]["machine_lift"]=="generated" and any(a=="_ZN11ubiservices6Atomic15exchangeIfEqualERViii" for _,a in symbols[CAS])
    assert not any(w&0x7c000000==0x14000000 and not CAS<=CAS+i*4+4*mc.lift.sign_value(w&0x3ffffff,26)<CAS+len(cas) or w&0xfffffc1f in (0xd61f0000,0xd63f0000) for i,(w,) in enumerate(struct.iter_unpack("<I",cas)))
    def smart(v):
        b=exact(v);assert len(b)==56 and norm(b,[28,44])==sm_norm and native[v]["machine_lift"]=="bulk_closed_local_binding"
        c=binding(v,b,28);e=binding(v,b,44);cv=c["target_va"];ev=e["target_va"]
        cb=exact(cv);eb=exact(ev);assert len(cb)==176 and norm(cb,[124])==cm_norm and len(eb)==44 and digest(eb)=="01912f99dee7918d651880b31d14acefd3274511aa99ee85e235496abb257a23"
        assert native[cv]["machine_lift"]=="bulk_closed_local_binding" and native[ev]["semantic_model"]=="LeafFamilyModel::exchange"
        assert c["symbol"].startswith("_ZN11ubiservices8SmartPtr") and "22atomicCopyAndIncrement" in c["symbol"] and e["symbol"].startswith("_ZN11ubiservices6Atomic8exchange")
        k=binding(cv,cb,124);assert k["target_va"]==CAS
        return dict(va=v,body_sha256=digest(b),copy=c,exchange=e,compare_exchange=k,copy_sha256=digest(cb),exchange_sha256=digest(eb))
    bb=exact(BASE);assert len(bb)==68 and digest(bb)=="8d4de96173b8c01cea22e20f4fdd0f3371db3c01a5faedfe7d13cb9362e1a58a" and native[BASE]["machine_lift"]=="bulk_closed_local_binding"
    base_point=point(BASE,bb,20,24,"ubiservices::AsyncResultBase")
    base_call=binding(BASE,bb,56);assert base_call["target_va"]==BASE_SMART
    common=dict(base_point=base_point,base_call=base_call,base_smart=smart(BASE_SMART),cas_sha256=digest(cas),base_sha256=digest(bb))
    g=p.groups[GROUP];assert len(g["members"])==146
    sample_inner=0x1407a48;ib=exact(sample_inner);assert len(ib)==112
    inner_norm=rb.normalized(ib,36,40,[28,72,88,96])
    seen_inner=set();count=0
    for r in g["members"]:
        va=r["va"];p.new(r);b=p.exact(r);assert len(b)==56 and rb.normalized(b,32,36,[24])==GROUP
        rec=binding(va,b,24,r["edges"][0]["binding"]);iv=rec["target_va"];ir=p.deps[iv];inner=p.exact(ir)
        if len(inner)!=112 or ir["edges"][0]["binding"]["target_va"]!=BASE:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),inner=iv,reason="different_constructor_shape_or_base"));continue
        count+=1;p.new(ir);assert rb.normalized(inner,36,40,[28,72,88,96])==inner_norm
        es={e["offset"]:e["binding"] for e in ir["edges"]};assert set(es)=={28,72,88,96}
        for off,k in es.items():binding(iv,inner,off,k)
        assert es[28]["target_va"]==BASE and es[88]["symbol"]=="_ZN11ubiservices15AsyncResultBaseD2Ev" and es[96]["symbol"]=="_Unwind_Resume"
        s=smart(es[72]["target_va"])
        try:
            aliases(iv)
            vi=point(iv,inner,36,40,owner(ir,"AsyncResult"))
            path=p.path(vi["rtti"],base_point["rtti"])
            if not path:raise ValueError("unproved_inner_zero_offset_RTTI")
            di=dict(kind=0,inner=iv,inner_point=vi,inner_base=es[28],inner_member=es[72],member_smart=s,inner_rtti_path=path,inner_dead=[88,96])
        except ValueError as e:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),inner=iv,reason=str(e)))
            if iv not in seen_inner:excluded.append(dict(va=iv,name=ir["name"],body_sha256=digest(inner),reason=str(e)));seen_inner.add(iv)
            continue
        if iv not in seen_inner:
            desc[iv]=di;rows[iv]=ir;raw[iv]=inner;seen_inner.add(iv)
        else:assert desc[iv]==di
        try:
            aliases(va);cls="AsyncResultBatch" if r["name"].startswith("ubiservices::AsyncResultBatch<") else "AsyncResultInternal"
            vo=point(va,b,32,36,owner(r,cls));path=p.path(vo["rtti"],vi["rtti"])
            if not path:raise ValueError("unproved_outer_zero_offset_RTTI")
        except ValueError as e:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),inner=iv,reason=str(e)));continue
        desc[va]=dict(di,kind=1,outer_point=vo,outer_call=rec,outer_rtti_path=path);rows[va]=r;raw[va]=b
    assert count==71 and len(seen_inner)==69 and len(desc)+len(excluded)==215
    return desc,raw,rows,common,excluded
def fixture(va,d,seed,raw,common):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;kind=d["kind"]
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));src=bytearray((i*11+seed*7)&255 for i in range(SIZE))
    ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    counts=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31)
    ptrs=[CTRL[j] if mode&(1<<j) else 0 for j in range(2)]
    for j,c in enumerate(ctrls):sd.put(c,8,counts[mode]-j if counts[mode]>1 else 1,4);sd.put(src,8+8*j,ptrs[j],8)
    final=bias+(d["outer_point"]["point"] if kind else d["inner_point"]["point"]);sd.put(src,0,final,8)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls];sd.put(want,0,final,8)
    rd=sd.span(SOURCE+8,16)|sd.span(base+8,16);wr=sd.span(base,24)
    for j,ptr in enumerate(ptrs):
        sd.put(want,8+8*j,ptr,8)
        if ptr:rd|=sd.span(ptr+8,4);wr|=sd.span(ptr+8,4);sd.put(wc[j],8,sd.get(wc[j],8,4)+1,4)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raw[rec["target_va"]]
    def smart(rec,active):
        stub(rec["copy"]);stub(rec["exchange"])
        if active:stub(rec["compare_exchange"])
    points=[common["base_point"],d["inner_point"]]+([d["outer_point"]] if kind else [])
    for q in points:slots[q["got"]]=q["table"]
    stub(d["inner_base"]);stub(common["base_call"]);smart(common["base_smart"],bool(ptrs[0]));stub(d["inner_member"]);smart(d["member_smart"],bool(ptrs[1]))
    if kind:stub(d["outer_call"])
    regions={base:bytes(obj),SOURCE:bytes(src),**{p:bytes(c) for p,c in zip(CTRL,ctrls)}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SOURCE,SIZE))==src
    for p,c in zip(CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(CAS)==sum(bool(p) for p in ptrs) and trace.count(BASE)==trace.count(d["inner"])==1
    assert not set(trace)&{d["inner"]+off for off in d["inner_dead"]}
    for s in (common["base_smart"],d["member_smart"]):
        assert trace.count(s["va"])==trace.count(s["copy"]["target_va"])==trace.count(s["exchange"]["target_va"])==1
    stores=[BASE+common["base_point"]["store_offset"],d["inner"]+d["inner_point"]["store_offset"]]+([va+d["outer_point"]["store_offset"]] if kind else [])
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
    vals=[va,seed,kind,final,*obj,*src,*ctrls[0],*ctrls[1]]
    out=[*want,*src,*wc[0],*wc[1]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=current_catalog(a.catalog)
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    inspection=af.load_json(a.dependencies/"copy-constructor-dependency-inspection.json",INSPECT_SHA)
    desc,raw,rows,common,excluded=derive(data,image,text,symbols,rank,native,inspection)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"async-result-copy-families-fixtures.txt").open("w") as f:
        f.write("gt403-async-result-copy-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,common) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="AsyncResultCopyFamiliesModel::"+("CopyDerived" if d["kind"] else "CopyResult"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,dependency_artifact=16623298519,common=common,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="concrete zero-offset primary AsyncResult copy construction; distinct initialized source and destination; null or distinct positive nonoverflowing reference controls; original SmartPtr atomic snapshot/increment and exchange; no contention, lifetime, unwind or allocation claim")
    (a.out/"async-result-copy-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in excluded[:5]:print("excluded",hex(r["va"]),r["reason"])
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==len(desc) and len(models)+len(excluded)==215 and models and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","dependencies","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
