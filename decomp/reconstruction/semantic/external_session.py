#!/usr/bin/env python3
"""Actual ExternalSessionInfo and enclosing InternalResult destruction:
FeatureSwitch base vptr writes, GUID/String ownership and original nonterminal
atomic release. No terminal disposal, unwind, heap release or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16858761270
PARENT_SHA="5ef77b54104d62c4bc0c4b4eafbb14fbffc4fefe7ecc4f0e7a51ec0177cad694"
PARENT_SUMMARY="9ace5493f3806939964cccdf56cce8dbdc2f1a29275408c19852f5ab8ec65b23"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
REF=rb.REF;STRING=0x12267ec;SMART=0x1228e28
EXTERNAL=0x145ecf0;FEATURE=0x16abe58;SPACE=0x1407370;USER=0x145ec3c;GUID=0x1406c30
WRAPPERS={0x16a01ac:EXTERNAL}
ROOTS=(EXTERNAL,*WRAPPERS)
MEMBERS={EXTERNAL:((24,FEATURE,56),(36,SPACE,40),(48,USER,24),(60,STRING,8))}
INS_SHA="2595f8a2ff2fb68c1b94f0c684ccb434c198b92a51f64b0d5cdf8e0534ee01c5"
SIZE=128;CTRLS=[bs.OTHER+0x1000*j for j in range(3)];CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==105 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==3360
    assert summary["verified_union_count"]==30653 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED and set(ROOTS)<=defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert bs.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    p=rb.Proof(image,text,symbols,rank,current)
    shared,raw,sharedrows,_=bs.derive(image,text,symbols,old)
    group=p.groups[GROUP];pending={r["va"]:r for r in group["members"] if r["va"] not in base and r["va"] not in ledger}
    assert set(WRAPPERS)<=set(pending)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    records={};ds={};dead={}
    def exact(v,row):
        b=p.exact(row)
        assert current[v]["defined_symbol"]=="1" and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==row["name"]
        if v in raw:assert raw[v]==b
        raw[v]=b
        records[v]=dict(va=v,name=row["name"],size=row["size"],aliases=row["aliases"],body_sha256=row["body_sha256"],words=words(b))
        return b
    def binding(row,b,off):
        rec=p.binding(row,b,off);t=rec["target_va"]
        assert rec["symbol"] in [a for _,a in symbols[t]] and words(image.file_bytes(rec["branch_va"],16))==rec["words"]
        return rec
    row=p.deps[REF];b=exact(REF,row);q=p.vptr(row,b,16,20)
    assert current[REF]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy" and binding(row,b,48)["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
    ds[REF]=dict(point=q,calls=[]);dead[REF]=[48]
    row=p.deps[STRING];b=exact(STRING,row);rec=binding(row,b,16);assert rec["target_va"]==SMART and STRING in base
    assert SMART in base and shared[SMART]["kind"]==1
    s=shared[SMART]
    for off,key in ((20,"exchange"),(44,"decref")):assert binding(sharedrows[SMART],raw[SMART],off)==s[key]
    for r in (s["exchange"],s["decref"],s["decrement"]):
        assert r["target_va"] in base and words(image.file_bytes(r["branch_va"],16))==r["words"]
    assert s["decref"]["target_va"]==bs.DECREF and s["decrement"]["target_va"]==bs.DEC
    # FeatureSwitch's primary and base identities are pinned by the older rank.
    hp=rb.Proof(image,text,symbols,old,current)
    row=next(m for g in old["groups"] for m in g["members"] if m["va"]==FEATURE)
    b=exact(FEATURE,row);q=hp.vptr(row,b,16,20)
    assert FEATURE in base and current[FEATURE]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
    path=p.path(q["rtti"],ds[REF]["point"]["rtti"]);assert path
    es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
    assert set(es)=={36,56} and es[36]["target_va"]==REF and es[36]["symbol"].endswith("D2Ev") and es[56]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
    ds[FEATURE]=dict(point=q,calls=[dict(offset=0,binding=es[36])],rtti_path=path);dead[FEATURE]=[56]
    inspect=json.loads(pinned(i/"inspection"/"notification-delete-inspection.json",INS_SHA))
    assert inspect["elf_sha256"]==mc.lift.SHA and inspect["coverage_credit"]==0
    row=next(m for m in inspect["bodies"] if m["va"]==GUID)
    assert GUID in base and current[GUID]["semantic_model"]=="FramedDelegationModel::defined_plt"
    b=exact(GUID,row);ins=list(dis.disasm(b,GUID))
    assert [[x.mnemonic,x.op_str] for x in ins]==row["asm"] and len(b)==32 and ins[4].mnemonic=="add" and ins[4].operands[2].imm==8
    e,=row["edges"];assert e["offset"]==20
    rr=dict(row,edges=[dict(e,kind="call")]);recg=binding(rr,b,20);assert recg["target_va"]==STRING
    ds[GUID]=dict(calls=[dict(offset=8,binding=recg)])
    for v in (SPACE,USER):
        row=p.deps[v];b=exact(v,row);assert v in base and current[v]["semantic_model"]=="FramedDelegationModel::defined_plt"
        assert len(b)==28 and [e["offset"] for e in row["edges"]]==[16]
        recg=binding(row,b,16);assert recg["target_va"]==GUID
        ins=list(dis.disasm(b,v));assert ins[3].mnemonic=="ldr" and ins[3].op_str=="x0, [x29, #0x18]"
        ds[v]=dict(calls=[dict(offset=0,binding=recg)])
    for v,plan in MEMBERS.items():
        row=p.deps[v];p.new(row);b=exact(v,row);assert all(a.endswith(("D1Ev","D2Ev")) for a in row["aliases"]) and any(a.endswith("D2Ev") for a in row["aliases"])
        ins=list(dis.disasm(b,v));assert len(ins)*4==len(b)
        es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        calls=[]
        for off,target,offset in plan:
            assert es[off]["target_va"]==target and es[off]["symbol"].endswith(("D1Ev","D2Ev"))
            if offset:assert ins[off//4-1].mnemonic=="add" and ins[off//4-1].op_str.split(", ")[:2]==["x0","x0"] and ins[off//4-1].operands[2].imm==offset
            else:assert ins[off//4-1].mnemonic=="ldr" and ins[off//4-1].op_str=="x0, [x29, #0x28]"
            calls.append(dict(offset=offset,binding=es[off]))
        end=plan[-1][0]+4;assert ins[end//4].mnemonic=="b" and ins[end//4].operands[0].imm==v+len(b)-12
        skipped=sorted(set(es)-{x[0] for x in plan})
        assert all(off>end and (es[off]["target_va"] in (STRING,SPACE,USER) or es[off]["symbol"]=="_Unwind_Resume") for off in skipped)
        assert es[skipped[-1]]["symbol"]=="_Unwind_Resume"
        ds[v]=dict(calls=calls);dead[v]=skipped
    for v,member in WRAPPERS.items():
        row=pending[v];p.new(row);b=exact(v,row)
        assert len(b)==112 and rb.normalized(b,20,24,[e["offset"] for e in row["edges"]])==GROUP
        q=p.vptr(row,b,20,24);es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        assert set(es)=={44,52,72,88,96} and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
        assert es[44]["target_va"]==member and es[52]["target_va"]==REF and es[44]["symbol"].endswith(("D1Ev","D2Ev")) and es[52]["symbol"].endswith("D2Ev")
        assert struct.unpack_from("<I",b,40)[0]==0x91004000
        path=p.path(q["rtti"],ds[REF]["point"]["rtti"]);assert path
        ds[v]=dict(point=q,calls=[dict(offset=16,binding=es[44]),dict(offset=0,binding=es[52])],rtti_path=path);dead[v]=[72,88,96]
    return ds,raw,records,s,rec,dead
def fixture(v,seed,ds,raw,s,string_rec,dead):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    ctrls={p:bytearray((i*7+seed*11+j*13)&255 for i in range(32)) for j,p in enumerate(CTRLS)}
    counts=[2,7,0x7ffffff0]
    rd=set();wr=set();slots={};closure={};bindings={};events=[];stored=[];initial_vptrs={};final_vptrs={};fields=[];decrements=[]
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raw[rec["target_va"]]
    def smart(off):
        j=len(fields);assert off not in fields;fields.append(off);events.extend([STRING,SMART]);stub(string_rec);stub(s["exchange"])
        active=mode!=0 and (mode+j)%4!=0
        k=(mode+j)%3;p=CTRLS[k] if active else 0
        sd.put(obj,off,p,8);rd.update(sd.span(base+off,8));wr.update(sd.span(base+off,8))
        if active:
            counts[k]+=1;decrements.append(p)
            stub(s["decref"]);stub(s["decrement"])
            rd.update(sd.span(p+8,4));wr.update(sd.span(p+8,4))
    def visit(t,off):
        d=ds[t];events.append(t)
        if "point" in d:
            q=d["point"];stored.append(t+q["store_offset"])
            initial_vptrs.setdefault(off,bias+q["point"]);final_vptrs[off]=bias+q["point"]
            slots[q["got"]]=q["table"];wr.update(sd.span(base+off,8))
        for c in d["calls"]:
            m=c["binding"];stub(m);target=m["target_va"];o=off+c["offset"]
            if target==STRING:smart(o)
            else:visit(target,o)
    visit(v,0)
    for o,x in initial_vptrs.items():sd.put(obj,o,x,8)
    for p,c in zip(CTRLS,counts):sd.put(ctrls[p],8,c,4)
    expected=bytearray(obj);ec={p:bytearray(b) for p,b in ctrls.items()}
    for o,x in final_vptrs.items():sd.put(expected,o,x,8)
    for off in fields:sd.put(expected,off,0,8)
    for p in decrements:
        n=sd.get(ec[p],8,4);assert n>=2;sd.put(ec[p],8,n-1,4)
    regions={base:bytes(obj),**{p:bytes(b) for p,b in ctrls.items()}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected and all(bytes(u.mem_read(p,32))==ec[p] for p in CTRLS)
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert [pc for pc in trace if pc in set(events)]==events and [pc for pc in trace if pc in set(stored)]==stored
    assert trace.count(bs.DECREF)==trace.count(bs.DEC)==len(decrements) and bs.DECREF+60 not in trace
    assert not set(trace)&{t+off for t in events if t in dead for off in dead[t]}
    code={t+4*j:(t,w) for t,b in {v:raw[v],**closure}.items() for j,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if code.get(nxt,(None,))[0]!=owner:assert nxt in bindings
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[v,seed,bias+ds[REF]["point"]["point"],*CTRLS,*obj,*[x for p in CTRLS for x in ctrls[p]]]
    out=[*expected,*[x for p in CTRLS for x in ec[p]]]
    return dict(va=v,seed=seed,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,vptr_stores=stored,events=events,fields=fields,decrements=decrements)
def generate(a):
    a.out.mkdir()
    try:ds,raw,records,s,rec,dead=derive(a.inputs)
    except Exception:
        (a.out/"external_session_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"external_session_fixtures.txt").open("w") as f:
        f.write("gt403-external-session-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,j,ds,raw,s,rec,dead) for j in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=models,records=records,descriptors=ds,smart_descriptor=s,string_binding=rec,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"external_session_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==2 and len(cases)==64 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
