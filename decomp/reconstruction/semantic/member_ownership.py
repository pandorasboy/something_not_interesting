#!/usr/bin/env python3
"""Actual original typed SmartPtr member teardown and RefCountedObject base
destruction. D1-only direct entries are proved by owner RTTI and same-owner
primary destructor slots, not fabricated D2 aliases. Positive surviving
reference counts or null; no terminal disposal, allocation, unwind or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from vector_capacity_families import asm
from deleting_wrapper_bulk import words
PARENT=16855472906
PARENT_SHA="2f0c88dde3968f0be15f9eb3f2bf1c7215e4b06c76b0352ed8a3c05c520387b8"
PARENT_SUMMARY="251c9b8ecde0bd54e0e3739b210b625a514bbb3765606f5d061df1ecceca0af6"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
ROOTS=(0x155332c,0x16abec0,0x16a0368,0x16ab9c8)
REF=rb.REF;ERR=0x1424b30;STRING=0x12267ec
SMARTS=(0x15196f8,0x1523b0c,0x1228e28)
SIZE=128;CTRL=bs.OTHER;CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==71 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==2272
    assert summary["verified_union_count"]==30619 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert bs.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    p=rb.Proof(image,text,symbols,rank,current)
    hp=rb.Proof(image,text,symbols,old,current)
    shared,raw,sharedrows,proof=bs.derive(image,text,symbols,old)
    group=p.groups[GROUP];pending={r["va"]:r for r in group["members"] if r["va"] not in base and r["va"] not in ledger}
    assert set(ROOTS)<=set(pending) and not set(ROOTS)&baseline.EXCLUDED
    def exact(v,row):
        b=p.exact(row)
        assert current[v]["defined_symbol"]=="1" and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==row["name"]
        if v in raw:assert raw[v]==b
        raw[v]=b
        return b
    def binding(row,b,off):
        rec=p.binding(row,b,off);t=rec["target_va"]
        assert rec["symbol"] in [a for _,a in symbols[t]]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
        return rec
    def point(row,b,ao):
        v=row["va"]
        if any(a.endswith("D2Ev") for a in row["aliases"]):
            return p.vptr(row,b,ao,ao+4)
        # Exact direct D1-only export. The actual primary slot may point to
        # a separately exported D2 or D0; prove owner identity and relocation.
        assert v in ROOTS[:2] and all(a.endswith("D1Ev") for a in row["aliases"])
        owner=row["name"].rsplit("::~",1)[0]
        ref,=[x for x in row["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==ao+4]
        aw,lw=struct.unpack_from("<II",b,ao)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        got=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
        gp=rb.exact_pointer(image,got,p.vt);t=p.tables.get(owner)
        assert gp and t and t["rtti_evidence"]!="null_rtti" and gp["binding"]!="external_symbol_identity"
        assert gp["symbol"]==ref["symbol"]==t["vtable_symbol"] and p.vt[gp["symbol"]]["va"]==ref["symbol_va"]==t["vtable_va"]
        assert image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8) and t["address_point"]==t["vtable_va"]+16
        ss=[]
        for s in t["slots"].values():
            target=s["target_va"]
            if any(a.endswith(("D0Ev","D1Ev","D2Ev")) and a[:-4] in [x[:-4] for x in row["aliases"]] for _,a in symbols[target]):
                assert image.defined_function(rb.relocation(image,s["slot_va"]),set(symbols))[0]==target
                ss.append(s)
        assert ss,(owner,"no_same_owner_destructor_slot")
        assert struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        return dict(owner=owner,got=got,table=t["vtable_va"],point=t["address_point"],rtti="_ZTI"+gp["symbol"][4:],relocation=gp,same_owner_slots=ss,store_offset=ao+12,direct_D1_only=True)
    records={};ds={};dead={}
    for v in (REF,ERR):
        row=p.deps[v];b=exact(v,row);q=point(row,b,16)
        assert v in base and current[v]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
        off=48 if v==REF else 56
        rec=binding(row,b,off);assert rec["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
        dead[v]=[off]
        child=None
        if v==ERR:
            child=binding(row,b,36);assert child["target_va"]==REF and p.path(q["rtti"],ds[REF]["point"]["rtti"])
        ds[v]=dict(point=q,base=child)
    # Exact shared atomic helper and String wrapper; no synthetic destruction.
    for v in SMARTS:
        assert v in base and current[v]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose"
        assert shared[v]["kind"]==1 and raw[v]==exact(v,sharedrows[v])
        for off in (20,44):assert binding(sharedrows[v],raw[v],off)==shared[v]["exchange" if off==20 else "decref"]
        for rec in (shared[v]["exchange"],shared[v]["decref"],shared[v]["decrement"]):
            assert rec["target_va"] in base and words(image.file_bytes(rec["branch_va"],16))==rec["words"]
    row=p.deps[STRING];b=exact(STRING,row)
    rec=binding(row,b,16);assert rec["target_va"]==SMARTS[2]
    assert asm(b,STRING)==[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("ldr","x0, [x29, #0x18]"),("bl",f"#0x{rec['branch_va']:x}"),("ldp","x29, x30, [sp], #0x20"),("ret","")]
    for v,member,baseva in ((ROOTS[0],SMARTS[0],REF),(ROOTS[1],SMARTS[1],REF),(ROOTS[2],ROOTS[1],REF),(ROOTS[3],STRING,ERR)):
        row=pending[v];p.new(row);b=exact(v,row)
        assert len(b)==112 and rb.normalized(b,20,24,[e["offset"] for e in row["edges"]])==GROUP
        q=point(row,b,20)
        es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        assert set(es)=={44,52,72,88,96} and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
        assert es[44]["target_va"]==member and es[52]["target_va"]==baseva
        assert es[44]["symbol"].endswith(("D1Ev","D2Ev")) and es[52]["symbol"].endswith("D2Ev")
        assert struct.unpack_from("<I",b,40)[0]==0x91004000
        path=p.path(q["rtti"],ds[baseva]["point"]["rtti"]);assert path
        ds[v]=dict(point=q,member=es[44],base=es[52],rtti_path=path)
        dead[v]=[72,88,96]
        records[v]=dict(va=v,name=row["name"],size=row["size"],aliases=row["aliases"],body_sha256=row["body_sha256"],words=words(b))
    return ds,raw,records,shared,rec,dead
def fixture(v,seed,ds,raw,shared,string_rec,dead):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));ctrl=bytearray((i*7+seed*11)&255 for i in range(32))
    active=mode%4!=0
    count=(2,3,7,17,31,255,0x7ffffffe,0x7fffffff)[mode%8]
    sd.put(ctrl,8,count,4);rd=set();wr=set();slots={};closure={};bindings={};events=[];stored=[];initial_vptrs={};final_vptrs={};field=None
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raw[rec["target_va"]]
    def smart(t,off):
        nonlocal field
        assert field is None;field=off
        events.append(t);sd.put(obj,off,CTRL if active else 0,8)
        rd.update(sd.span(base+off,8));wr.update(sd.span(base+off,8))
        s=shared[t];stub(s["exchange"])
        if active:
            stub(s["decref"]);stub(s["decrement"])
            rd.update(sd.span(CTRL+8,4));wr.update(sd.span(CTRL+8,4))
    def visit(t,off):
        d=ds[t];q=d["point"];events.append(t);stored.append(t+q["store_offset"])
        initial_vptrs.setdefault(off,bias+q["point"]);final_vptrs[off]=bias+q["point"]
        slots[q["got"]]=q["table"];wr.update(sd.span(base+off,8))
        if "member" in d:
            m=d["member"];stub(m);target=m["target_va"]
            if target in ds:visit(target,off+16)
            elif target==STRING:
                events.append(STRING);stub(string_rec);smart(SMARTS[2],off+16)
            else:smart(target,off+16)
        if d["base"]:stub(d["base"]);visit(d["base"]["target_va"],off)
    visit(v,0)
    for o,x in initial_vptrs.items():sd.put(obj,o,x,8)
    expected=bytearray(obj);ec=bytearray(ctrl)
    for o,x in final_vptrs.items():sd.put(expected,o,x,8)
    assert field==(32 if v==ROOTS[2] else 16)
    sd.put(expected,field,0,8)
    if active:sd.put(ec,8,count-1,4)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,[base],{base:bytes(obj),CTRL:bytes(ctrl)},rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected and bytes(u.mem_read(CTRL,32))==ec
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    # Ref base can execute twice for nested SessionInfo; preserve exact order.
    assert [pc for pc in trace if pc in set(events)]==events and [pc for pc in trace if pc in set(stored)]==stored
    assert trace.count(bs.DECREF)==trace.count(bs.DEC)==int(active) and bs.DECREF+60 not in trace
    assert not set(trace)&{t+off for t in events if t in dead for off in dead[t]}
    code={t+4*i:(t,w) for t,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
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
    # C++ derives offsets and actual effect from root identity, not a list of expected writes.
    vals=[v,seed,bias+ds[REF]["point"]["point"],*obj,*ctrl]
    out=[*expected,*ec]
    return dict(va=v,seed=seed,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,vptr_stores=stored,events=events)
def generate(a):
    a.out.mkdir()
    try:ds,raw,records,shared,rec,dead=derive(a.inputs)
    except Exception:
        (a.out/"member_ownership_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"member_ownership_fixtures.txt").open("w") as f:
        f.write("gt403-member-ownership-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,ds,raw,shared,rec,dead) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=models,records=records,descriptors=ds,smart_descriptors={v:shared[v] for v in SMARTS},string_binding=rec,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"member_ownership_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==4 and len(cases)==128 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
