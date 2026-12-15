#!/usr/bin/env python3
"""Actual typed member destruction with initialized null-storage vectors,
null auto_ptr, optional String members and surviving shared counts.
No nonempty vector teardown, allocation, terminal release or unwind."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16867123059
PARENT_SHA="dd412fed06fdf96f9f433b22dbfc71502c70c1eaf9d641097fd091310ab40e1c"
PARENT_SUMMARY="5710e9eac68ded1745a9a364c719019666910a69c55ab876ff583bb1d78c797b"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
REF=rb.REF;STRING=0x12267ec;SMART=0x1228e28
INSPECTION=16867470740
INS_SHA="43ee53bd70fbc6e6eb11ad04200ecc61000743cddb4354c6531dcc109e08cc5b"
SPACE=0x1490604;PROFILE=0x148f530;CLUB=0x15ceee8;APP=0x1457680;AGE=0x14574c0;IMAGES=0x1457354;BOOL=0x165491c;AUTO=0x153c878
WRAPPERS={0x169eb4c:0x1501d80,0x169f080:0x14fb318,0x169f520:0x14b6f40,0x169f648:SPACE,0x16a02d4:PROFILE,0x16a78e4:CLUB,0x16a0240:0x1595bf4,0x169fe34:APP}
ROOTS=(SPACE,PROFILE,CLUB,APP,AGE,IMAGES,BOOL,*WRAPPERS)
SIZE=352;CTRLS=[bs.OTHER+0x1000*j for j in range(3)];CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==190 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6080
    assert summary["verified_union_count"]==30738 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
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
    ins=json.loads(pinned(i/"inspection"/"member-teardown-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and set(WRAPPERS)<=set(ins["roots"])
    rows={r["va"]:r for r in ins["bodies"]}
    def inspected(v):
        row=rows[v];b=exact(v,row);ii=list(dis.disasm(b,v))
        assert [[x.mnemonic,x.op_str] for x in ii]==row["asm"]
        es=[]
        for x in ii:
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+len(b):continue
            es.append(dict(offset=x.address-v,target=t,binding=mc.STUBS.get(t)))
        assert es==row["edges"]
        return b,ii,dict(row,edges=[dict(e,kind="call") for e in row["edges"]])
    def plan(v,spec,skip):
        b,ii,row=inspected(v);assert v in base or v in ROOTS
        es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        calls=[]
        for off,target,offset in spec:
            assert es[off]["target_va"]==target
            x=ii[off//4-1]
            if offset:assert x.mnemonic=="add" and x.op_str.split(", ")[:2]==["x0","x0"] and x.operands[2].imm==offset
            else:assert x.mnemonic=="ldr" and x.op_str.startswith("x0, [x29, #")
            assert es[off]["symbol"].endswith(("D1Ev","D2Ev")) 
            calls.append(dict(offset=offset,binding=es[off]))
        assert sorted(set(es)-{x[0] for x in spec})==skip
        ds[v]=dict(calls=calls);dead[v]=skip
        return ii,es
    # Explicit normal-return call plans, independently specified member offsets.
    # All other direct edges are pinned and excluded from execution.
    def member(v,spec):
        b,ii,row=inspected(v)
        sites={x[0] for x in spec};skip=[e["offset"] for e in row["edges"] if e["offset"] not in sites]
        plan(v,spec,skip)
        if skip:
            assert row["edges"][-1]["binding"]["symbol"]=="_Unwind_Resume"
            x=ii[spec[-1][0]//4+1];assert x.mnemonic=="b" and x.operands[0].imm==v+len(b)-12
        if v in ROOTS:
            assert all(a.endswith(("D1Ev","D2Ev")) for a in row["aliases"])
    for v,t,o in ((0x1501d80,0x1501d24,8),(0x14b6f40,0x14b6ec0,8),(0x14fb294,0x1406c30,0),(0x148ec08,0x1406c30,0),(0x1407370,0x1406c30,0),(0x1412f60,0x1406c30,0),(0x140a734,0x1406c30,0),(0x1406c30,STRING,8),(0x1457250,STRING,0),(0x145743c,0x140738c,0),(0x1595bf4,0x15e65c4,0),(0x15e65c4,0x162848c,0)):
        member(v,((20 if o else 16,t,o),))
    # _Bvector_base destructor calls its actual _M_deallocate helper.
    b,ii,row=inspected(0x162848c);e=binding(row,b,16);assert e["target_va"]==BOOL
    assert row["size"]==28 and len(row["edges"])==1
    ds[0x162848c]=dict(calls=[dict(offset=0,binding=e)]);dead[0x162848c]=[]
    b,ii,row=inspected(BOOL);assert len(b)==92 and row["asm"][3:7]==[["ldr","x0, [x29, #0x18]"],["ldr","x0, [x0]"],["cmp","x0, xzr"],["b.eq","#"+hex(BOOL+84)]]
    e=binding(row,b,80);assert e["target_va"]==0x1673a10
    ds[BOOL]=dict(calls=[],null_storage=40);dead[BOOL]=[80]
    b,ii,row=inspected(AUTO);assert len(b)==60 and row["asm"][4:8]==[["ldr","x0, [x29, #0x28]"],["ldr","x19, [x0]"],["cmp","x19, xzr"],["b.eq","#"+hex(AUTO+48)]]
    assert [binding(row,b,o)["target_va"] for o in (36,44)]==[0x153c6f8,0x1436b50]
    ds[AUTO]=dict(calls=[],null_storage=8);dead[AUTO]=[36,44]
    member(0x14fb318,((24,0x14fb294,32),(36,0x14fb278,8)))
    member(SPACE,((24,AUTO,104),(36,0x148ec08,72),(48,0x1407370,56),(60,STRING,48),(72,0x140738c,24),(84,STRING,16),(96,STRING,8)))
    member(PROFILE,((24,AUTO,120),(36,0x148ec08,88),(48,0x1412f60,72),(60,0x1407370,56),(72,STRING,48),(84,0x140738c,24),(96,STRING,16),(108,STRING,8)))
    member(CLUB,((24,0x15cee34,48),(36,0x15cee18,24),(44,0x15ce790,0)))
    member(AGE,((24,0x145743c,32),(36,0x1457250,16),(44,0x1457250,0)))
    member(IMAGES,tuple((24+12*j,0x1457250,96-16*j) for j in range(6))+((92,0x1457250,0),))
    member(APP,((24,STRING,280),(36,AGE,216),(48,0x1457250,200),(60,IMAGES,88),(72,0x1457250,72),(84,0x1457250,56),(96,0x1407370,40),(108,STRING,32),(120,STRING,24),(132,0x140a734,8)))
    # Exact vector normal path: allocator getter, empty range and null deallocator.
    for wrapper,vec,getter,rng,base_d,dealloc in (
        (0x1501d24,0x1559dec,0x15b023c,0x15b0250,0x15b01dc,0x16014b0),
        (0x14fb278,0x1557e2c,0x15a7074,0x15a7088,0x15ad9b4,0x15a70d8),
        (0x14b6ec0,0x154614c,0x15978bc,0x15978d0,0x1597864,0x1598100),
        (0x140738c,0x1510c98,0x155d56c,0x155d580,0x155d528,0x156de94),
        (0x15cee34,0x161c680,0x15dad70,0x15dade0,0x164b7dc,0x15dae30),
        (0x15cee18,0x161c5e0,0x15db0a4,0x15db114,0x164b758,0x15db164),
        (0x15ce790,0x161c174,0x15db3d0,0x15db440,0x164b3fc,0x15db490)):
        member(wrapper,((16,vec,0),))
        b,ii,row=inspected(vec);assert vec in base and len(b)==100
        assert [e["offset"] for e in row["edges"]]==[36,52,60,76,84]
        es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        assert [es[o]["target_va"] for o in (36,52,60,76)]==[getter,rng,base_d,base_d] and es[84]["symbol"]=="_Unwind_Resume"
        assert row["asm"][5]==["ldr","x20, [x0]"] and row["asm"][7]==["ldr","x19, [x0, #8]"]
        ds[vec]=dict(calls=[dict(offset=0,binding=es[o]) for o in (36,52,60)],empty_vector=True);dead[vec]=[76,84]
        b,ii,row=inspected(getter);assert getter in base and len(b)==20 and not row["edges"] and row["asm"]==[["sub","sp, sp, #0x10"],["str","x0, [sp, #8]"],["ldr","x0, [sp, #8]"],["add","sp, sp, #0x10"],["ret",""]]
        ds[getter]=dict(calls=[]);dead[getter]=[]
        b,ii,row=inspected(rng);assert rng in base and len(b)==80
        assert row["asm"][5]==["b","#"+hex(rng+56)] and row["asm"][14:18]==[["ldr","x1, [x29, #0x28]"],["ldr","x0, [x29, #0x20]"],["cmp","x1, x0"],["b.ne","#"+hex(rng+24)]]
        assert [e["offset"] for e in row["edges"]]==[28,40]
        for o in (28,40):binding(row,b,o)
        ds[rng]=dict(calls=[]);dead[rng]=[28,40]
        b,ii,row=inspected(base_d);assert base_d in base and len(b) in (68,88,96)
        e,=row["edges"];br=binding(row,b,e["offset"]);assert br["target_va"]==dealloc
        assert row["asm"][4][1].endswith("[x0]") and row["asm"][6]==["ldr","x0, [x0, #0x10]"]
        ds[base_d]=dict(calls=[dict(offset=0,binding=br)]);dead[base_d]=[]
        b,ii,row=inspected(dealloc);assert dealloc in base and len(b)==56 and row["asm"][5:8]==[["ldr","x0, [x29, #0x20]"],["cmp","x0, xzr"],["b.eq","#"+hex(dealloc+48)]]
        binding(row,b,44);ds[dealloc]=dict(calls=[]);dead[dealloc]=[44]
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
    rd=set();wr=set();slots={};closure={};bindings={};events=[];stored=[];initial_vptrs={};final_vptrs={};fields=[];decrements=[];clears=[];empty_roots=[];vectors=[];nulls=[]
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
        if t in (0x1457250,0x145743c):
            sd.put(obj,off+(8 if t==0x1457250 else 24),mode%2,1)
        if d.get("empty_vector"):
            vectors.append(off);sd.put(obj,off,0,8);sd.put(obj,off+8,0,8);sd.put(obj,off+16,0,8);rd.update(sd.span(base+off,24))
        if "null_storage" in d:
            n=d["null_storage"];nulls.append((off,n));obj[off:off+n]=bytes(n);rd.update(sd.span(base+off,8))
        if "clear" in d:
            o=off+d["clear"];clears.append(o);sd.put(obj,o,mode%2,1);wr.update(sd.span(base+o,1))
        if "empty_root" in d:
            o=off+d["empty_root"];empty_roots.append(o);sd.put(obj,o,0,8);rd.update(sd.span(base+o,8))
            # Proper empty RB header: red, root null, self-linked extrema, count zero.
            sd.put(obj,o-8,0,4);sd.put(obj,o+8,base+o-8,8);sd.put(obj,o+16,base+o-8,8);sd.put(obj,o+24,0,8)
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
    for off in clears:sd.put(expected,off,0,1)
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
    out=[*u.mem_read(base,SIZE),*[x for p in CTRLS for x in u.mem_read(p,32)]]
    return dict(va=v,seed=seed,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,vptr_stores=stored,events=events,fields=fields,decrements=decrements,clears=clears,empty_roots=empty_roots,vectors=vectors,nulls=nulls)
def generate(a):
    a.out.mkdir()
    try:ds,raw,records,s,rec,dead=derive(a.inputs)
    except Exception:
        (a.out/"vector_member_teardown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"vector_member_teardown_fixtures.txt").open("w") as f:
        f.write("gt403-vector-member-teardown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,j,ds,raw,s,rec,dead) for j in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,records=records,descriptors=ds,smart_descriptor=s,string_binding=rec,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"vector_member_teardown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==15 and len(cases)==480 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
