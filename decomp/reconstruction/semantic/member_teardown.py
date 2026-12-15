#!/usr/bin/env python3
"""Actual ProfileInfo optional and String ownership and concrete enclosing
member destruction; initialized empty map/set tree teardown. Positive surviving
shared counts, no nonempty tree deletion, heap release, unwind or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16866192506
PARENT_SHA="1bdb11d482050c4e98f4649bf3b664cfd2561c2446598dd0274415a4c6f60ce9"
PARENT_SUMMARY="523edc6ab5737c0de5d60489880837e179c76eaff748fc0b2a92734f2d81378b"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
REF=rb.REF;STRING=0x12267ec;SMART=0x1228e28
PROFILE=0x14e6ab0;CLEAR=0x155203c;OPTIONAL=0x14e6900;USER=0x145ec3c;GUID=0x1406c30;PID=0x1412f60
INSPECTION=16867470740
INS_SHA="43ee53bd70fbc6e6eb11ad04200ecc61000743cddb4354c6531dcc109e08cc5b"
PROFILES={0x1544424:PROFILE,0x16aa848:PROFILE}
TREES={
0x169f1a8:(16,(0x14dffd8,0x14dffbc,0x154fc24,0x15a2b3c,0x15a2ae0)),
0x169f23c:(16,(0x14dfb14,0x14dfaf8,0x154f5b0,0x15a2754,0x15a26f8)),
0x169f2d0:(16,(0x14cd3e0,0x14cd3c4,0x154a104,0x159b808,0x159b7ac)),
0x169f92c:(16,(0x15d0518,0x15d04fc,0x161da14,0x164c794,0x164c738)),
0x169f9c0:(16,(0x15cfb1c,0x15cfb00,0x161d1c4,0x164c1d4,0x164c178)),
0x169fa54:(16,(0x15cf120,0x15cf104,0x161c974,0x164bc14,0x164bbb8)),
0x169fae8:(16,(0x15ce438,0x15ce41c,0x161bd28,0x164b1a0,0x164b144)),
0x169fff0:(16,(0x14cee74,0x14cee58,0x154a948,0x159c558,0x159c4fc)),
0x16a0084:(16,(0x14cff50,0x14cff34,0x154b6f0,0x159d284,0x159d228)),
0x16a2560:(16,(0x14e0e38,0x14e0e1c,0x1550248,0x15a3110,0x15a30b4)),
0x16a2afc:(16,(0x14ddfa8,0x14ddf8c,0x154ec14,0x15a213c,0x15a20e0)),
0x16ac314:(16,(0x14653e8,0x14653cc,0x15267b8,0x15719c0,0x1571964)),
0x16abaf4:(16,(0x14141d4,0x14141b8,0x1512f84,0x1560468,0x156040c)),
0x169ebe0:(24,(0x1503cc0,0x1503c64,0x1503c48,0x155a864,0x15b0d48,0x15b0cec)),
0x169ec74:(24,(0x1504624,0x15045c8,0x15045ac,0x155ac58,0x15b1100,0x15b10a4)),
0x16a075c:(24,(0x1505288,0x150522c,0x1505210,0x155b118,0x15b1580,0x15b1524)),
0x16a0d38:(24,(0x15028bc,0x1502860,0x1502844,0x155a2e8,0x15b0708,0x15b06ac))}
WRAPPERS={**PROFILES,**{v:plan[1][0] for v,plan in TREES.items()}}
ROOTS=(PROFILE,*WRAPPERS)
SIZE=128;CTRLS=[bs.OTHER+0x1000*j for j in range(3)];CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==170 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==5440
    assert summary["verified_union_count"]==30718 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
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
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and set(ROOTS)<=set(ins["roots"])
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
            assert es[off]["symbol"].endswith(("D1Ev","D2Ev")) or target==CLEAR
            calls.append(dict(offset=offset,binding=es[off]))
        assert sorted(set(es)-{x[0] for x in spec})==skip
        ds[v]=dict(calls=calls);dead[v]=skip
        return ii,es
    b,ii,row=inspected(CLEAR);assert CLEAR in base and not row["edges"] and row["asm"]==[["sub","sp, sp, #0x10"],["str","x0, [sp, #8]"],["ldr","x0, [sp, #8]"],["strb","wzr, [x0, #0x10]"],["add","sp, sp, #0x10"],["ret",""]]
    ds[CLEAR]=dict(calls=[],clear=16);dead[CLEAR]=[]
    for v,t,o,site in ((OPTIONAL,USER,0,16),(USER,GUID,0,16),(PID,GUID,0,16),(GUID,STRING,8,20)):
        assert v in base
        plan(v,((site,t,o),),[])
    ii,es=plan(PROFILE,((24,CLEAR,24),(36,STRING,64),(48,STRING,56),(60,STRING,48),(72,OPTIONAL,24),(84,PID,8)),[104,124,144,164,184,192])
    assert es[192]["symbol"]=="_Unwind_Resume" and ii[22].mnemonic=="b" and ii[22].operands[0].imm==PROFILE+196
    p.new(p.deps[PROFILE]);assert raw[PROFILE]==p.exact(p.deps[PROFILE])
    for v,(offset,chain) in TREES.items():
        for j,t in enumerate(chain[:-3]):
            site=20 if j==0 and offset==24 else 16
            plan(t,((site,chain[j+1],8 if site==20 else 0),),[])
        tree,getter,erase=chain[-3:]
        b,ii,row=inspected(tree);assert tree in base and len(b)==40 and row["asm"][:4]==[["stp","x29, x30, [sp, #-0x20]!"],["mov","x29, sp"],["str","x0, [x29, #0x18]"],["ldr","x0, [x29, #0x18]"]]
        assert row["asm"][5:7]==[["mov","x1, x0"],["ldr","x0, [x29, #0x18]"]] and row["asm"][-2:]==[["ldp","x29, x30, [sp], #0x20"],["ret",""]]
        assert [e["offset"] for e in row["edges"]]==[16,28]
        ge=binding(row,b,16);er=binding(row,b,28);assert ge["target_va"]==getter and er["target_va"]==erase and "8_M_beginEv" in ge["symbol"] and "8_M_eraseE" in er["symbol"]
        gb,gi,gr=inspected(getter);assert getter in base and not gr["edges"] and gr["asm"]==[["sub","sp, sp, #0x10"],["str","x0, [sp, #8]"],["ldr","x0, [sp, #8]"],["ldr","x0, [x0, #0x10]"],["add","sp, sp, #0x10"],["ret",""]]
        eb,ei,rr=inspected(erase);assert erase in base and len(eb)==92 and rr["asm"][:4]==[["stp","x29, x30, [sp, #-0x30]!"],["mov","x29, sp"],["str","x0, [x29, #0x18]"],["str","x1, [x29, #0x10]"]]
        assert ei[4].mnemonic=="b" and ei[4].operands[0].imm==erase+72 and rr["asm"][18:20]==[["ldr","x0, [x29, #0x10]"],["cmp","x0, xzr"]] and ei[20].mnemonic=="b.ne" and ei[20].operands[0].imm==erase+20 and rr["asm"][21:]==[["ldp","x29, x30, [sp], #0x30"],["ret",""]]
        # Pin every excluded call as well as the actual empty path.
        assert [e["offset"] for e in rr["edges"]]==[24,36,44,60]
        for e in rr["edges"]:binding(rr,eb,e["offset"])
        ds[tree]=dict(calls=[dict(offset=0,binding=ge),dict(offset=0,binding=er)])
        ds[getter]=dict(calls=[],empty_root=16);ds[erase]=dict(calls=[])
        dead[tree]=dead[getter]=[];dead[erase]=[24,36,44,60]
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
    rd=set();wr=set();slots={};closure={};bindings={};events=[];stored=[];initial_vptrs={};final_vptrs={};fields=[];decrements=[];clears=[];empty_roots=[]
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
    return dict(va=v,seed=seed,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,vptr_stores=stored,events=events,fields=fields,decrements=decrements,clears=clears,empty_roots=empty_roots)
def generate(a):
    a.out.mkdir()
    try:ds,raw,records,s,rec,dead=derive(a.inputs)
    except Exception:
        (a.out/"member_teardown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"member_teardown_fixtures.txt").open("w") as f:
        f.write("gt403-member-teardown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,j,ds,raw,s,rec,dead) for j in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,records=records,descriptors=ds,smart_descriptor=s,string_binding=rec,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"member_teardown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==20 and len(cases)==640 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
