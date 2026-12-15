#!/usr/bin/env python3
"""WallPost, ConfigInfo and HttpResponse actual typed member destruction.
Initialized empty trees and null-storage vectors; typed surviving shared
reference releases, exact primary vptr stores. No terminal release or unwind."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16868647390
PARENT_SHA="84afa921fbab98a64f816694cf77a95997ff9def790d62c9d06ef0b5e2af9b52"
PARENT_SUMMARY="69aa1f77eedb9581b1ccde141c3f8956b2e10073e3a85466f613785f48356ca2"
GROUP="c44930c21a058f1382cbc6a5a09b986166c05e2876d5de49cbeb5c3ddda0e6c7"
REF=rb.REF;STRING=0x12267ec;SMART=0x1228e28
INSPECTION=16867470740
INS_SHA="43ee53bd70fbc6e6eb11ad04200ecc61000743cddb4354c6531dcc109e08cc5b"
WALL=0x14fd040;CONFIG=0x16aafd0;CUSTOM=0x148501c;HTTP=0x14b2c20;HEADER=0x1413608
JSON=0x155332c;JSMART=0x15196f8;HSMART=0x1514cc4;ERASE=0xae21f8
WRAPPERS={0x169ed08:WALL,0x16a2cd8:CONFIG,0x16ab214:HTTP}
ROOTS=(WALL,CONFIG,CUSTOM,HTTP,HEADER,*WRAPPERS)
SIZE=768;CTRLS=[bs.OTHER+0x1000*j for j in range(5)];CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==205 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6560
    assert summary["verified_union_count"]==30753 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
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
        b,ii,row=inspected(v);assert v in base or v in ROOTS or v in ledger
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
    def point(row,b,ao):
        v=row["va"]
        if any(a.endswith("D2Ev") for a in row["aliases"]):
            return p.vptr(row,b,ao,ao+4)
        # Exact direct D1-only export. The actual primary slot may point to
        # a separately exported D2 or D0; prove owner identity and relocation.
        assert v in (JSON,0x16ab214) and all(a.endswith("D1Ev") for a in row["aliases"])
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
    for v,t,o in ((0x1407370,0x1406c30,0),(0x1412f60,0x1406c30,0),(0x1406c30,STRING,8),(0x1461034,0x1460f1c,136),(0x1460f1c,STRING,16)):
        member(v,((20 if o else 16,t,o),))
    for sm in (JSMART,HSMART):
        assert sm in base and shared[sm]["kind"]==1 and raw[sm]==exact(sm,sharedrows[sm])
        for off,k in ((20,"exchange"),(44,"decref")):assert binding(sharedrows[sm],raw[sm],off)==shared[sm][k]
        for x in (shared[sm]["exchange"],shared[sm]["decref"],shared[sm]["decrement"]):
            assert x["target_va"] in base and words(image.file_bytes(x["branch_va"],16))==x["words"]
    assert JSON in ledger and ledger[JSON]["model"]=="MemberOwnershipModel::Destroy"
    def polymorphic(v,spec,skip,checkbase):
        row=p.deps.get(v) or next(m for g in rank["groups"] for m in g["members"] if m["va"]==v)
        b=exact(v,row);q=point(row,b,20)
        ii,es=plan(v,spec,skip)
        assert es[skip[0]]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[skip[-1]]["symbol"]=="_Unwind_Resume"
        if checkbase:
            path=p.path(q["rtti"],ds[REF]["point"]["rtti"]);assert path;ds[v]["rtti_path"]=path
        ds[v]["point"]=q
    polymorphic(JSON,((44,JSMART,16),(52,REF,0)),[72,88,96],True)
    member(WALL,((24,0x14fd024,160),(36,0x14fd008,136),(48,JSON,104),(60,STRING,96),(72,0x1407370,80),(84,0x1412f60,64),(96,0x1412f60,48),(108,STRING,40),(120,STRING,16),(132,STRING,8)))
    member(HEADER,((24,STRING,56),(36,0x14135ec,8)))
    member(CUSTOM,((24,0x14135ec,56),(36,0x1485000,8)))
    polymorphic(HTTP,((44,HSMART,80),(56,HEADER,8)),[76,96,104],False)
    polymorphic(CONFIG,((44,0x14135ec,648),(56,0x1485000,600),(68,CUSTOM,392),(80,0x1461034,208),(92,0x1484fc8,160),(104,0x14135ec,112),(116,0x14135ec,64),(128,0x14135ec,16),(136,REF,0)),[156,176,196,216,236,256,276,296,312,320],True)
    for wrapper,m,tree,getter,erase in (
        (0x14135ec,0x14135d0,0x1512d30,0x155f62c,ERASE),
        (0x1485000,0x1484fe4,0x153b008,0x158cddc,0x158cd80),
        (0x1484fc8,0x1484fac,0x153afe0,0x158cd68,0x158cd0c)):
        member(wrapper,((16,m,0),));member(m,((16,tree,0),))
        b,ii,row=inspected(tree);assert tree in base and len(b)==40 and [e["offset"] for e in row["edges"]]==[16,28]
        ge=binding(row,b,16);er=binding(row,b,28);assert ge["target_va"]==getter and er["target_va"]==erase
        assert row["asm"][5:7]==[["mov","x1, x0"],["ldr","x0, [x29, #0x18]"]]
        gb,gi,gr=inspected(getter);assert getter in base and not gr["edges"] and gr["asm"]==[["sub","sp, sp, #0x10"],["str","x0, [sp, #8]"],["ldr","x0, [sp, #8]"],["ldr","x0, [x0, #0x10]"],["add","sp, sp, #0x10"],["ret",""]]
        eb,ei,rr=inspected(erase)
        if erase==ERASE:
            assert len(eb)==200 and rr["asm"][4:7]==[["mov","x20, x1"],["mov","x19, x0"],["cbz","x20, #0xae22a4"]] and rr["asm"][43:47]==[["ldp","x29, x30, [sp, #0x20]"],["ldp","x20, x19, [sp, #0x10]"],["ldp","x22, x21, [sp], #0x30"],["ret",""]]
            assert [e["offset"] for e in rr["edges"]]==[36,160,188,192,196] and all(e["binding"] is None and e["target"]==0x9dc7bc for e in rr["edges"][2:])
            skips=[36,160,100,152,188,192,196]
        else:
            assert erase in base and len(eb)==92 and ei[4].mnemonic=="b" and ei[4].operands[0].imm==erase+72
            assert rr["asm"][18:20]==[["ldr","x0, [x29, #0x10]"],["cmp","x0, xzr"]] and ei[20].mnemonic=="b.ne" and ei[20].operands[0].imm==erase+20
            skips=[24,36,44,60];assert [e["offset"] for e in rr["edges"]]==skips
        for e in rr["edges"]:
            if e["binding"]:binding(rr,eb,e["offset"])
        ds[tree]=dict(calls=[dict(offset=0,binding=ge),dict(offset=0,binding=er)])
        ds[getter]=dict(calls=[],empty_root=16);ds[erase]=dict(calls=[])
        dead[tree]=dead[getter]=[];dead[erase]=skips
    # Exact typed empty vector closure.
    for wrapper,vec,getter,rng,base_d,dealloc in (
        (0x14fd024,0x1558ce4,0x15ae668,0x15ae67c,0x15ae610,0x15afa88),
        (0x14fd008,0x1558c80,0x15ae5ac,0x15ae5c0,0x15ae54c,0x15af4bc)):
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
        q=point(row,b,20);es={e["offset"]:binding(row,b,e["offset"]) for e in row["edges"]}
        assert set(es)=={44,52,72,88,96} and es[52]==es[88] and es[72]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[96]["symbol"]=="_Unwind_Resume"
        assert es[44]["target_va"]==member and es[52]["target_va"]==REF and es[44]["symbol"].endswith(("D1Ev","D2Ev")) and es[52]["symbol"].endswith("D2Ev")
        assert struct.unpack_from("<I",b,40)[0]==0x91004000
        path=p.path(q["rtti"],ds[REF]["point"]["rtti"]);assert path
        ds[v]=dict(point=q,calls=[dict(offset=16,binding=es[44]),dict(offset=0,binding=es[52])],rtti_path=path);dead[v]=[72,88,96]
    return ds,raw,records,shared,rec,dead
def fixture(v,seed,ds,raw,s,string_rec,dead):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    ctrls={p:bytearray((i*7+seed*11+j*13)&255 for i in range(32)) for j,p in enumerate(CTRLS)}
    counts=[2,7,0x7ffffff0,3,17]
    rd=set();wr=set();slots={};closure={};bindings={};events=[];stored=[];initial_vptrs={};final_vptrs={};fields=[];decrements=[];clears=[];empty_roots=[];vectors=[];nulls=[]
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
        closure[rec["target_va"]]=raw[rec["target_va"]]
    def smart(off,t=SMART):
        j=len(fields);assert off not in fields;fields.append(off)
        if t==SMART:events.append(STRING);stub(string_rec)
        events.append(t);sdsc=s[t];stub(sdsc["exchange"])
        active=mode!=0 and (mode+j)%4!=0
        k=(mode+j)%3 if t==SMART else 3 if t==JSMART else 4;p=CTRLS[k] if active else 0
        sd.put(obj,off,p,8);rd.update(sd.span(base+off,8));wr.update(sd.span(base+off,8))
        if active:
            counts[k]+=1;decrements.append(p)
            stub(sdsc["decref"]);stub(sdsc["decrement"])
            rd.update(sd.span(p+8,4));wr.update(sd.span(p+8,4))
    def visit(t,off):
        d=ds[t];events.append(t)
        if "point" in d:
            q=d["point"];stored.append(t+q["store_offset"])
            initial_vptrs.setdefault(off,bias+q["point"]);final_vptrs[off]=bias+q["point"]
            slots[q["got"]]=q["table"];wr.update(sd.span(base+off,8))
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
            elif target in (JSMART,HSMART):smart(o,target)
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
        (a.out/"complex_member_teardown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"complex_member_teardown_fixtures.txt").open("w") as f:
        f.write("gt403-complex-member-teardown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,j,ds,raw,s,rec,dead) for j in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,records=records,descriptors=ds,smart_descriptor={v:s[v] for v in (SMART,JSMART,HSMART)},string_binding=rec,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"complex_member_teardown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==8 and len(cases)==256 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
