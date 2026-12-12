#!/usr/bin/env python3
"""Exact bounded JsonString/JsonObject disposal and JSON tree erase.
Positive old COW count or relocation-backed sentinel identity, nonterminal
shared owners, up to three disjoint acyclic tree nodes. Explicit free only;
no terminal deallocation, concurrency, allocator or general ABI claims."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import inline_shared_dispose as il
from inline_shared_dispose import po,sd,mc,ed,exact_pointer,unique_defined,relocation
from type_layout import typeinfo_records
CATALOG=16608945300
INSPECTION=il.INSPECTION
INSPECT_SHA=il.INSPECT_SHA
STRING=0xf1a410
OBJECT=0xf1b0b0
TREE=0xa6125c
TREE_PLT=0x9a4870
SLOT=31435528
SENT=32926080
CTRLS=(0x900100,0xa00100)
REPS=(0xb00100,0xc00100)
NODE=0xd00100
CASES=64
ROOTS={STRING:("JsonStringDispose",0,176),OBJECT:("JsonObjectDispose",1,48),TREE:("EraseJsonTree",2,380)}
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for k in ("roots","bounded_dependencies") for r in inspection[k]}
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV");types=unique_defined(image,"_ZTI")
    ti={r["symbol"]:r for r in typeinfo_records(image)[0]}
    selector=po.selector_proof(image);rel=relocation(image,SLOT)
    assert rel and rel.kind==1027 and rel.symbol==0 and rel.addend==SENT
    seg=image.segment(SENT,24);assert seg is not None and not image.overlaps_reloc(SENT,24)
    # The original code compares the relocated address only; no sentinel
    # content is read. Do not infer a representation from the zero fill.
    sentinel=dict(relocation=sd.gs.asdict(rel),target=SENT,load_segment=list(seg),file_bytes=(image.file_bytes(SENT,24) or b"").hex())
    desc={};raws={}
    for va,(name,kind,size) in ROOTS.items():
        r=rows[va]
        assert r["size"]==size and {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"];raws[va]=raw
        refs=r["candidate_relocated_adrp_ldr_references"]
        for ref in refs:
            w,=struct.unpack_from("<I",raw,ref["adrp"]-va);v,=struct.unpack_from("<I",raw,ref["load"]-va)
            assert w&0x9f000000==0x90000000 and v&0xffc00000==0xf9400000 and (v>>5)&31==w&31
            imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
            got=(ref["adrp"]&~4095)+(imm<<12)+8*((v>>10)&4095);assert got==ref["slot"]
            rr=relocation(image,got);assert rr and rr.kind==ref["relocation_type"] and rr.symbol==ref["symbol_index"] and rr.addend==ref["addend"]
        assert [r["slot"] for r in refs]==([31439536,SLOT,po.GOT] if kind==0 else [31437600] if kind==1 else [SLOT,po.GOT])
        d=dict(kind=kind,forbidden=[e["site"] for e in r["edges"] if e["target"] not in (TREE_PLT,0x96c880)]+[e["site"] for e in r["indirect"]])
        if kind<2:
            b,=[b for b in inspection["bindings"] if b["root"]==va];owner=b["owner"]
            assert owner==("json11::JsonString" if kind==0 else "json11::JsonObject")
            ctrl=tables[r["name"][:-len(ed.SUFFIX)]]
            control=[s for s in ctrl["slots"].values() if s["target_va"]==va]
            assert control and control==b["control_slots"] and ctrl["vtable_symbol"]==b["control_table"]
            assert all(image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==va for s in control)
            ref=refs[0];p=exact_pointer(image,ref["slot"],vt);assert p and p["symbol"]==ref["symbol"] and p["binding"]!="external_symbol_identity"
            table=vt[p["symbol"]];at=table["va"];assert at==ref["symbol_va"] and table["size"]>=24 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
            rtti="_ZTI"+p["symbol"][4:];rt=exact_pointer(image,at+8,{rtti:types[rtti]});assert rt and rt["binding"]!="external_symbol_identity"
            concrete=ti["_ZTIN6json11"+("10JsonString" if kind==0 else "10JsonObject")+"E"]
            assert concrete["kind"]=="single" and concrete["bases"][0]["typeinfo"]["symbol"]==rtti
            d.update(owner=owner,control_slots=control,got=ref["slot"],table_va=at,point=at+16,initial_point=tables[owner]["address_point"],relocation=p,rtti=rt)
        for e in r["edges"]:
            if e["target"] in (TREE_PLT,0x96c880):assert e["binding"]==mc.STUBS[e["target"]]
        desc[va]=d
    assert mc.STUBS[TREE_PLT]["target_va"]==TREE and "_M_erase" in mc.STUBS[TREE_PLT]["symbol"]
    return desc,raws,rows,selector,sentinel
def fixture(image,va,raw,d,seed,raws,descriptors):
    kind=d["kind"];bias=0x40000000+((seed&1)<<32);sel=(bias+0x25000000) if seed&2 else 0
    sentinel=bias+SENT+24
    obj=bytearray((i*13+seed*17)&255 for i in range(256))
    cb=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    rep=[bytearray((i*17+seed*3+j)&255 for i in range(32)) for j in range(2)]
    for j,c in enumerate(cb):sd.put(c,8,5+j+seed//16);sd.put(c,12,1+seed%13)
    for j,r in enumerate(rep):sd.put(r,0,4+j,8);sd.put(r,8,7+j,8);sd.put(r,16,4+j+seed//16)
    ec=[bytearray(c) for c in cb];er=[bytearray(r) for r in rep]
    regions={p:bytes(b) for p,b in zip((*CTRLS,*REPS),(*cb,*rep))}
    rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[]
    records=[];free=[];releases=[];cow=[]
    def key(p):
        if p==sentinel:return
        j=REPS.index(p-24);rd.update(sd.span(p-8,4));wr.update(sd.span(p-8,4));old=sd.get(er[j],16);assert old>0;sd.put(er[j],16,old-1);cow.append(p)
    def shared(p):
        if not p:return
        j=CTRLS.index(p);rd.update(sd.span(p+8,4));wr.update(sd.span(p+8,4));old=sd.get(ec[j],8);assert old>1;sd.put(ec[j],8,old-1);releases.append(p)
    def stub(plt,target,sym,external=False):
        rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target) and rec["symbol"]==sym
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
    if kind<2:sd.put(obj,16,bias+d["initial_point"],8);slots[d["got"]]=d["table_va"];wr|=sd.span(sd.gs.OBJ+16,8)
    if kind==0:
        p=(sentinel,REPS[0]+24,REPS[1]+24)[(seed//4)%3];sd.put(obj,24,p,8);rd|=sd.span(sd.gs.OBJ+24,8)
        slots[SLOT]=SENT
        if p!=sentinel:regions[bias+po.GOT]=sel.to_bytes(8,"little");rd|=sd.span(bias+po.GOT,8)
        key(p);root=p
    else:
        shapes=[(-1,-1,-1,-1,-1,-1),(-1,-1,-1,-1,-1,-1),(1,-1,-1,-1,-1,-1),(-1,2,-1,-1,-1,-1),(1,2,-1,-1,-1,-1),(1,-1,2,-1,-1,-1),(-1,1,-1,2,-1,-1),(2,1,-1,-1,-1,-1)]
        shape=(seed//4)%8;links=shapes[shape]
        def addr(i):return NODE+0x1000*i if i>=0 else 0
        root=addr(0) if shape else 0
        used=set()
        def visit(i):
            if i<0:return
            assert i not in used;used.add(i);visit(links[2*i]);visit(links[2*i+1])
        if shape:visit(0)
        for i in sorted(used):
            a=addr(i);l=addr(links[2*i]);r=addr(links[2*i+1])
            p=(sentinel,REPS[0]+24,REPS[1]+24)[(seed//32+i*(seed//16%2))%3]
            c=(0,*CTRLS)[(seed//8+i*(seed//32))%3]
            b=bytearray((seed+j*7+i)&255 for j in range(64))
            for off,val in ((16,l),(24,r),(32,p),(48,c)):sd.put(b,off,val,8);rd|=sd.span(a+off,8)
            regions[a]=bytes(b);records.append((a,l,r,p,c))
        by={r[0]:r[1:] for r in records}
        def erase(p):
            if not p:return
            l,r,k,c=by[p];erase(r);shared(c);key(k);free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,0xa613a4,p,None));erase(l)
        erase(root)
        if root:
            slots[SLOT]=SENT;regions[bias+po.GOT]=sel.to_bytes(8,"little");rd|=sd.span(bias+po.GOT,8)
        if kind==1:
            sd.put(obj,40,root,8);rd|=sd.span(sd.gs.OBJ+40,8);closure[TREE]=raws[TREE]
        if kind==1 or root:stub(TREE_PLT,TREE,mc.STUBS[TREE_PLT]["symbol"])
        if free:
            stub(0x96c880,sd.DELETE,"_ZdlPv");stub(0x94dac0,0x21000000+0x94dac0,"free",True)
            closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert hashlib.sha256(closure[sd.DELETE]).hexdigest()==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[sd.gs.OBJ]=bytes(obj);expected=bytearray(obj)
    if kind<2:sd.put(expected,16,bias+d["point"],8)
    args=[sd.gs.OBJ+24,root] if kind==2 else [sd.gs.OBJ]
    result=mc.execute(va,raw,seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert fpsr==0 and not imm and tls==list(range(0x28,0x30))
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(sd.gs.OBJ,256))==expected
    for p,b in zip((*CTRLS,*REPS),(*ec,*er)):assert bytes(u.mem_read(p,32))==b
    for p,*_ in records:assert bytes(u.mem_read(p,64))==regions[p]
    assert [e["argument"] for e in events]==free
    assert not set(trace)&set(d["forbidden"])
    if kind:
        assert not set(trace)&set(descriptors[TREE]["forbidden"])
        assert trace.count(TREE)==1+len(records) and trace.count(0xa613a0)==len(records)
        assert trace.count(0xa6131c)==(len(releases) if sel else 0) and trace.count(0xa61338)==(len(releases) if not sel else 0)
        assert trace.count(0xa612c4)==(len(cow) if sel else 0) and trace.count(0xa612d8)==(len(cow) if not sel else 0)
    else:
        assert trace.count(0xf1a488)==(len(cow) if sel else 0) and trace.count(0xf1a49c)==(len(cow) if not sel else 0)
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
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
    vals=[va,seed,kind,bias+d["point"] if kind<2 else 0,sentinel,root,sel,*CTRLS,*REPS,len(records),*[v for r in records for v in r],*obj,*cb[0],*cb[1],*rep[0],*rep[1]]
    out=[*expected,*ec[0],*ec[1],*er[0],*er[1],len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,selector_value=sel,shared_releases=releases,cow_releases=cow,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=list(bindings.values()),heap_import_events=events,inputs=vals,result=out,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23937
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    descriptors,raws,rows,selector,sentinel=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"json-cow-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-json-cow-dispose-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed,raws,descriptors) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=va,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),words=rows[va]["words"],body_sha256=rows[va]["body_sha256"],model="JsonCowDisposeModel::"+ROOTS[va][0],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,selector=selector,sentinel=sentinel,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="bounded concrete JsonString/JsonObject disposal and up to three tree nodes, positive old COW count or exact sentinel identity, nonterminal shared owners including repeated aliases, uncontended decrement, ordered synthetic node free, successful TLS guard; no terminal COW/shared deallocation or allocator")
    (a.out/"json-cow-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==3 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
