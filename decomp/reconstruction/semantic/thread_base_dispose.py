#!/usr/bin/env python3
"""Exact inherited std::thread::_Impl_base destructor and embedded dispatch.
Concrete derived primary slot and matching single-inheritance RTTI; write
the base address point, not the derived address point. Null or surviving
shared control; uncontended plain/atomic paths only."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import shared_state_dispose as sh
from shared_state_dispose import sd,mc,ed,po,exact_pointer,unique_defined,relocation
from type_layout import typeinfo_records
CASES=64
CATALOG=16608945300
INSPECTION=sh.INSPECTION
INSPECT_SHA=sh.INSPECT_SHA
ROOT=0x121ce7c
TARGET=0x9dd348
CTRL=sh.CTRL
PAYLOAD=sh.PAYLOAD
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for k in ("roots","destructor_targets") for r in inspection[k]}
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV");types=unique_defined(image,"_ZTI")
    ti={r["symbol"]:r for r in typeinfo_records(image)[0]}
    selector=po.selector_proof(image)
    b,=[b for b in inspection["bindings"] if b["root"]==ROOT];owner=b["owner"];t=tables[owner]
    ctrl=tables[rows[ROOT]["name"][:-len(ed.SUFFIX)]]
    control=[s for s in ctrl["slots"].values() if s["target_va"]==ROOT]
    assert control and control==b["control_slots"] and ctrl["vtable_symbol"]==b["control_table"]
    assert all(image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==ROOT for s in control)
    slot=t["slots"][0];assert slot==b["destructor_slot"] and slot["target_va"]==TARGET and slot["relocation_symbol"]=="_ZNSt6thread10_Impl_baseD2Ev"
    assert t["rtti_evidence"]!="null_rtti" and t["address_point"]==b["address_point"] and t["vtable_symbol"]==b["vtable"]
    assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==TARGET
    raws={}
    for va,n in ((ROOT,12),(TARGET,216)):
        r=rows[va];assert r["size"]==n and {s for s,_ in symbols[va]}=={n} and text[3]<=va<va+n<=text[3]+text[5] and va+n<=mc.NEXT_START.get(va,va+n)
        raw=image.file_bytes(va,n);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"];raws[va]=raw
    assert raws[ROOT]==struct.pack("<3I",0xf8410c08,0xf9400101,0xd61f0020)
    r=rows[TARGET];assert "_ZNSt6thread10_Impl_baseD2Ev" in r["aliases"] and not r["edges"]
    ref,sel=r["candidate_relocated_adrp_ldr_references"]
    assert ref["adrp"]==TARGET+16 and ref["load"]==TARGET+24 and sel["slot"]==po.GOT and sel["symbol"]=="pthread_create"
    w,=struct.unpack_from("<I",raws[TARGET],16);v,=struct.unpack_from("<I",raws[TARGET],24)
    assert w&0x9f00001f==0x90000008 and v&0xffc003ff==0xf9400108
    imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
    got=((TARGET+16)&~4095)+(imm<<12)+8*((v>>10)&4095);assert got==ref["slot"]
    p=exact_pointer(image,got,vt);assert p and p["symbol"]==ref["symbol"]=="_ZTVNSt6thread10_Impl_baseE" and p["binding"]!="external_symbol_identity"
    table=vt[p["symbol"]];at=table["va"];assert at==ref["symbol_va"] and table["size"]>=24 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
    rtti="_ZTI"+p["symbol"][4:];rt=exact_pointer(image,at+8,{rtti:types[rtti]});assert rt and rt["binding"]!="external_symbol_identity"
    derived=ti["_ZTI"+t["vtable_symbol"][4:]]
    assert derived["kind"]=="single" and derived["bases"][0]["typeinfo"]["symbol"]==rtti
    base=tables["std::thread::_Impl_base"];assert base["vtable_va"]==at and base["address_point"]==at+16 and base["slots"][0]["target_va"]==TARGET
    atomic=0x9dd380;plain=0x9dd39c
    assert struct.unpack_from("<4I",raws[TARGET],atomic-TARGET)==(0x885ffd09,0x5100052a,0x880bfd0a,0x35ffffab)
    assert struct.unpack_from("<3I",raws[TARGET],plain-TARGET)==(0xb9400109,0x5100052a,0xb900010a)
    d=dict(root=ROOT,body=TARGET,owner=owner,control_slots=control,slot=slot,address_point=at+16,initial_point=t["address_point"],table_va=at,got=got,relocation=p,rtti=rt,derived_rtti=derived,field=0x10,owned=0,atomic=atomic,plain=plain,tail=0,terminal_sites=[i["site"] for i in r["indirect"]])
    return {ROOT:dict(d,kind=1),TARGET:dict(d,kind=0)},raws,rows,selector
def fixture(image,root,raw,d,seed,body_raw,selector):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ+16
    kind=d["kind"];ctrl=CTRL if seed&4 else 0;owned=PAYLOAD if d["owned"] and seed&8 else 0
    sel=(bias+0x25000000) if seed&2 else 0
    count=[2,3,17,0x7fffffff][seed//16];weak=1+seed%13
    obj=bytearray((i*13+seed*17)&255 for i in range(256))
    sd.put(obj,16,bias+(d["initial_point"] if kind else d["address_point"]),8);sd.put(obj,16+d["field"],ctrl,8)
    if d["owned"]:sd.put(obj,16+d["owned"],owned,8)
    cb=bytearray((i*7+seed*11)&255 for i in range(32));sd.put(cb,8,count);sd.put(cb,12,weak)
    regions={sd.gs.OBJ:bytes(obj),CTRL:bytes(cb)}
    expected=bytearray(obj);expected_cb=bytearray(cb)
    sd.put(expected,16,bias+d["address_point"],8)
    rd=sd.span(base+d["field"],8);wr=sd.span(base,8)
    slots={d["got"]:d["table_va"]};closure={};bindings={};endpoints={};plan=[]
    if kind:rd|=sd.span(base,8);slots[d["slot"]["slot_va"]]=d["body"];closure[d["body"]]=body_raw
    if ctrl:
        regions[bias+po.GOT]=sel.to_bytes(8,"little");rd|=sd.span(bias+po.GOT,8)|sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4);sd.put(expected_cb,8,count-1)
    if d["owned"]:rd|=sd.span(base+d["owned"],8)
    if owned:
        regions[owned]=bytes((i*17+seed)&255 for i in range(32))
        for plt,target,sym,external in ((0x96c880,sd.DELETE,"_ZdlPv",False),(0x94dac0,0x21000000+0x94dac0,"free",True)):
            rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target) and rec["symbol"]==sym
            closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
            if external:assert image.segment(target,4) is None;endpoints[target]=rec
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert hashlib.sha256(closure[sd.DELETE]).hexdigest()==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
        plan=[(sd.DELETE,sd.DELETE,0x94dac0,mc.STOP-bias,owned,None)]
    result=mc.execute(root,raw,seed,[sd.gs.OBJ if kind else base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert fpsr==0 and not imm and not tls and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(sd.gs.OBJ,256))==expected and bytes(u.mem_read(CTRL,32))==expected_cb
    assert [e["argument"] for e in events]==([owned] if owned else [])
    if owned:assert bytes(u.mem_read(owned,32))==regions[owned]
    assert trace.count(d["atomic"])==int(bool(ctrl and sel)) and trace.count(d["atomic"]+8)==int(bool(ctrl and sel))
    assert trace.count(d["plain"])==int(bool(ctrl and not sel)) and trace.count(d["plain"]+8)==int(bool(ctrl and not sel))
    assert not set(trace)&set(d["terminal_sites"])
    if d["tail"]:assert trace.count(d["tail"])==bool(owned)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if kind and pc==root+8:assert nxt==d["body"] and w==0xd61f0020
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[root,seed,kind,d["field"],d["owned"],bias+d["address_point"],ctrl,sel,*obj,*cb]
    output=[*expected,*expected_cb,owned]
    return vals+output,dict(seed=seed,bias=bias,selector_value=sel,control=ctrl,owned=owned,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=list(bindings.values()),heap_import_events=events,inputs=vals,result=output,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23937
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    descriptors,raws,rows,selector=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"thread-base-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-thread-base-dispose-v1\n")
        for root,d in sorted(descriptors.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[root]["name"]
            try:cases=[fixture(image,root,raws[root],d,seed,raws[d["body"]],selector) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=len(raws[root]),words=rows[root]["words"],body_sha256=rows[root]["body_sha256"],model="ThreadBaseDisposeModel::"+("DisposeEmbedded_" if d["kind"] else "DestroyState_")+f"{root:x}",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,selector=selector,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="concrete inherited primary slot, base vptr restoration, null or surviving count >=2, synthetic pthread selector, uncontended atomic/plain decrement; no terminal virtual release, thread execution, concurrency or allocator")
    (a.out/"thread-base-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
