#!/usr/bin/env python3
"""Inline FunctionObject and JsonArray disposal with surviving shared owners.
Exact control slots, original vtable relocation, bounded vector of zero to
three initialized handles, disjoint storage, explicit optional free.
No terminal release, callbacks, concurrent access or allocator implementation."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import shared_state_dispose as sh
from shared_state_dispose import ms,po,sd,mc,ed,exact_pointer,unique_defined,relocation
CATALOG=sh.CATALOG
INSPECTION=sh.INSPECTION
INSPECT_SHA=sh.INSPECT_SHA
CASES=64
ROOTS={0xa4b1fc:("FunctionObjectDispose",0,132),0xf1acc8:("JsonArrayDispose",1,280)}
VECTOR=0x800100
CTRLS=(0x900100,0xa00100)
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for r in inspection["roots"]}
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    types=unique_defined(image,"_ZTI");selector=po.selector_proof(image)
    desc={};raws={}
    for va,(name,kind,size) in ROOTS.items():
        r=rows[va];b,=[b for b in inspection["bindings"] if b["root"]==va]
        ctrl=tables[r["name"][:-len(ed.SUFFIX)]]
        control=[s for s in ctrl["slots"].values() if s["target_va"]==va]
        assert control and control==b["control_slots"] and ctrl["vtable_symbol"]==b["control_table"]
        assert all(image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==va for s in control)
        assert r["size"]==size and {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"];raws[va]=raw
        refs=r["candidate_relocated_adrp_ldr_references"]
        assert len(refs)==1+kind
        ref=refs[0];w,=struct.unpack_from("<I",raw,ref["adrp"]-va);v,=struct.unpack_from("<I",raw,ref["load"]-va)
        assert w&0x9f00001f==0x90000008 and v&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=(ref["adrp"]&~4095)+(imm<<12)+8*((v>>10)&4095);assert got==ref["slot"]
        p=exact_pointer(image,got,vt);assert p and p["symbol"]==ref["symbol"] and p["binding"]!="external_symbol_identity"
        table=vt[p["symbol"]];at=table["va"];assert at==ref["symbol_va"] and table["size"]>=24
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rtti="_ZTI"+p["symbol"][4:];rt=exact_pointer(image,at+8,{rtti:types[rtti]});assert rt and rt["binding"]!="external_symbol_identity"
        if kind:
            assert b["owner"]=="json11::JsonArray" and p["symbol"]=="_ZTVN6json115ValueILNS_4Json4TypeE4ESt6vectorIS1_SaIS1_EEEE"
            assert refs[1]["slot"]==po.GOT and refs[1]["symbol"]=="pthread_create"
            assert r["edges"]==[dict(site=0xf1adc8,target=0x96c880,kind="tail",binding=mc.STUBS[0x96c880],aliases=[])]
            # The concrete JsonArray derives from the exact Value specialization.
            ti={r["symbol"]:r for r in __import__("type_layout").typeinfo_records(image)[0]}
            concrete=ti["_ZTI N6json119JsonArrayE".replace(" ","")]
            assert concrete["kind"]=="single" and concrete["bases"][0]["typeinfo"]["symbol"]==rtti
            start=tables[b["owner"]]["address_point"]
        else:
            assert b["owner"]=="FunctionObject" and p["symbol"].startswith("_ZTVN5boost8signals26signal")
            assert len(r["edges"])==1 and r["edges"][0]["site"]==0xa4b27c
            start=at+16
        desc[va]=dict(kind=kind,owner=b["owner"],control_slots=control,got=got,table_va=at,point=at+16,initial_point=start,relocation=p,rtti=rt,terminal_sites=[i["site"] for i in r["indirect"]],atomic=0xf1ad30 if kind else 0xa4b224,plain=0xf1ad4c if kind else 0)
    return desc,raws,rows,selector
def fixture(image,va,raw,d,seed):
    kind=d["kind"];bias=0x40000000+((seed&1)<<32);sel=(bias+0x25000000) if seed&2 else 0
    n=(seed//4)%4 if kind else 0
    vec=VECTOR if kind and (n or seed&16) else 0
    idx=[(seed//16+i+seed//4)%3 for i in range(3)] if kind else [seed//4%3,0,0]
    controls=[0,*CTRLS]
    obj=bytearray((i*13+seed*17)&255 for i in range(256));sd.put(obj,16,bias+d["initial_point"],8)
    vb=bytearray((i*17+seed*5)&255 for i in range(48))
    for i,k in enumerate(idx):sd.put(vb,16*i+8,controls[k],8)
    cb=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    for j,c in enumerate(cb):sd.put(c,8,5+j+seed//16);sd.put(c,12,1+seed%13)
    rd=set();wr=sd.span(sd.gs.OBJ+16,8);closure={};slots={d["got"]:d["table_va"]};bindings={};endpoints={};plan=[]
    if kind:
        sd.put(obj,24,vec,8);sd.put(obj,32,vec+16*n,8);sd.put(obj,40,vec+48 if vec else 0,8)
        rd|=sd.span(sd.gs.OBJ+24,16)
        for i in range(n):rd|=sd.span(vec+16*i+8,8)
        active=idx[:n]
    else:
        sd.put(obj,32,controls[idx[0]],8);rd|=sd.span(sd.gs.OBJ+32,8);active=idx[:1]
    regions={sd.gs.OBJ:bytes(obj),**{p:bytes(c) for p,c in zip(CTRLS,cb)}}
    if vec:regions[vec]=bytes(vb)
    if kind and n:regions[bias+po.GOT]=sel.to_bytes(8,"little");rd|=sd.span(bias+po.GOT,8)
    expected=bytearray(obj);sd.put(expected,16,bias+d["point"],8);ec=[bytearray(c) for c in cb]
    for k in active:
        if k:
            p=controls[k];rd|=sd.span(p+8,4);wr|=sd.span(p+8,4);c=sd.get(ec[k-1],8);assert c>1;sd.put(ec[k-1],8,c-1)
    if vec:
        for plt,target,sym,external in ((0x96c880,sd.DELETE,"_ZdlPv",False),(0x94dac0,0x21000000+0x94dac0,"free",True)):
            rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target) and rec["symbol"]==sym
            closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
            if external:assert image.segment(target,4) is None;endpoints[target]=rec
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert hashlib.sha256(closure[sd.DELETE]).hexdigest()==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
        plan=[(sd.DELETE,sd.DELETE,0x94dac0,mc.STOP-bias,vec,None)]
    result=mc.execute(va,raw,seed,[sd.gs.OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert not imm and not tls and fpsr==0 and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(sd.gs.OBJ,256))==expected
    for p,c in zip(CTRLS,ec):assert bytes(u.mem_read(p,32))==c
    if vec:assert bytes(u.mem_read(vec,48))==vb
    assert [e["argument"] for e in events]==([vec] if vec else [])
    count=sum(bool(k) for k in active)
    assert trace.count(d["atomic"])==(count if not kind or sel else 0)
    if kind:assert trace.count(d["plain"])==(count if not sel else 0)
    assert not set(trace)&set(d["terminal_sites"])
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
    vals=[va,seed,kind,bias+d["point"],vec,n,sel,*CTRLS,*obj,*vb,*cb[0],*cb[1]]
    out=[*expected,*ec[0],*ec[1],vec]
    return vals+out,dict(seed=seed,bias=bias,selector_value=sel,active_controls=active,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=list(bindings.values()),heap_import_events=events,inputs=vals,result=out,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23931
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    descriptors,raws,rows,selector=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"inline-shared-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-inline-shared-dispose-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=va,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),words=rows[va]["words"],body_sha256=rows[va]["body_sha256"],model="InlineSharedDisposeModel::"+ROOTS[va][0],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,selector=selector,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="inline vptr restore, null or nonterminal control release, vector up to three initialized handles with repeated owners, optional disjoint vector free; synthetic selector, uncontended original atomics, no terminal dispatch or allocator")
    (a.out/"inline-shared-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
