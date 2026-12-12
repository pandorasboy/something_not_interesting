#!/usr/bin/env python3
"""Bounded ordered multi-pointer state destruction and inline disposal.
Exact control-table roots and concrete state slots, exact vtable GOT
relocations. All null/non-null masks for up to five disjoint owned pointers,
at both image biases; original delete wrapper and explicit synthetic free.
No general lifetime, allocator, or arbitrary object-layout claims."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
CASES=64
CATALOG=16600597869
INSPECTION=16602001061
INSPECT_SHA="37aefef46a7847d416ab676bb2a3f611cf30159e2b8fcbfd8f1667353cb7cb17"
# Ordered field loads, vptr stores (embedded-state offsets, relocation
# reference index), and exact delete call/tail instruction offsets.
PAIRS={
 0x10802dc:([0x58,0x28],[(0,0),(0x48,1),(0x18,1)],[0x38,0x50]),
 0x10aaf24:([0xd8,0xa8,0x78],[(0,0),(0xc8,1),(0x98,1),(0x68,2)],[0x38,0x48,0x6c]),
 0x1120404:([0x70,0x40],[(0,0),(0x60,1),(0x30,1)],[0x38,0x50]),
 0x1155d54:([0x70,0x40],[(0,0),(0x60,1),(0x30,1)],[0x38,0x50]),
 0x118c0b0:([0x70,0x40],[(0,0),(0x60,1),(0x30,1)],[0x38,0x50]),
 0x119ce2c:([0x60,0x30],[(0,0),(0x50,1),(0x20,1)],[0x38,0x50]),
 0x11ac728:([0xa0,8],[(0,0),(0x90,1)],[0x38,0x4c]),
 0x11d2b8c:([0x40,0x28,0x10],[(0,0)],[0x28,0x34,0x48]),
 0x11e60a0:([0x28,0x10],[(0,0)],[0x28,0x3c]),
 0x11f6978:([0x70,0x40],[(0,0),(0x60,1),(0x30,1)],[0x38,0x50])}
CURVES={0xfb86fc,0xfb9a1c}
HELPING={0x1068710,0x1068a38,0x1068b88,0x1068c60,0x1068db0,0x1068f00,0x1069050}
INLINE=CURVES|HELPING
OBJ_SIZE=0x100
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for r in inspection["roots"]+inspection["destructor_targets"]}
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    descriptors={};raws={}
    def original(va):
        r=rows[va];size=r["size"]
        assert {s for s,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        raws[va]=raw;return r
    for b in inspection["bindings"]:
        root=b["root"];target=b.get("destructor_slot",{}).get("target_va")
        if root not in INLINE and target not in PAIRS:continue
        r=original(root);owner=b["owner"];ctrl=tables[r["name"][:-len(ed.SUFFIX)]]
        control=[s for s in ctrl["slots"].values() if s["target_va"]==root]
        assert control and ctrl["vtable_symbol"]==b["control_table"] and control==b["control_slots"]
        for s in control:assert image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==root
        t=tables[owner];assert t["vtable_symbol"]==b["vtable"] and t["address_point"]==b["address_point"] and t["rtti_evidence"]!="null_rtti"
        inline=root in INLINE
        if inline:
            body=root;target=None
            fields,store_spec,calls=([0x10],[(0,0)],[0x1c]) if root in CURVES else ([0x98,0x78,0x58,0x38,8],[(0,0)],[0x28,0x34,0x40,0x4c,0x60])
            assert r["size"]==(36 if root in CURVES else 112)
        else:
            body=target;fields,store_spec,calls=PAIRS[target]
            assert r["words"]==["f8410c08","f9400101","d61f0020"]
            slot=t["slots"][0];assert slot==b["destructor_slot"] and slot["target_va"]==target
            assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==target
            r=original(target)
            assert any(n.startswith(owner+"::~State(") for n in ed.virt.demangle(r["aliases"]).values())
        words=[int(w,16) for w in r["words"]]
        edges=r["edges"];assert len(edges)==len(fields)==len(calls)
        for i,(e,off) in enumerate(zip(edges,calls)):
            assert e["site"]==body+off and e["target"]==0x96c880 and e["binding"]==mc.STUBS[0x96c880]
            assert e["kind"]==("tail" if i==len(calls)-1 else "call")
            w=words[off//4];assert w&0xfc000000==(0x14000000 if i==len(calls)-1 else 0x94000000)
            assert body+off+4*mc.lift.sign_value(w&0x3ffffff,26)==0x96c880
        refs=r["candidate_relocated_adrp_ldr_references"];assert len(refs)==max(i for _,i in store_spec)+1
        proven=[]
        for ref in refs:
            w=words[(ref["adrp"]-body)//4];v=words[(ref["load"]-body)//4];reg=w&31
            assert w&0x9f000000==0x90000000 and v&0xffc00000==0xf9400000 and (v>>5)&31==reg
            imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
            got=(ref["adrp"]&~4095)+(imm<<12)+8*((v>>10)&4095);assert got==ref["slot"]
            p=exact_pointer(image,got,vt);assert p is not None and p["symbol"]==ref["symbol"] and p["relocation_type"]==ref["relocation_type"] and p["symbol_index"]==ref["symbol_index"] and p["addend"]==0 and p["binding"]!="external_symbol_identity"
            sym=vt[p["symbol"]];assert sym["va"]==ref["symbol_va"] and sym["size"]>=24 and image.file_bytes(sym["va"],8)==bytes(8) and not image.overlaps_reloc(sym["va"],8)
            proven.append(dict(got=got,table_va=sym["va"],address_point=sym["va"]+16,relocation=p))
        stores=[dict(offset=off,**proven[i]) for off,i in store_spec]
        if root in HELPING:assert proven[0]["relocation"]["symbol"]=="_ZTVN12Experimental9AnimStateE"
        else:assert stores[0]["table_va"]==t["vtable_va"]
        assert len(set(fields))==len(fields) and len({s["offset"] for s in stores})==len(stores) and not set(fields)&{s["offset"] for s in stores}
        assert all(v%8==0 and 0<=v<=OBJ_SIZE-24 for v in [*fields,*[s["offset"] for s in stores]])
        d=dict(root=root,body=body,owner=owner,control_vtable=ctrl["vtable_symbol"],control_slots=control,
               address_point=t["address_point"],slot=None if inline else t["slots"][0],fields=fields,stores=stores,calls=[body+v for v in calls])
        for va,kind in ([(root,2)] if inline else [(root,1),(target,0)]):
            assert va not in descriptors;descriptors[va]=dict(d,kind=kind)
    assert len(descriptors)==29 and sum(d["kind"]==2 for d in descriptors.values())==9
    return descriptors,raws,rows
def fixture(image,root,raw,d,seed,body_raw):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ+16;kind=d["kind"]
    mask=(seed//2)&((1<<len(d["fields"]))-1)
    obj=bytearray((i*13+seed*17)&255 for i in range(OBJ_SIZE));sd.put(obj,16,bias+d["address_point"],8)
    ptrs=[sd.PAYLOAD+0x1000*(i+5*(seed//8)) if mask>>i&1 else 0 for i in range(len(d["fields"]))]
    for off,ptr in zip(d["fields"],ptrs):sd.put(obj,16+off,ptr,8)
    regions={sd.gs.OBJ:bytes(obj)}
    for i,p in enumerate(ptrs):
        if p:regions[p]=bytes((j*7+seed+i)&255 for j in range(32))
    expected=bytearray(obj);rd=set();wr=set();closure={};slots={};bindings={};endpoints={};plan=[]
    for off in d["fields"]:rd|=sd.span(base+off,8)
    for s in d["stores"]:
        slots[s["got"]]=s["table_va"];sd.put(expected,16+s["offset"],bias+s["address_point"],8);wr|=sd.span(base+s["offset"],8)
    if kind==1:
        rd|=sd.span(base,8);slots[d["slot"]["slot_va"]]=d["body"];closure[d["body"]]=body_raw
    if any(ptrs):
        for plt,target,sym,external in ((0x96c880,sd.DELETE,"_ZdlPv",False),(0x94dac0,0x21000000+0x94dac0,"free",True)):
            rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt")
            assert rec["target_va"]==(0 if external else target) and rec["symbol"]==sym
            closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
            if external:assert image.segment(target,4) is None;endpoints[target]=rec
        assert {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert hashlib.sha256(closure[sd.DELETE]).hexdigest()==sd.DELETE_SHA
        for i,(ptr,site) in enumerate(zip(ptrs,d["calls"])):
            if ptr:plan.append((sd.DELETE,sd.DELETE,0x94dac0,mc.STOP-bias if i==len(ptrs)-1 else site+4,ptr,None))
    result=mc.execute(root,raw,seed,[base if kind==0 else sd.gs.OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=result[-1] if plan else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if plan else result
    assert fpsr==0 and not imm and not tls and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(sd.gs.OBJ,OBJ_SIZE))==expected
    free_args=[p for p in ptrs if p]
    assert [e["argument"] for e in events]==free_args and all(e["symbol"]=="free" and e["response"] is None for e in events)
    for ptr in free_args:assert bytes(u.mem_read(ptr,32))==regions[ptr]
    assert trace.count(d["body"])==1 and all(trace.count(site)==bool(p) for site,p in zip(d["calls"],ptrs))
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
            if kind==1 and pc==root+8:assert nxt==d["body"] and w==0xd61f0020
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[root,seed,kind,len(d["fields"]),*d["fields"],len(d["stores"]),*[v for s in d["stores"] for v in (s["offset"],bias+s["address_point"])],*obj]
    output=[*expected,len(free_args),*free_args]
    return vals+output,dict(seed=seed,bias=bias,mask=mask,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,inputs=vals,result=output,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    descriptors,raws,rows=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"multi-state-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-multi-state-dispose-v1\n")
        for root,d in sorted(descriptors.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[root]["name"]
            raw=raws[root]
            try:cases=[fixture(image,root,raw,d,seed,raws[d["body"]]) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=len(raw),words=rows[root]["words"],body_sha256=rows[root]["body_sha256"],
                model="MultiStateDisposeModel::"+("DestroyState_" if d["kind"]==0 else "DisposeEmbedded_" if d["kind"]==1 else "InlineDispose_")+f"{root:x}",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        models=models,rejected=rejected,native_cases=len(models)*CASES,
        domain="initialized concrete/inline embedded state, exact relocation-backed vptr stores, all null/non-null masks at two image biases for one to five disjoint owned pointers; ordered explicit synthetic free; no allocator or arbitrary lifetime")
    (a.out/"multi-state-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==29 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
