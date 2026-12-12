#!/usr/bin/env python3
"""MasterMagic dual-address-point state destruction and embedded disposal.
Require exact primary and secondary headers, RTTI and secondary slot
relocation. Original SIMD store and ordered optional delete calls; no
allocator or arbitrary multiple-inheritance layout claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import multi_state_dispose as ms
from multi_state_dispose import sd,mc,ed,exact_pointer,unique_defined,relocation
CASES=64
CATALOG=ms.CATALOG
INSPECTION=ms.INSPECTION
INSPECT_SHA=ms.INSPECT_SHA
PAIRS={0x10aeda0:0x10af2a8,0x10afe44:0x10affec}
HASHES={0x10af2a8:"93c1282437ebc585a670e52ec2606328dbcae80c9e9ec46c58eb7e528e4d9b46",
        0x10affec:"d88db3f1f96af8b894d84f7d3fd42e0de4edada55d3ae0ef80cfcc7f3812915e"}
def derive(image,text,symbols,inspection):
    assert inspection["elf_sha256"]==mc.lift.SHA and inspection["coverage_credit"]==0
    rows={r["va"]:r for r in inspection["roots"]+inspection["destructor_targets"]}
    tables,_=ed.virt.primary_tables(image,set(symbols))
    vt=unique_defined(image,"_ZTV");types=unique_defined(image,"_ZTI")
    descriptors={};raws={}
    for root,target in PAIRS.items():
        b,=[b for b in inspection["bindings"] if b["root"]==root]
        owner=b["owner"];t=tables[owner];r=rows[root]
        ctrl=tables[r["name"][:-len(ed.SUFFIX)]]
        control=[s for s in ctrl["slots"].values() if s["target_va"]==root]
        assert control and control==b["control_slots"] and ctrl["vtable_symbol"]==b["control_table"]
        for slot in control:assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==root
        slot=t["slots"][0]
        assert slot==b["destructor_slot"] and slot["target_va"]==target
        assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==target
        assert t["rtti_evidence"]!="null_rtti" and t["vtable_symbol"]==b["vtable"] and t["address_point"]==b["address_point"]
        for va,size in ((root,12),(target,88)):
            r=rows[va]
            assert r["size"]==size and {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
            raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"];raws[va]=raw
        assert raws[root]==struct.pack("<3I",0xf8410c08,0xf9400101,0xd61f0020)
        assert hashlib.sha256(raws[target]).hexdigest()==HASHES[target]
        r=rows[target];assert any(n.startswith(owner+"::~State(") for n in ed.virt.demangle(r["aliases"]).values())
        words=list(struct.unpack("<22I",raws[target]))
        assert words[6:13]==[0xf9402260,0x91004109,0x9e670120,0x9101a108,0x4e181d00,0x3d800260,0xb4000040]
        assert words[14]==0xf9401660
        ref,=r["candidate_relocated_adrp_ldr_references"]
        assert ref["adrp"]==target+12 and ref["load"]==target+16
        w,v=words[3:5];assert w&0x9f00001f==0x90000008 and v&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=((target+12)&~4095)+(imm<<12)+8*((v>>10)&4095)
        assert got==ref["slot"]
        p=exact_pointer(image,got,vt);assert p and p["symbol"]==t["vtable_symbol"]==ref["symbol"] and p["binding"]!="external_symbol_identity" and p["relocation_type"]==ref["relocation_type"] and p["symbol_index"]==ref["symbol_index"]
        table=vt[p["symbol"]];at=table["va"];assert at==t["vtable_va"]==ref["symbol_va"] and table["size"]>=0x70
        rtti="_ZTI"+p["symbol"][4:];assert rtti in types
        heads=[]
        for off,top in ((0x10,0),(0x68,-8)):
            head=at+off-16;raw=image.file_bytes(head,8)
            assert raw==struct.pack("<q",top) and not image.overlaps_reloc(head,8)
            rt=exact_pointer(image,head+8,{rtti:types[rtti]})
            assert rt and rt["binding"]!="external_symbol_identity"
            rel=relocation(image,at+off);assert rel is not None
            fn,kind=image.defined_function(rel,set(symbols));assert fn in symbols
            heads.append(dict(address_point=at+off,offset_to_top=top,rtti=rt,first_slot=at+off,first_target=fn,first_binding=kind))
        assert heads[0]["first_target"]==target
        stores=[dict(offset=i*8,got=got,table_va=at,address_point=head["address_point"],relocation=p) for i,head in enumerate(heads)]
        calls=[target+52,target+72];assert len(r["edges"])==2
        for site,e,kind in zip(calls,r["edges"],("call","tail")):
            assert e["site"]==site and e["target"]==0x96c880 and e["binding"]==mc.STUBS[0x96c880] and e["kind"]==kind
        d=dict(root=root,body=target,owner=owner,control_vtable=ctrl["vtable_symbol"],control_slots=control,address_point=t["address_point"],slot=slot,fields=[0x40,0x28],stores=stores,calls=calls,headers=heads,vector_store=target+44)
        for va,kind in ((root,1),(target,0)):descriptors[va]=dict(d,kind=kind)
    assert len(descriptors)==4
    return descriptors,raws,rows
def fixture(image,root,raw,d,seed,body_raw):
    vals,e=ms.fixture(image,root,raw,d,seed,body_raw)
    assert e["trace"].count(d["vector_store"])==1 and e["writes"]==list(range(sd.gs.OBJ+16,sd.gs.OBJ+32))
    return vals,e
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"long-dispose-evidence.json").read_bytes();assert hashlib.sha256(p).hexdigest()==INSPECT_SHA
    descriptors,raws,rows=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"dual-vptr-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-dual-vptr-dispose-v1\n")
        for root,d in sorted(descriptors.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[root]["name"]
            raw=raws[root]
            try:cases=[fixture(image,root,raw,d,seed,raws[d["body"]]) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=len(raw),words=rows[root]["words"],body_sha256=rows[root]["body_sha256"],
                model="DualVptrDisposeModel::"+("DestroyState_" if d["kind"]==0 else "DisposeEmbedded_" if d["kind"]==1 else "InlineDispose_")+f"{root:x}",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        models=models,rejected=rejected,native_cases=len(models)*CASES,
        domain="exact primary and secondary vtable headers and RTTI; one original SIMD store, two disjoint owned pointer fields, all null/non-null masks at both biases, ordered synthetic free; no allocator or arbitrary lifetime")
    (a.out/"dual-vptr-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==4 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
