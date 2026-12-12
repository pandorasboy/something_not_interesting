#!/usr/bin/env python3
"""113 vector deallocation methods forwarding through exact original
allocator traits and the previously validated ContainerAllocator free.
Null skips the entire closure; live initialized header/counter fixtures
retain the original ordinary and reentrant accounting and synthetic free.
Three std::allocator roots are excluded, not silently modeled."""
import argparse,collections,csv,hashlib,json,pathlib,struct,traceback
import allocator_families as af
from allocator_families import sc,df,lift,digest
CATALOG=af.CATALOG
INSPECTION=af.INSPECTION
SKELETON="8ddf455d8e3f11c9c107ba0c88eb3647a7c24aa7355d108d94a82580b5883f4b"
CASES=16
def derive(data,rank,prior,extra):
    image,base_desc,base_rows,raw,edges,slots,bindings,proof=af.derive(data,rank,prior,extra)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==SKELETON]
    assert g["count"]==len(g["members"])==116
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    desc={};rows={};excluded=[];trait_shape=None
    def body(r,size):
        va=r["va"];assert r["size"]==size and {n for n,_ in symbols[va]}=={size} and sorted(n for _,n in symbols[va])==r["aliases"]
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==r["body_sha256"] and not r["candidate_relocated_adrp_ldr_references"];return b
    def branch(r,b,off,rec):
        va=r["va"];w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==stubs[rec["branch_va"]] and rec["kind"]=="defined_plt"
        at=rec["branch_va"];raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];edges[va+off]=at
        norm=list(struct.unpack("<"+"I"*(len(b)//4),b));norm[off//4]&=0xfc000000
        return digest(struct.pack("<"+"I"*len(norm),*norm))
    for r in g["members"]:
        va=r["va"];assert r["name"].startswith("std::_Vector_base<") and ">::_M_deallocate(" in r["name"]
        b=body(r,56);e,=r["edges"];assert e["offset"]==44
        rec=e["binding"];assert rec["symbol"].startswith("_ZN9__gnu_cxx14__alloc_traits") and "10deallocate" in rec["symbol"]
        trait=deps[rec["target_va"]];tb=body(trait,44)
        t,=trait["edges"];assert t["offset"]==32
        child=t["binding"];assert child["kind"]=="defined_plt"
        if child["target_va"] not in base_desc:
            assert child["symbol"].startswith("_ZN9__gnu_cxx13new_allocator")
            excluded.append(dict(va=va,name=r["name"],reason="std_allocator_different_free_closure",target=child["target_va"]));continue
        cd=base_desc[child["target_va"]];assert cd["kind"]==1 and child["symbol"].startswith("_ZN11ubiservices18ContainerAllocator")
        assert branch(r,b,44,rec)==SKELETON
        shape=branch(trait,tb,32,child)
        if trait_shape is None:trait_shape=shape
        assert shape==trait_shape
        # Both forwarding edges preserve x0/x1/x2; the exact shared
        # normalized skeleton includes the root null branch.
        desc[va]=dict(kind=1,source_address=cd["source_address"],additional_bodies=[trait["va"],child["target_va"]],trait=rec,child=child,trait_sha256=digest(tb),trait_skeleton=shape)
        rows[va]=r;raw[va]=b;raw[trait["va"]]=tb
    assert len(desc)==113 and len(excluded)==3 and len({d["additional_bodies"][0] for d in desc.values()})==113
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded
def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA);prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA);extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra)
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==af.INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-deallocation-families-fixtures.txt").open("w") as f:
        f.write("gt403-vector-deallocation-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va];assert r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"] and r["name"]==rows[va]["name"]
            assert native[d["additional_bodies"][0]]["semantic_model"]
            try:cases=[af.fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=len(raw[va]),body_sha256=digest(raw[va]),model="VectorDeallocationFamiliesModel::Deallocate",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,global_proof=proof,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="exact vector null guard and full original traits/ContainerAllocator/header/accounting/free closure; initialized disjoint storage; existing-key singleton or reentrant counter; synthetic successful lock and free, no actual heap, contention, insertion, erase, or unwind")
    (a.out/"vector-deallocation-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==113 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
