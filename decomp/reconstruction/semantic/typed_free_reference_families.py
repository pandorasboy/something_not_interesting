#!/usr/bin/env python3
"""Typed freeMemory reference wrappers, exact original pointer reset and
the verified allocator accounting closure. Null or live disjoint allocation
with initialized header; synthetic successful lock/free/unlock, existing
singleton key or reentrant counter. No destructor, real heap or contention."""
import argparse,json,pathlib,struct,traceback
import allocator_families as af
import trivial_copy_forwarders as tc
GROUP="c3eaf5d80bf72e9bc2e0a5bf7f95e1b75efa4fdb70fcfc345ec7e81cfcd66711"
def derive(data,rank,prior,extra,native):
    image,base,oldrows,raw,edges,slots,bindings,proof=af.derive(data,rank,prior,extra)
    text,symbols=af.lift.read_elf(data);stubs=af.df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert g["count"]==len(g["members"])==37 and g["size"]==52
    desc={};rows={}
    for r in g["members"]:
        va=r["va"];n=native[va]
        assert n["defined_symbol"]=="1" and n["name"]==r["name"] and r["name"].startswith("void ubiservices::freeMemory<")
        assert {s for s,_ in symbols[va]}=={52} and sorted(a for _,a in symbols[va])==r["aliases"]
        assert text[3]<=va<va+52<=text[3]+text[5] and va+52<=nxt.get(va,va+52)
        b=image.file_bytes(va,52);assert af.digest(b)==r["body_sha256"] and not r["candidate_relocated_adrp_ldr_references"]
        ws=list(struct.unpack("<13I",b));w=ws[8];assert w&0xfc000000==0x94000000
        ws[8]&=0xfc000000;assert af.digest(struct.pack("<13I",*ws))==GROUP
        e,=r["edges"];rec=e["binding"]
        assert e["offset"]==32 and e["kind"]=="call" and va+32+4*af.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]==e["target"]
        assert stubs[e["target"]]==rec and rec["kind"]=="defined_plt" and rec["symbol"]=="_Z10EalMemFreePv" and rec["target_va"]==af.F
        assert rec==bindings[rec["branch_va"]] and edges[af.REF+32]==rec["branch_va"] and slots[rec["slot_va"]]==af.F
        assert b[:32]==raw[af.REF][:32] and b[36:]==raw[af.REF][36:]
        if va==af.REF:
            assert n["semantic_model"]=="AllocatorFamiliesModel::FreeReference" and base[va]["kind"]==4 and b==raw[va];continue
        assert not n["machine_lift"] and not n["semantic_model"]
        raw[va]=b;edges[va+32]=rec["branch_va"];rows[va]=r;desc[va]=dict(kind=4,binding=rec,shared_reference=af.REF)
    assert len(desc)==36 and af.REF not in desc
    return image,desc,rows,raw,edges,slots,bindings,proof
def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)
    extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    image,desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra,tc.current_catalog(a.catalog))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"typed-free-reference-families-fixtures.txt").open("w") as f:
        f.write("gt403-typed-free-reference-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[af.fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,e in cases:
                assert e["trace"].count(af.F)==1 and af.REF not in e["trace"]
                f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=af.digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="AllocatorFamiliesModel::FreeReference",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=af.lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=af.INSPECTION,coverage_credit=0,global_proof=proof,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"typed-free-reference-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==36 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
