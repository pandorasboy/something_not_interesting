#!/usr/bin/env python3
"""Actual non-deleting D1/D2 base chains, including abstract base subobjects.
Re-prove concrete or exact abstract primary vtables, execute every original
base call. No delete, allocation, unwind or complete-class lifetime claim."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
mc=rb.mc
PARENT=16872120445
PARENT_SHA="959c225784d48437c9e695d57f4da394c570b3a792c39a38a1ba554605983d53"
PARENT_SUMMARY="fa97a7c6c642b569ba1929237d60c2c851627c3f4868542826765ef52f027005"
LEAVES={0x1406230,0x140a9c4,0x14111c0,0x1419df4,0x1432e7c}
ROOTS={0x140a9c4,0x14111c0,0x1417138,0x1417c5c,0x1419df4,0x141a2e8,0x1432e7c,0x143ec48,0x16a0490,0x16a1158,0x16a1748,0x16a31f4,0x16a3c9c,0x16a3ff0,0x16a4c80,0x16a7498,0x16a8344,0x16aa590,0x16ab33c,0x16ab3a4,0x16ab40c,0x16ab508,0x16ab6a8,0x16ab7c4,0x16ac244,0x16ac2ac}
CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==225 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==7200
    assert summary["verified_union_count"]==30773 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[rb.GROUP];assert len(g["members"])==61
    records={r["va"]:r for r in g["members"]};selected=set(LEAVES)
    while True:
        new=selected|{v for v,r in records.items() if r["edges"][0]["binding"] and r["edges"][0]["binding"]["target_va"] in selected}
        if new==selected:break
        selected=new
    assert selected-base-set(ledger)==ROOTS and ROOTS<=defined-base-set(ledger) and not selected&baseline.EXCLUDED
    for v in LEAVES:records[v]=proof.deps[v]
    raw={};desc={};rejected=[];points={};dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI")
    def point(r,b):
        v=r["va"];owner=r["name"].rsplit("::~",1)[0]
        assert len(r["aliases"])==2 and r["aliases"][0].endswith("D1Ev") and r["aliases"][1]==r["aliases"][0][:-4]+"D2Ev"
        ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==16 and x["load_offset"]==20]
        w,l=struct.unpack_from("<II",b,16)
        assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=((v+16)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=rb.exact_pointer(image,got,proof.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=proof.vt[sym];at=tab["va"];rt="_ZTI"+sym[4:]
        assert got==ref["slot"] and sym==ref["symbol"] and at==ref["symbol_va"]
        assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner
        tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tab["size"]>=32 and at%8==0 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        assert tr and tr["binding"]!="external_symbol_identity" and rt in proof.types
        assert struct.unpack_from("<II",b,24)==(0x91004021,0xf9000001)
        try:
            q=proof.vptr(r,b,16,20)
            return dict(q,rtti_relocation=tr,abstract=False)
        except ValueError:
            # Only exact original abstract vtables with two null destructor
            # slots. No synthetic concrete slot and no virtual dispatch.
            for off in (16,24):
                if rb.relocation(image,at+off) is not None or image.file_bytes(at+off,8)!=bytes(8) or image.overlaps_reloc(at+off,8):
                    raise ValueError("unproved_concrete_or_null_abstract_destructor_slots")
            return dict(owner=owner,got=got,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,abstract=True,abstract_destructor_slots=[at+16,at+24],store_offset=28)
    sample=proof.exact(records[rb.REF]);norm=rb.normalized(sample,16,20,[48])
    for v in sorted(selected):
        r=records[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"]
        if v in ROOTS:proof.new(r)
        leaf=v in LEAVES;offsets=[48] if leaf else [36,56]
        assert len(b)==(60 if leaf else 68) and rb.normalized(b,16,20,offsets)==(norm if leaf else rb.GROUP)
        assert sorted(e["offset"] for e in r["edges"])==offsets
        for off in offsets:
            e=proof.binding(r,b,off)
            assert words(image.file_bytes(e["branch_va"],16))==e["words"] and e["symbol"] in [a for _,a in symbols[e["target_va"]]]
        try:
            q=point(r,b)
            delete=proof.binding(r,b,offsets[-1]);assert delete["symbol"] in ("_ZN11ubiservices10RootObjectdlEPv","_ZdlPv")
            child=None if leaf else proof.binding(r,b,36)
            if child:
                assert child["symbol"].endswith("D2Ev") and child["target_va"] in selected
            points[v]=dict(va=v,**q)
            desc[v]=dict(chain=[points[v]],dead_delete=delete,child=child)
        except (ValueError,AssertionError,KeyError) as e:
            rejected.append(dict(va=v,name=r["name"],reason=str(e) or "structural_proof_failure",diagnostic=traceback.format_exc()))
    def chain(v,seen):
        if v in seen or v not in desc:raise ValueError("unproved_base_chain")
        d=desc[v];q=dict(points[v]);child=d["child"]
        if child is None:return [q]
        other=child["target_va"];tail=chain(other,seen|{v})
        path=proof.path(q["rtti"],tail[0]["rtti"])
        if not path:raise ValueError("unproved_zero_offset_RTTI_path")
        q.update(base_binding=child,rtti_path=path)
        return [q]+tail
    accepted={}
    for v in sorted(ROOTS):
        try:
            ch=chain(v,set());assert len(ch)<=3
            accepted[v]=dict(chain=ch)
        except (AssertionError,ValueError) as e:
            rejected.append(dict(va=v,name=records[v]["name"],reason=str(e) or "chain_depth",diagnostic=traceback.format_exc()))
    assert set(accepted)<=ROOTS and set(accepted)|{r["va"] for r in rejected if r["va"] in ROOTS}==ROOTS
    return accepted,raw,records,rejected
def generate(i,out):
    out.mkdir()
    try:
        models,raw,rows,rejected=derive(i)
        accepted=[];native_rejected=[]
        with (out/"base_chain_fixtures.txt").open("w") as f:
            f.write("gt403-base-chain-v1\n")
            for v,d in sorted(models.items()):
                try:cases=[rb.fixture(v,d,seed,raw) for seed in range(CASES)]
                except Exception:
                    native_rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
                for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                accepted.append(dict(va=v,name=rows[v]["name"],body_sha256=rb.digest(raw[v]),descriptor=d,native_cases=CASES,cases=[e for _,e in cases]))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=accepted,structural_rejections=rejected,rejected=native_rejected,candidates=sorted(ROOTS),coverage_credit_pending_compiled_comparison=True)
        (out/"base_chain_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(json.dumps(dict(roots=len(accepted),cases=len(accepted)*CASES,rejections=rejected,native_rejections=native_rejected)),flush=True)
        assert accepted and not native_rejected
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
