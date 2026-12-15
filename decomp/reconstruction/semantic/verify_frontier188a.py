#!/usr/bin/env python3
"""Independent audit of exact non-deleting base chains."""
import argparse,json,os,pathlib,subprocess,tempfile,time
import base_chain as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16872512157
EXPECTED=fc.ROOTS-{0x140a9c4,0x16ac2ac}
def replay(i):
    path=i/"base_chain"
    evidence=pinned(path/"base_chain_evidence.json","836c4aa18277e07022b2daf2af80888ca783f9ab9b3f5b676e686c33ef825544")
    fixtures=pinned(path/"base_chain_fixtures.txt","83d186c140ce8d5a7d776bb855c45f3439cb7e42e51e65d832b92fb35a1b0444")
    verdict=pinned(path/"compiled-native-result.txt","782edb0207e4c1220eb07837f7577392cad45dd4045f6d3fd27f51e16196e58d")
    assert verdict==b"24 independent base-chain models, 768 conditional native/compiled comparisons\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT
    assert not report["rejected"] and set(report["candidates"])==fc.ROOTS
    assert {r["va"] for r in report["models"]}==EXPECTED and len(report["models"])==24
    assert {r["va"] for r in report["structural_rejections"]}=={0x140a9c4,0x16ac2ac}
    for r in report["models"]:
        assert r["native_cases"]==32 and {c["seed"] for c in r["cases"]}==set(range(32)) and len(r["cases"])==32
        ch=r["descriptor"]["chain"];assert ch[0]["va"]==r["va"] and 1<=len(ch)<=3
        assert all(not q["abstract"] or len(q["abstract_destructor_slots"])==2 for q in ch)
        for c in r["cases"]:
            assert not c["reads"] and c["fpsr"]==0 and len(c["writes"])==8
            assert c["stores"]==[q["va"]+q["store_offset"] for q in ch]
            assert all(c["trace"].count(q["va"])==1 for q in ch)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188a-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        fc.generate(i,out)
        assert (out/"base_chain_evidence.json").read_bytes()==evidence
        assert (out/"base_chain_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"base_chain_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"base_chain_fixtures.txt"),"24"])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    roots=replay(i)
    assert roots<=defined-base-set(prior) and not roots&fc.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        domain=["actual_original_non_deleting_base_chain","exact_primary_GOT_RTTI","exact_concrete_or_null_abstract_destructor_slots","unique_zero_offset_RTTI_path","ordered_vptr_stores","no_delete_allocation_unwind_concurrency"]
        new[v]=dict(elf_va=f"{v:08x}",model="RefcountedBaseDestructorsModel::Destroy",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==249 and len(union)==30797 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==7968
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==250
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30773,new_roots_this_run=len(new),new_native_compiled_cases_this_run=768,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
