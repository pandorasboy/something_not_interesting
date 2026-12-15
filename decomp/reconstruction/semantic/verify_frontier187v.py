#!/usr/bin/env python3
"""Independent audit of actual WallPost, ConfigInfo and HttpResponse destruction."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import complex_member_teardown as mt
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16869510977
EXPECTED={0x14fd040,0x16aafd0,0x148501c,0x14b2c20,0x1413608,0x169ed08,0x16a2cd8,0x16ab214}
WRAPPERS={0x169ed08:0x14fd040,0x16a2cd8:0x16aafd0,0x16ab214:0x14b2c20}
MEMBERS={
0x14fd040:([120,96,88,72,56,40,16,8],[],[160,136],2),
0x16aafd0:([360],[664,616,464,416,176,128,80,32],[],2),
0x148501c:([],[72,24],[],0),0x14b2c20:([80,64],[32],[],1),0x1413608:([56],[24],[],0)}
def replay(i):
    name="complex_member_teardown"
    evidence=pinned(i/name/"complex_member_teardown_evidence.json","39c4a3a6d50739fb44bcfdf63bcc2d27f49f72117f19062a1ca9a42c639618ab")
    fixtures=pinned(i/name/"complex_member_teardown_fixtures.txt","0a10227a2db170532ac38d2c5a1f99832266763c7d7f137b195d2a9f73091794")
    verdict=pinned(i/name/"compiled-native-result.txt","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567")
    assert verdict==b"8 distinct roots, 256 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==mt.mc.lift.SHA and report["source_catalog_artifact"]==mt.baseline.CATALOG and report["source_delta_artifact"]==mt.PARENT and report["source_inspection_artifact"]==mt.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(mt.ROOTS)
    cases=report["cases"];assert len(cases)==256 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    for k,n in (("fields",736),("decrements",524),("empty_roots",672),("vectors",128),("vptr_stores",512)):
        assert sum(len(c[k]) for c in cases)==n
    for c in cases:
        v=c["va"];assert c["events"][0]==v
        off=16 if v in WRAPPERS else 0
        fields,trees,vecs,stores=MEMBERS[WRAPPERS.get(v,v)]
        assert c["fields"]==[x+off for x in fields] and c["empty_roots"]==[x+off for x in trees] and c["vectors"]==[x+off for x in vecs]
        assert len(c["vptr_stores"])==stores+(2 if off else 0) and not c["clears"] and not c["nulls"]
        assert sum(c["events"].count(t) for t in (mt.SMART,mt.JSMART,mt.HSMART))==len(fields)
        assert c["trace"].count(mt.bs.DEC)==len(c["decrements"])
        assert not set(c["trace"])&{mt.ERASE+x for x in (36,100,152,160,188,192,196)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187v-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        mt.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"complex_member_teardown_evidence.json").read_bytes()==evidence
        assert (out/"complex_member_teardown_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"complex_member_teardown_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"complex_member_teardown_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=mt.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert mt.bs.digest(data)==mt.mc.lift.SHA
    _,symbols=mt.mc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==8 and roots<=defined-base-set(prior) and not roots&mt.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        fields,trees,vecs,stores=MEMBERS[WRAPPERS.get(v,v)]
        domain=["normal_return_no_terminal_release_allocation_unwind_or_concurrency"]
        if fields:domain+=["actual_typed_String_Json_HttpEntity_SmartPtr_nonterminal_release"]
        if trees:domain+=["initialized_empty_RB_tree_actual_typed_begin_and_null_erase"]
        if vecs:domain+=["initialized_null_storage_vector_actual_empty_range_and_null_deallocation"]
        if stores or v in WRAPPERS:domain+=["exact_concrete_primary_non_deleting_destructor_vptr_stores"]
        model="ComplexMemberOwnershipModel::Destroy"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==213 and len(union)==30761 and union<=defined and not base&set(ledger) and not mt.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==6816
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==214
    summary=dict(elf_sha256=mt.mc.lift.SHA,parent_catalog_artifact=mt.baseline.CATALOG,parent_inventory_sha256=mt.baseline.INV_SHA,source_delta_artifact=mt.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30753,new_roots_this_run=len(new),new_native_compiled_cases_this_run=256,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(mt.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=mt.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
