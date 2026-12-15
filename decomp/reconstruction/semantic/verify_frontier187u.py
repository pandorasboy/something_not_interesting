#!/usr/bin/env python3
"""Independent audit of actual typed vector and optional member destruction."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,collections
import vector_member_teardown as mt
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16867314037
EXPECTED={0x1490604,0x148f530,0x15ceee8,0x1457680,0x14574c0,0x1457354,0x165491c,0x169eb4c,0x169f080,0x169f520,0x169f648,0x16a02d4,0x16a78e4,0x16a0240,0x169fe34}
WRAPPERS={0x169eb4c:0x1501d80,0x169f080:0x14fb318,0x169f520:0x14b6f40,0x169f648:0x1490604,0x16a02d4:0x148f530,0x16a78e4:0x15ceee8,0x16a0240:0x165491c,0x169fe34:0x1457680}
FIELDS_BY_MEMBER={
0x1501d80:([],[8],[]),0x14b6f40:([],[8],[]),0x14fb318:([40],[8],[]),
0x1490604:([80,64,48,16,8],[24],[(104,8)]),0x148f530:([96,80,64,48,16,8],[24],[(120,8)]),
0x15ceee8:([],[48,24,0],[]),0x165491c:([],[],[(0,40)]),
0x14574c0:([16,0],[32],[]),0x1457354:([96,80,64,48,32,16,0],[],[]),
0x1457680:([280,232,216,200,184,168,152,136,120,104,88,72,56,48,32,24,16],[248],[])}
def replay(i):
    name="vector_member_teardown"
    evidence=pinned(i/name/"vector_member_teardown_evidence.json","78e88f4a6c8605dc9d470d3d948c854a655a769c0627ec99299a99f52943ebdc")
    fixtures=pinned(i/name/"vector_member_teardown_fixtures.txt","559f553af88a30b15412e8c56a00082b9305636164b9c95d04846caca616e2d2")
    verdict=pinned(i/name/"compiled-native-result.txt","7393e36242a1a0add060741c183cfc3dfc24fe2694e969a9a3fc46031833399b")
    assert verdict==b"15 distinct roots, 480 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==mt.mc.lift.SHA and report["source_catalog_artifact"]==mt.baseline.CATALOG and report["source_delta_artifact"]==mt.PARENT and report["source_inspection_artifact"]==mt.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(mt.ROOTS)
    cases=report["cases"];assert len(cases)==480 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    assert sum(len(c["decrements"]) for c in cases)==1496
    assert sum(len(c["fields"]) for c in cases)==2112
    assert sum(len(c["vectors"]) for c in cases)==512
    assert sum(len(c["nulls"]) for c in cases)==192
    for c in cases:
        v=c["va"];assert c["events"][0]==v
        off=16 if v in WRAPPERS else 0
        fields,vecs,nulls=FIELDS_BY_MEMBER[WRAPPERS.get(v,v)]
        assert c["fields"]==[x+off for x in fields] and c["vectors"]==[x+off for x in vecs] and c["nulls"]==[[x+off,n] for x,n in nulls]
        assert not c["clears"] and not c["empty_roots"]
        assert c["events"].count(mt.STRING)==len(fields) and c["trace"].count(mt.bs.DEC)==len(c["decrements"])
        assert len(c["vptr_stores"])==(2 if off else 0)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187u-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        mt.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"vector_member_teardown_evidence.json").read_bytes()==evidence
        assert (out/"vector_member_teardown_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"vector_member_teardown_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"vector_member_teardown_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=mt.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert mt.bs.digest(data)==mt.mc.lift.SHA
    _,symbols=mt.mc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==15 and roots<=defined-base-set(prior) and not roots&mt.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        fields,vecs,nulls=FIELDS_BY_MEMBER[WRAPPERS.get(v,v)]
        domain=["normal_return_no_terminal_release_allocation_unwind_or_concurrency"]
        if fields:domain+=["actual_String_GUID_or_optional_member_destruction","null_or_positive_surviving_shared_counts"]
        if vecs:domain+=["initialized_null_storage_vector","actual_allocator_getter_empty_range_and_null_deallocation"]
        if nulls:domain+=["initialized_null_auto_ptr_or_vector_bool_storage"]
        if v in WRAPPERS:domain+=["exact_concrete_primary_non_deleting_destructor_and_RefCountedObject_base_vptr_stores"]
        model="TypedVectorMemberModel::Destroy" if v!=mt.BOOL else "TypedVectorMemberModel::DeallocateNullBoolStorage"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==205 and len(union)==30753 and union<=defined and not base&set(ledger) and not mt.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==6560
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==206
    summary=dict(elf_sha256=mt.mc.lift.SHA,parent_catalog_artifact=mt.baseline.CATALOG,parent_inventory_sha256=mt.baseline.INV_SHA,source_delta_artifact=mt.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30738,new_roots_this_run=len(new),new_native_compiled_cases_this_run=480,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(mt.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=mt.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
