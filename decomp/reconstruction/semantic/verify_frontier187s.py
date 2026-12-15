#!/usr/bin/env python3
"""Independent audit of actual aggregate character offset virtual dispatch."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,struct,collections
import aggregate_offset as ao
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16865902717
EXPECTED={0xe266e4}
def replay(i):
    name="aggregate_offset"
    evidence=pinned(i/name/"aggregate_offset_evidence.json","34c9271d8b17a8ea830b9c90a2666c732326fc5c4e89420fe2b0c8f5ca8b2b74")
    fixtures=pinned(i/name/"aggregate_offset_fixtures.txt","03151c8d328c9cad36ae2e861ccf437cc07c484ffa3c9467666f4baff3cc48b8")
    verdict=pinned(i/name/"compiled-native-result.txt","f89551d97da2c92f1c06cb5a6d0081ec9fbbec5a81cd67f37aa406ee9c28ada7")
    assert verdict==b"1 distinct root, 32 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==ao.lift.SHA and report["source_catalog_artifact"]==ao.baseline.CATALOG and report["source_delta_artifact"]==ao.PARENT and report["source_inspection_artifact"]==ao.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(ao.ROOTS)
    cases=report["cases"];assert len(cases)==32 and {(c["va"],c["seed"]) for c in cases}=={(ao.AGG,s) for s in range(32)}
    d=report["descriptor"]
    assert {int(k) for k in d["aggregate_slots"]}=={ao.NEW,ao.RAD,ao.SPRING}
    for v in (ao.NEW,ao.RAD,ao.SPRING):
        q=d["aggregate_slots"][str(v)];assert q["target_va"]==v and q["slot_va"]==d["points"][str(v)]+0x180
    assert collections.Counter(len(c["dispatch"]) for c in cases)=={0:2,1:8,2:14,3:6,4:2}
    assert collections.Counter(t for c in cases for t in c["dispatch"])=={ao.RAD:30,ao.SPRING:18,ao.NEW:14}
    assert sum(len(set(c["dispatch"]))>1 for c in cases)==18 and sum(any(c["result"]) for c in cases)==18
    assert sum(c["events"].count(ao.CAST) for c in cases)==26
    for c in cases:
        assert len(c["dispatch"])==len(c["parts"]) and c["writes"]==list(range(ao.OUT,ao.OUT+8))
        assert ao.AGG+160 not in c["trace"]
        x=y=0.0
        for part in c["parts"]:
            a,b=struct.unpack("<2f",struct.pack("<2I",*part))
            x=struct.unpack("<f",struct.pack("<f",a+x))[0];y=struct.unpack("<f",struct.pack("<f",b+y))[0]
        assert list(struct.unpack("<2I",struct.pack("<2f",x,y)))==c["result"]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187s-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        ao.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"aggregate_offset_evidence.json").read_bytes()==evidence
        assert (out/"aggregate_offset_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"aggregate_offset_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"aggregate_offset_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=ao.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert ao.digest(data)==ao.lift.SHA
    _,symbols=ao.lift.read_elf(data)
    roots=replay(i)
    assert roots=={ao.AGG} and roots<=defined-base-set(prior) and not roots&ao.baseline.EXCLUDED and ao.AGG in symbols
    new={ao.AGG:dict(elf_va=f"{ao.AGG:08x}",model="AvatarCharacterOffsetModel::SumConcreteRendererOffsets",native_compiled_cases="32",conditional_objects=json.dumps(["initialized_renderer_pointer_vector_zero_to_four_entries","exact_primary_virtual_slot_0x180_NewLegs_SpringyLegs_RadicalRollerRiders","original_renderer_and_typed_logic_closures","ordered_two_float32_accumulation_hidden_x8","normal_return_no_allocation_arbitrary_dynamic_type_or_concurrency"]),callbacks=json.dumps([]))}
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==170 and len(union)==30718 and union<=defined and not base&set(ledger) and not ao.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==5440
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==171
    summary=dict(elf_sha256=ao.lift.SHA,parent_catalog_artifact=ao.baseline.CATALOG,parent_inventory_sha256=ao.baseline.INV_SHA,source_delta_artifact=ao.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30717,new_roots_this_run=len(new),new_native_compiled_cases_this_run=32,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(ao.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=ao.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
