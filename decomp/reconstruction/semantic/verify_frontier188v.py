#!/usr/bin/env python3
"""Independent Frontier188v concrete PrismaticAura receiver replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import prismatic_guarded_update as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16901298530
EVIDENCE_SHA="d693b6e0148e2a114444a6aaf3dfb684ffd3669e0123d41a760d1933185dd49b"
FIXTURES_SHA="64a1a70479fbc58b2a791b16860326797cd35053877b2412188b985210501e7e"
VERDICT_SHA="3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"prismatic_guarded_update_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"prismatic_guarded_update_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"1 distinct roots, 32 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS=={0xfefed0} and len(report["models"])==1 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==32 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert {d["target"] for d in desc.values()}=={fc.TARGETS[v] for v in roots}
    assert not report["rejected"]
    historical=json.loads(pinned(i/"historical"/"guarded_render_update_evidence.json","1866fc2b745545ff936b1d464e3cb4ffe279cad7d8b571d5a6e307169a2c7713"))
    assert set(historical["models"])=={0x10425a8,0x10f8ed4,0x1100c40}
    reject,=historical["rejected"]
    assert reject["va"]==0xfefed0 and reject["name"]==current[0xfefed0]["name"] and reject["body_sha256"]==fc.GROUP
    assert reject["reason"]=="no_unique_zero_offset_GenericAvatarRenderObject_path" and reject["rtti"]=="_ZTI26PrismaticAuraRenderObject2" and reject["target"]==0xfefab0
    assert reject["rtti_record"]["bases"][0]["typeinfo"]["symbol"]=="_ZTI18AvatarRenderObject"
    assert 0xfefed0 not in base|set(prior)
    assert sum(c["dispatch"] for c in report["cases"])==16
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and d["body_sha256"]==fc.GROUP and d["target"]==fc.TARGETS[v]
        assert d["target_name"]==d["owner"]+"::Init()"==current[d["target"]]["name"] and d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"])
        assert d["rtti_path"]==["_ZTI"+str(len(d["owner"]))+d["owner"],"_ZTI18AvatarRenderObject"]
        assert d["root_slot"]["target_va"]==v and d["dispatch_slot"]["target_va"]==d["target"] and d["dispatch_slot"]["slot_va"]==d["point"]+16
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);point=bias+d["point"];target=bias+d["target"]
        assert len(x)==103 and len(y)==100 and x[:5]==[v,seed,bias,point,fc.OBJ+64]
        assert x[5]==fc.SP and x[6]==(seed//2)<<28 and x[8]==x[4] and x[38]==fc.STOP
        guard=x[7];dispatch=guard==0;assert dispatch==c["dispatch"]==((seed//2)%2==0)
        assert c["target"]==(d["target"] if dispatch else 0)
        assert c["trace"]==[v,v+4]+([v+12,v+16,v+20] if dispatch else [v+8])
        reads=fc.span(x[4]+0x78,8)|(fc.span(x[4],8)|fc.span(point+16,8) if dispatch else set())
        assert c["reads"]==sorted(reads) and not c["writes"]
        gp=x[8:39];gp[8]=point if dispatch else guard
        if dispatch:gp[1]=target
        assert y==[target if dispatch else fc.STOP,x[5],x[6],*gp,*x[39:],len(reads),0]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188v-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"prismatic_guarded_update.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"prismatic_guarded_update_evidence.json").read_bytes()==evidence
        assert (out/"prismatic_guarded_update_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"prismatic_guarded_update_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"prismatic_guarded_update_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_guarded_renderer_Update","concrete_PrismaticAuraRenderObject2_direct_AvatarRenderObject_RTTI_contract","exact_primary_virtual_Init_slot","receiver_field_0x78_zero_or_nonzero","exact_return_or_target_entry_register_state","no_Init_execution_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["target_alias"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="PrismaticGuardedRendererUpdateModel::Update",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==202 and len(union)==31057 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==6464
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==203
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31056,new_roots_this_run=1,new_native_compiled_cases_this_run=32,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
