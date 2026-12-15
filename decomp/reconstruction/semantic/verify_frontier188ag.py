#!/usr/bin/env python3
"""Independent Frontier188ag UpdatePunch guard, mutation and typed entry replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import punch_update_forward as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16911510717
EVIDENCE_SHA="bcc90184a254e63462d42ce0e27633963120e2b2d27bff5b2e98c0d443cde5ae"
FIXTURES_SHA="d9bedc865d93a1d6000cf543872f0f67f4b2bb5047fde6a1bbbc5865f8fbdde4"
VERDICT_SHA="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"punch_update_forward_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"punch_update_forward_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==4 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==128 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and len(d["words"])==13
        assert d["target"]==fc.TARGETS[v] and d["target_name"]==current[d["target"]]["name"]==d["owner"]+"::UpdatePunchParticles(AvatarRenderData*)"
        assert d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"]) and d["target"] not in roots
        assert d["binding"]["kind"]=="defined_plt" and d["binding"]["target_va"]==d["target"]
        assert d["rtti_path"][0]=="_ZTI"+str(len(d["owner"]))+d["owner"] and d["rtti_path"][-1]=="_ZTI18AvatarRenderObject"
        assert d["root_slot"]["target_va"]==v and d["rtti_binding"]["symbol"]==d["rtti_path"][0]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==199 and len(y)==230 and x[:3]==[v,seed,bias]
        obj,data,sp,flags=x[3:7];assert obj==fc.OBJ+16*(m%4) and data==(fc.ARG+16*(m%4) if m%4 else 0) and sp==fc.SP and flags==m<<28
        gp=x[7:38];before=bytearray(x[38:198]);avatar=x[198]
        assert gp[:4]==[obj,data,m%5,(0,1,7,0xffff)[m%4]] and gp[30]==fc.STOP
        assert int.from_bytes(before[16:24],"little")==bias+d["point"]
        expected=gp.copy();entry=[];rd=set();wr=set();outflags=flags
        if data:
            binding=d["binding"];target=bias+d["target"];slot=bias+binding["slot_va"];plt=binding["branch_va"]
            e=gp.copy()
            e[8:10]=[0x1dbc,4];e[16:18]=[slot,target];e[29:31]=[sp-16,bias+v+32]
            entry=[[target,sp-16,flags,*e]]
            before[40:48]=data.to_bytes(8,"little");avatar=4
            rd=fc.span(slot,8)|fc.span(sp-16,16);wr=fc.span(sp-16,16)|fc.span(obj+0x18,8)|fc.span(data+0x1dbc,1)
            trace=[*range(v,v+32,4),*range(plt,plt+16,4),v+32,v+36,v+40]
            expected[:19]=[0x6a00000000000000+seed*32+k for k in range(19)];outflags=((m+7)%16)<<28
        else:trace=[v,v+44,v+48]
        expected[0]=int(bool(data))
        assert c["entry"]==entry and c["trace"]==trace and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert y==[int(bool(data)),*(entry[0] if entry else [0]*34),outflags,*expected,len(rd),len(wr),*before,avatar]
        assert len(c["simd"])==32
        counts[bool(data)]+=1
    assert counts=={False:32,True:96}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ag-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"punch_update_forward.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"punch_update_forward_evidence.json").read_bytes()==evidence
        assert (out/"punch_update_forward_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"punch_update_forward_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"punch_update_forward_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_UpdatePunch_null_guard_and_local_field_mutation","exact_concrete_primary_RTTI_and_typed_UpdatePunchParticles_entry","initialized_receiver_and_bounded_AvatarRenderData_or_null","conditional_nonmutating_normal_return_with_varied_caller_saved_GPR_and_NZCV","exact_memory_access_and_guarded_register_state","no_particle_target_execution_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"],"normal_return_explicit_caller_saved_GPR_and_flags_clobbers"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="PunchUpdateForwardModel::Update",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==265 and len(union)==31120 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8480
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==266
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31116,new_roots_this_run=4,new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
