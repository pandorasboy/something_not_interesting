#!/usr/bin/env python3
"""Independent Frontier188aj renderer shutdown replay and disjoint delta ledger."""
import argparse,csv,json,os,pathlib,subprocess,sys,tempfile,time
from collections import Counter
import renderer_shutdown as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16911793661
EVIDENCE="54cef29ccec63ed6a8e05526671c521aa0aaa0f87c89081c47c8125a88bea91c"
FIXTURES="daad481831f483e50ab991845761fd802b5660bd70d157dedd28d6e0c001f724"
VERDICT="afa949b4c81c71ff7cee6969e95d398dcbae6418c36cf1d8fee53f9fe2bf236b"
def read_rows(p,sha):
    return list(csv.DictReader(pinned(p,sha).decode().splitlines(),delimiter="\t"))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic()
    rows=read_rows(i/"catalog"/"native-functions.tsv",fc.INV)
    current={int(r["elf_va"],16):r for r in rows}
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    rows=read_rows(i/"latest"/"verified-delta.tsv",fc.LEDGER)
    prior={int(r["elf_va"],16):r for r in rows};ledger=dict(prior)
    assert len(current)==57572 and len(defined)==48120 and len(base)==30855
    assert len(prior)==len(rows)==273 and set(prior)<=defined-base
    assert sum(int(r["native_compiled_cases"]) for r in prior.values())==8736
    roots=fc.ROOTS
    assert roots<=defined-base-set(prior) and not (base|set(prior)|roots)&fc.EXCLUDED
    folder=i/"dispatch"
    evidence=pinned(folder/"renderer_shutdown_evidence.json",EVIDENCE)
    fixtures=pinned(folder/"renderer_shutdown_fixtures.txt",FIXTURES)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT)
    assert verdict==b"2 distinct candidates, 64 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["catalog_artifact"]==16885785508 and report["rank_artifact"]==16749673188 and report["ledger_artifact"]==16909338543
    assert report["candidate_roots"]==sorted(roots) and report["coverage_credit"]==0
    desc={int(v):d for v,d in report["descriptors"].items()};bindings={int(v):d for v,d in report["bindings"].items()}
    assert set(desc)==roots|{fc.GET,fc.ON,fc.RESET}
    assert [len(desc[v]["words"]) for v in (fc.GET,fc.ON,fc.RESET)]==[52,18,24]
    for v in roots:
        d=desc[v];assert d["name"]==current[v]["name"] and len(d["words"])==21 and d["slot"]["target_va"]==v
        assert d["path"][-1]=="_ZTI18AvatarRenderObject" and d["edges"]==[[20,"bl",fc.ON],[68,"b",fc.RESET]]
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter();defaults=bytes(report["defaults"]);assert len(defaults)==16
    fixture_lines=["gt403-renderer-shutdown-v1"]
    for c in report["cases"]:
        v,s=c["va"],c["seed"];x=c["inputs"];y=c["result"];bias=0x40000000+((s&1)<<32);m=s//2
        assert len(x)==3667 and len(y)==3648 and x[:3]==[v,s,fc.DATA] and bytes(x[3:19])==defaults
        obj=bytearray(x[19:19+0x420]);data=bytearray(x[19+0x420:])
        index=int.from_bytes(obj[32:36],"little");assert index==m//4
        pos=index*0x288+24;active=data[pos+4];tag=int.from_bytes(data[pos+0x70:pos+0x74],"little")
        assert active==m&1 and (tag==int.from_bytes(obj[0x9c:0xa0],"little"))==bool(m&2)
        assert int.from_bytes(obj[:8],"little")==bias+desc[v]["point"]
        obj[24:32]=fc.DATA.to_bytes(8,"little")
        rd=set(range(bias+fc.GUARD,bias+fc.GUARD+1))|set(range(fc.OBJ+24,fc.OBJ+36))|{fc.DATA+pos+4}
        wr=set(range(fc.OBJ+24,fc.OBJ+32));on=bool(active and m&2)
        if active:rd.update(range(fc.DATA+pos+0x70,fc.DATA+pos+0x74));rd.update(range(fc.OBJ+0x9c,fc.OBJ+0xa0))
        if on:
            # Independently recompute the original InitVars stores.
            changes={4:bytes(1),8:bytes(16),0x18:(0x100000000).to_bytes(8,"little"),0x20:bytes(4),0x24:bytes(1),0x28:bytes(4),0x2c:bytes(1),0x30:bytes(4),0x34:bytes(8),0x39:bytes(8),0x44:defaults,0x5c:(0x3f8000003f800000).to_bytes(8,"little"),0x64:bytes(4),0x70:bytes(4),0x74:bytes(2),0x78:(0x3f800000).to_bytes(8,"little"),0x80:bytes(2),0x84:bytes(8),0x90:bytes(8),0x98:bytes(4)}
            for off,blob in changes.items():
                data[pos+off:pos+off+len(blob)]=blob;wr.update(range(fc.DATA+pos+off,fc.DATA+pos+off+len(blob)))
        assert y==[*obj,*data] and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert c["immutable"]==([[fc.LITERAL+j,b] for j,b in enumerate(defaults)] if on else [])
        trace=c["trace"];events=[pc for pc in trace if pc in desc]
        assert trace[0]==v and events==c["events"]==[v,fc.ON,fc.GET]+([fc.GET] if active else [])+([fc.RESET] if on else [])
        assert not set(trace)&{fc.GET+off for off in fc.gm.DEAD[fc.GET]}
        expected_slots={b["slot_va"]+j for at,b in bindings.items() if at in trace for j in range(8)}
        assert c["slot_reads"]==sorted(expected_slots)
        counts["active_matching" if on else "active_mismatch" if active else "inactive"]+=1
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={"inactive":32,"active_mismatch":16,"active_matching":16}
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188aj-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"renderer_shutdown.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"renderer_shutdown_evidence.json").read_bytes()==evidence
        assert (out/"renderer_shutdown_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"renderer_shutdown_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"renderer_shutdown_fixtures.txt")])==verdict
    for v in sorted(roots):
        domain=["actual_original_SwitchOffClothingParticles_pointer_store","exact_primary_RTTI_and_original_GetParticles_AreParticlesOn_InitVars_closure","nonnull_initialized_four_record_pool_bounded_index","active_and_token_match_reset_inactive_or_mismatch_no_reset","exact_guarded_memory_and_byte_access_sets","no_lazy_initialization_GPU_lifetime_or_concurrency"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="RendererShutdownModel::SwitchOffClothingParticles",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    union=base|set(ledger)
    assert all(ledger.get(v)==row for v,row in prior.items()) and len(ledger)==275 and len(union)==31130
    assert union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8800
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=16885785508,parent_inventory_sha256=fc.INV,source_delta_artifact=16909338543,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31128,new_roots_this_run=2,new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
