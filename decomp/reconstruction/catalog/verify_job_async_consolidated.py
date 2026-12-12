"""Promote two independently verified Job families, re-deriving and replaying
every original native case. No credit for closure-only Job base or rejects."""
import collections,hashlib,json,struct
from verify_game_clock_state import pinned
import job_async_destructors as jd
import job_async_constructors as jc
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
import async_result_destructors as ar
import async_result_copy_families as ac

BATCHES=(
    ("job-async-destructors",jd,200,6,16621642304,
     "ea05542dd404fd4d6b1d71bddffe30174ab0702c41d474a4a98d62aea0c26798",
     "197437dc5d3f58b8bd10ad964d6db2d40c6ad8dc352ce415779fd77b235c1334",
     "cb53ee9cd79523d214733077c3d7bd87b34f3c396b164ba7ff7d3660a7d7e585"),
    ("job-async-constructors",jc,69,0,16623542495,
     "2c09c94ecfa39a52c28b43090f8f4c8c1652fca2b3bcbd0dffa56de2b59748bd",
     "2ebb3d40a08edaf3d77cfca0794cbce6f22243dc63614e81fd181962e0f4163a",
     "d5f9e2fb70c2ec3e1679f961a4b6e12c906537415d8c9d083906d5b09f53c9ed"),
)
LEAF_SHA="4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303"

def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,native,copy_helpers,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    old=rb.current_catalog(inputs/"refcounted-destruction-baseline")
    helpers=json.loads(pinned(inputs/"refcounted-smartptr-destructors"/"async-base-helper-inspection.json",ar.HELPER_SHA))
    prior_d=json.loads(pinned(inputs/"async-result-destructors"/"async-result-destructors-evidence.json",jd.PRIOR_SHA))
    prior_c=json.loads(pinned(inputs/"async-result-copy-families"/"async-result-copy-families-evidence.json",jc.PRIOR_SHA))
    leaf=json.loads(pinned(inputs/"leaf"/"manifest.json",LEAF_SHA))
    out={}
    for name,mod,count,rejects,prior_id,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==tc.CATALOG
        assert report["prior_artifact"]==prior_id and report["coverage_credit"]==0
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"models={count} comparisons={count*16}"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is jd:
            desc,raw,rows,shared,excluded=jd.derive(data,rank,native,old,helpers,prior_d)
            assert shared["job_blocker"] is None and shared["job"] is not None
            assert jd.JOB not in desc
            prior_roots={m["va"] for m in prior_d["models"]}
        else:
            assert report["leaf_artifact"]==16325867956
            desc,raw,rows,shared,excluded=jc.derive(data,rank,native,copy_helpers,prior_c,leaf)
            assert jc.JOB not in desc
            prior_roots={m["va"] for m in prior_c["models"]}
        assert all(v+base in existing for v in prior_roots)
        assert canonical(shared)==report["common"]
        assert canonical(excluded)==report["structural_rejections"] and len(excluded)==rejects
        evidence={r["va"]:r for r in report["models"]}
        assert len(evidence)==len(report["models"])==len(desc)==count and set(evidence)==set(desc)
        assert set(fixtures)=={(va,seed) for va in desc for seed in range(16)}
        stats=collections.Counter()
        for va,r in evidence.items():
            d=desc[va];a=va+base;n=native[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert names[a]==n["name"]==rows[va]["name"]==r["name"]
            assert r["native_cases"]==16 and r["size"]==len(raw[va])
            assert r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==r["descriptor"] and len(r["case_evidence"])==16
            if mod is jd:
                model="JobAsyncDestructorsModel::Destroy"
                assert d["inner"] in prior_roots
                assert d["member"] in desc and desc[d["member"]]["kind"]==0
                if d["kind"]==2:assert d["jobasync"] in desc and desc[d["jobasync"]]["kind"]==1
                stats["kind"+str(d["kind"])]+=1
                objects=["concrete_zero_offset_RTTI_path","initialized_nonnull_Internal_with_null_parent","distinct_positive_nonterminal_reference_controls","original_ordered_vptr_stores_and_atomic_release","no_terminal_release_parent_detachment_or_unwind"]
            else:
                model="JobAsyncConstructorsModel::Construct"
                assert d["member"] in prior_roots
                objects=["concrete_zero_offset_RTTI_path","initialized_disjoint_source_and_destination","nonnull_Internal_and_optional_distinct_control","positive_nonoverflowing_refcounts","original_default_and_nondefault_Step_paths","description_pointer_not_dereferenced","no_member_pointer_invocation_allocation_or_unwind"]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                vals,actual=mod.fixture(va,d,seed,raw,shared)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                if mod is jc:stats["default"]+=int(e["default_step"])
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=[],**{"conditional_"+name.replace("-","_"):True})
        if mod is jd:assert stats=={"kind0":67,"kind1":67,"kind2":66}
        else:assert stats=={"default":414}
        print(f"Verified {count} {name} roots and {count*16} native cases",flush=True)
    assert len(out)==269 and sum(r["native_cases"] for r in out.values())==4304
    return out
