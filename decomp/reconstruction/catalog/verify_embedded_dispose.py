"""Re-derive all considered embedded disposal roots from the pinned catalog,
exact ELF symbol extents, primary relocations, and inherited RTTI.
Replay both biases and compare full fixture/evidence and compiled verdict."""
import csv,hashlib,io,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import embedded_dispose as ed
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,baseline,prior_seen):
    summary=json.loads(pinned(baseline/"catalog-summary.json","6c63e72e53e88c4a8682487b7c58530d14acd0bc38cf6072f464cf78873b2efb"))
    assert summary["elf_sha256"]==ed.lift.SHA and summary["unique_modeled_dynamic_starts"]==23686
    source=pinned(baseline/"native-functions.tsv","56acd68939cb384832e6f57f4691d3f0ec66f69d4eb010be266591ae5218f831")
    native={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(source.decode()),delimiter="\t")}
    assert len(native)==summary["native_text_entries"]
    report=json.loads(pinned(batch/"coverage.json","38f0e997e054fc99a745220a682d13f890fa1bfe9100077ea44cb3bf9497cc48"))
    assert report["elf_sha256"]==ed.lift.SHA and report["source_catalog_artifact"]==ed.CATALOG
    assert report["considered"]==203 and report["structurally_eligible"]==report["lifted"]==144
    assert report["native_rejections"]==0 and report["native_cases_passed"]==288 and report["semantic_coverage_credit"]==0
    assert report["closure_functions"]==145 and report["classification"]=="conditional_embedded_primary_dispose_register_only"
    assert pinned(batch/"native-cpp-result.txt","9935a90cbda8c5b2e5b021d567ac40a72b7e6cc63925fa0d71a9d5068750a27a").decode().strip()=="288 direct native/compiled C++ fixture cases passed"
    image=ed.Image(data);assert not image.textrel
    available,candidates,rejected,stats=ed.derive(image,text,symbols,native)
    assert stats==report["table_report"] and len(candidates)==144 and len(rejected)==59
    assert json.loads(json.dumps(rejected))==json.loads(pinned(batch/"structural-rejections.json","6c2be7410e768153c260afe68f7dccfbb30f5295dc5e8f84a6e638d9d1d3e000"))
    assert report["structural_rejections"]=={"no_exact_target_extent":19,"no_exact_short_extent":14,"target_not_register_only_return":26}
    accepted,failed,evidence,fixtures=ed.run_cases(available,candidates)
    assert len(accepted)==144 and not failed and not json.loads(pinned(batch/"native-rejections.json","37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570"))
    rows={va:available[va] for va in accepted}
    assert not set(rows)&prior_seen and len(available)==145
    assert all(r["embedded_receiver"]["target_owner"]=="AvROState" and r["targets"]==[0x1038564] and r["size"]==12 for r in rows.values())
    assert available[0x1038564]["words"]==["d65f03c0"]
    assert json.loads(json.dumps(list(rows.values())))==json.loads(pinned(batch/"manifest.json","6365bb76df04f96b47c16040fe31155dd676305078310c9d8ef471cd06fb02d8"))
    assert json.loads(json.dumps([available[v] for v in sorted(available)]))==json.loads(pinned(batch/"closure-manifest.json","b3b7c16ee580805a35463f9509d8b805125ee384cef68e45ec1fee5feb14b014"))
    assert json.loads(pinned(batch/"native-oracle-functions.json","97ca80cbf828bcdd0ced6833883bc0f711f47f272988e6d83d181af4587bf10c"))==[dict(va=v,native_cases_passed=2) for v in accepted]
    assert json.loads(json.dumps(evidence))==json.loads(pinned(batch/"embedded-dispose-evidence.json","d4aa300beb5ccebaa7a3977f187f96ed15076a69aeff9ded875c5f6829138776"))
    out=io.StringIO();out.write("gt403-call-immutable-fixtures-v1\n")
    for va,seed,case in fixtures:ed.calls.write_fixture(out,va,seed,case)
    out.write("end 120 0\n")
    assert out.getvalue().encode()==pinned(batch/"call-fixtures.txt","590763cc71c2dd1863072d11f66080113e5d7c88b6b54734313fe2d4c074d873")
    reads={v:0 for v in accepted}
    for e in evidence:
        assert len(e["reads"])==16 and not e["writes"] and len(e["trace"])==4
        reads[e["va"]]+=len(e["reads"])
    return dict(roots=rows,closure=set(available),read_counts=reads,cases={v:2 for v in accepted},
                considered=set(accepted)|{r["va"] for r in rejected},rejected={r["va"] for r in rejected})
