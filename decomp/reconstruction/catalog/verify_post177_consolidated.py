"""Re-derive and replay the seven bounded catalog-177 follow-up batches.

Only exact, pinned successful native/compiled comparisons receive credit.
Every root must be a previously unmodeled, distinct defined dynamic start.
"""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import vector_byte_fill as vf
import vector_byte_range as vr
import vector_byte_lifecycle as vl
import string_buffer_adapters as sb
import inline_tree_copy as it
import profile_string_range as ps
import avatar_world_angle as wa

PINS = (
    (vf, "vector-byte-fill", 2, 16, "byte-vector fill",
     "82fc6d90bdfbc4f15074ab8557dc8c4035573ef1fa64045afc26da7e2fdb5513",
     "15874c5b972f5db21149baea26e24fb52c32a73d16bd2f1a2a6a6b8823ba41ac",
     "c2efa25a312f072b0796b1f4b4e77147f56a32f9b790237509eb84c03ef8bf6e",
     "va seed count value initial_object initial_payload final_object final_payload"),
    (vr, "vector-byte-range", 3, 16, "byte-vector range",
     "d7d3ed58cc6b6a46d25bc51afa9d13fec7e157566ae74d66f7c0911e0320de76",
     "b18685f061bc169b5699f7a766ac3fcabc07470bf8ea67a078207104e590d0f4",
     "df4c98eb023db7d9c235a9aa87cdc6d71bec3f608bd0bcdfb5ae0b8b2a8c2dec",
     "va seed count source_offset destination initial_object source initial_payload final_object final_payload"),
    (vl, "vector-byte-lifecycle", 7, 16, "byte-vector lifecycle",
     "0b8ce97f28f3e95ac84207fb6ea81ac1c5cdbf028282b3cea700b4bdc4e99ba5",
     "fad2b92d19c7943a3a6b68d19731b85e3519e5de1bc0382fa84cc9bd09a16697",
     "a3f45f62730458c1562e0fe8bfa533c4b73a0d20a7f8b1f2a28ee25edf63f0a1",
     "va seed kind count value allocation result initial_object initial_payload final_object final_payload"),
    (sb, "string-buffer-adapters", 8, 16, "character-buffer",
     "3a3f12f07ed37a7c113fa826b1a730ca09ea70e6e0079b0878198edaf480dac9",
     "5e0ce2cd0f8930c7a5e599272f87d360a3dd2cef72393ba1a2383fa264916fa3",
     "c0a5df572d016d2ebed3497f02582b2f4e0061e1b7c97a7abe024869c37a1c19",
     "va seed kind width count value source destination result initial final"),
    (it, "inline-tree-copy", 14, 16, "inline tree-copy",
     "5ef4113af78393145512db99a7bcfb53b09e403cbf0c10152b93bf73cb226caa",
     "1b82b1950d67e00ce9efc676c6403570c9d095421335b6c3dd3e28edab4ac67b",
     "a7b5d17186ec77f7e3511e54cee446a85d40c6b0b236d1e0411a0b564ef40cfe", None),
    (ps, "profile-string-range", 2, 16, "conditional String range",
     "acc4a91c7b8888e60bd0a49f3c515b3de48dcc44382f9589b9cd5b84aeb0e33d",
     "8383b8e3cc8f6f904031cf2c016222ef18f0b85bd746aeb06f8743f22283a7f5",
     "fb1d88c2a0e6c4767923cdfeb053b9569d8d0442830826cdc55899bf1063ee3b",
     "va seed kind count source_address destination result initial_object source initial_payload outcomes final_object final_payload"),
    (wa, "avatar-world-angle", 1, 32, "avatar world-angle",
     "b53f8531045fa576934d12b06f861bc403e5e8ce735ae2b10859fc0f086d762f",
     "18c899b9c02f19e4b0e550ddf0e14c227442122ea4c36283903cb92e7dea0ac1",
     "9ba2b7b5a2e612bd408fcb0038398ace2d7102d158a7a610d6078019a3fab914", None),
)

def canonical(value):
    return json.loads(json.dumps(value))

def metadata(mod, d):
    callbacks = ["synthetic_import:" + b["symbol"] for b in d["bindings"] if b["kind"] == "import_plt"]
    objects = ["bounded_initialized_disjoint_fixture", "exact_original_control_flow_and_memory_effects"]
    if mod is vf:
        model = "ByteVectorFill::apply"
        objects += ["initialized_byte_storage", "bounded_fill_no_real_heap"]
    elif mod is vr:
        model = "ByteVectorRange::apply"
        callbacks += ["synthetic_defined_allocate:" + hex(d["allocation"]["binding"]["target_va"])]
        objects += ["bounded_byte_range", "synthetic_allocation_no_real_heap"]
    elif mod is vl:
        model = "ByteVectorLifecycle::apply"
        callbacks += ["synthetic_defined_boundary:" + hex(b["binding"]["target_va"]) for b in d["boundaries"]]
        objects += ["bounded_byte_vector_lifecycle", "synthetic_allocator_no_real_heap_or_lifetime"]
    elif mod is sb:
        model = "StringBufferAdapters::apply"
        objects += ["narrow_or_wide_character_buffers", "bounded_copy_move_fill", "no_string_lifetime"]
    elif mod is it:
        model = "InlineTreeCopyModel::Copy"
        callbacks += ["synthetic_defined_allocate:" + hex(d["allocation"]["va"])]
        objects += ["initialized_acyclic_nonempty_tree", "right_first_recursive_copy", "inline_payload_only_no_ownership_or_unwind"]
    elif mod is ps:
        model = "ProfileStringRange::apply"
        callbacks += ["synthetic_defined_boundary:" + hex(b["binding"]["target_va"]) for b in d["boundaries"]]
        objects += ["bounded_profile_iterator_range", "synthetic_string_construction_snapshots_not_real_conversion", "no_real_heap_or_lifetime"]
    else:
        assert mod is wa
        model = "AvatarWorldAngle::apply"
        objects += ["finite_nonzero_matrix_column", "exact_immutable_float_literals", "initialized_tls_guard", "synthetic_host_atan2f_not_android_libm"]
    return dict(model=model, game_state_local_closure=True, conditional_global=False,
                conditional_objects=sorted(objects), callbacks=sorted(set(callbacks)),
                game_state_immutable=mod is wa, guarded_fp_semantic=mod is wa,
                fp_domain="finite binary32; default FPCR; synthetic host atan2f; guarded normal path" if mod is wa else "")

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==vf.lift.SHA
    baseline=inputs/"post-177-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",vf.SUMMARY_SHA))
    assert summary["elf_sha256"]==vf.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29037
    raw=pinned(baseline/"native-functions.tsv",vf.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29037
    inspection=json.loads(pinned(inputs/"avatar-hand-rotation/next-inspection/tree-vector-copy-inspection.json",
        "c2436d1ad47691eda481a25489ca72ffc3832bd2ac1bf249d1915615d3c90fad"))
    out={};fill=None
    for mod,folder,count,cases,label,eh,fh,vh,fields in PINS:
        path=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(path/(stem+"_evidence.json"),eh))
        fixture=pinned(path/(stem+"_fixtures.txt"),fh).decode()
        verdict=pinned(path/"compiled-native-result.txt",vh).decode().strip()
        assert verdict==f"{count*cases} native/compiled {label} comparisons passed"
        assert report["elf_sha256"]==vf.lift.SHA and report["source_catalog_artifact"]==16679685859
        assert report["coverage_credit_pending_compiled_comparison"] is True
        if mod is wa:
            tracked=json.loads(pinned(inputs/"tracked-job-avatar-inspection/tracked-job-avatar-inspection.json",wa.TRACKED_SHA))
            game=json.loads(pinned(inputs/"game-render-state-inspection/game-render-state-inspection.json",wa.GAME_SHA))
            assert report["tracked_artifact"]==16671392390 and report["game_artifact"]==16660023881
            d=mod.derive(data,rows,tracked,game);desc={d["root"]:d}
        else:
            assert report["inspection_artifact"]==16674759104
            if mod is vl:
                assert fill is not None and report["fill_artifact"]==16680520092
                desc=mod.derive(data,inspection,rows,fill)
            else:
                desc=mod.derive(data,inspection,rows)
            if mod is vf:fill=report
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*cases
        lines=["gt403-inline-tree-copy-v1"] if mod is it else []
        k=0
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in rows and rows[va]["defined_symbol"]=="1"
            assert not rows[va]["machine_lift"] and not rows[va]["semantic_model"]
            assert names[a]==rows[va]["name"]
            assert a not in machine_rows and a not in existing and a not in out
            assert canonical(d)==models[va],(folder,hex(va),"descriptor")
            for seed in range(cases):
                e=mod.replay(d,seed)
                assert e["va"]==va and e["seed"]==seed
                assert canonical(e)==report["cases"][k],(folder,hex(va),seed)
                k+=1
                lines.append(" ".join(str(e[f]) for f in fields.split()) if fields else
                             " ".join(f"{v:x}" for v in e["inputs"]+e["result"]))
            out[a]=dict(metadata(mod,d),native_cases=cases,**{"conditional_"+stem:True})
        assert fixture=="\n".join(lines)+"\n",folder
    assert len(out)==37 and sum(r["native_cases"] for r in out.values())==608
    return out
