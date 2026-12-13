"""Consolidate previously verified recursive copies and rotated hand wrappers.

Historical derivations use catalog 175; catalog 176 is the independently
verified disjointness baseline. Preserve the existing fixtures and bounded
synthetic boundary contracts. No new reconstruction or coverage by alias.
"""
import csv
import hashlib
import io
import json
import struct
from verify_game_clock_state import pinned
import job_destructor_forwarding as jd
import tree_copy_bulk as cp
import tree_clone_bulk as tr
import vector_range_erase as vr
import avatar_hand_rotation as hand

PINS = (
    ("tree-copy-bulk", 25, 16,
     "51e55fabd63fd7faf01787731d7ea7d9e1a4d50e6ccc58d92ed7587479b53410",
     "a0d4e1682c7948e369dd04e9877ef0e40ce096f12c93738bea665cb8278bf03e",
     "cf3de5437c554ed5ef171a30d4dbf1214a2ca97a5fdfa79c5287b1e7cec3b71a"),
    ("avatar-hand-rotation", 2, 32,
     "87c99c1d2376a4a8eca551820bd0eee67425e4ecb1b91e56f605921d2176b9e2",
     "697085430a00b3647a13f2dae1a2decf49db61198ac559a44d50848cbaab3247",
     "061debbc0e33e3763282a6fa46f119872e5e8849ff2c7fa1f7a9ebefd4c15719"),
)


def canonical(value):
    return json.loads(json.dumps(value))


def baseline176(path):
    summary = json.loads(pinned(path / "catalog-summary.json",
        "5fc7fc9aef02e874307b0aa2dca5e1f616f326985ba59d27275695c5346902d6"))
    assert summary["elf_sha256"] == jd.lift.SHA
    assert summary["defined_dynamic_starts"] == 48120
    assert summary["unique_modeled_dynamic_starts"] == 29010
    raw = pinned(path / "native-functions.tsv",
        "ebfab05021c445dd918c2b0140e1cc382915c9352f10cda0f6dd7408aa7db69e")
    rows = {int(r["elf_va"], 16): r for r in csv.DictReader(io.StringIO(raw.decode()), delimiter="\t")}
    assert sum(r["defined_symbol"] == "1" for r in rows.values()) == 48120
    return rows


def verify(data, text, symbols, inputs, rank, names, base, machine_rows, existing):
    assert hashlib.sha256(data).hexdigest() == jd.lift.SHA
    historical = jd.latest(inputs / "post-tree-tracked-baseline")
    current = baseline176(inputs / "post-176-baseline")
    old = vr.latest(inputs / "post-bulk-scale-baseline")
    create = json.loads(pinned(inputs / "tree-create-bulk/tree-create-bulk-evidence.json", tr.CREATE_SHA))
    clone = json.loads(pinned(inputs / "tree-clone-bulk/tree-clone-bulk-evidence.json", cp.CLONE_SHA))
    tracked = json.loads(pinned(inputs / "tracked-job-avatar-inspection/tracked-job-avatar-inspection.json", hand.INS_SHA))
    out = {}
    for folder, count, cases, eh, fh, vh in PINS:
        path = inputs / folder
        report = json.loads(pinned(path / (folder + "-evidence.json"), eh))
        fixture_text = pinned(path / (folder + "-fixtures.txt"), fh).decode()
        assert pinned(path / "compiled-native-result.txt", vh).decode().strip() == f"models={count} comparisons={count*cases}"
        assert report["elf_sha256"] == jd.lift.SHA
        assert report["source_catalog_artifact"] == jd.CATALOG
        assert report["coverage_credit"] == 0 and report["native_cases"] == count * cases
        assert not report["rejected"] and not report["structural_rejections"]
        is_tree = folder == "tree-copy-bulk"
        if is_tree:
            assert report["inspection_artifact"] == cp.tc.af.INSPECTION
            assert report["create_artifact"] == 16668967391 and report["clone_artifact"] == 16673817027
            desc, rows, raw, excluded = cp.derive(data, rank, historical, create, old, clone)
            assert not excluded
        else:
            assert report["tracked_artifact"] == 16671392390
            desc, rows, raw, literals = hand.derive(data, historical, tracked)
            assert report["dependency"] == dict(va=hand.HAND,
                body_sha256=hashlib.sha256(raw[hand.HAND]).hexdigest(), words=hand.words(raw[hand.HAND]))
            assert current[hand.HAND]["semantic_model"] == "GameStorageModel::CalulateHandPosUnrotated"
            assert hand.HAND not in desc
        models = {m["va"]: m for m in report["models"]}
        assert len(models) == len(report["models"]) == len(desc) == count
        assert set(models) == set(desc)
        lines = ["gt403-" + folder + "-v1"]
        for va, d in sorted(desc.items()):
            a = va + base
            assert va in symbols and va in historical and va in current
            for source in (historical, current):
                assert source[va]["defined_symbol"] == "1"
                assert not source[va]["machine_lift"] and not source[va]["semantic_model"]
            assert a not in machine_rows and a not in existing and a not in out
            m = models[va]
            assert m["name"] == rows[va]["name"] == names[a]
            assert m["size"] == len(raw[va])
            assert m["body_sha256"] == hashlib.sha256(raw[va]).hexdigest()
            assert m["words"] == [f"{v:08x}" for v, in struct.iter_unpack("<I", raw[va])]
            assert canonical(d) == m["descriptor"] and m["native_cases"] == cases
            assert len(m["case_evidence"]) == cases
            for seed in range(cases):
                vals, e = cp.fixture(va, d, seed, raw) if is_tree else hand.fixture(va, d, seed, raw, literals)
                assert canonical(e) == m["case_evidence"][seed], (folder, hex(va), seed)
                lines.append(" ".join(f"{v:x}" for v in vals))
            if is_tree:
                model = "TreeCopyBulkModel::Copy"
                objects = ["initialized_acyclic_nonempty_tree_1_to_7_nodes",
                           "original_recursive_copy_clone_create_right_first",
                           "successful_bounded_allocation",
                           "no_actual_ownership_key_comparison_or_unwind"]
                callbacks = ["synthetic_defined_allocate:" + hex(d["allocation"]["rec"]["target_va"])]
                if d["copy"]:
                    objects.append("synthetic_nontrivial_copy_snapshot")
                    callbacks.append("synthetic_defined_copy:" + hex(d["copy"]["rec"]["target_va"]))
                else:
                    objects.append("original_trivial_copy")
            else:
                model = "AvatarHandRotationModel::" + ("WithOffset" if d["kind"] == 0 else "Default")
                objects = ["finite_binary32_geometry", "exact_immutable_float_literals",
                           "initialized_disjoint_receiver_scale_and_x8_result",
                           "two_explicitly_initialized_dead_stack_spill_halves",
                           "host_math_synthetic_trigonometric_returns_not_android_libm"]
                callbacks = ["synthetic_import:cosf", "synthetic_import:sinf"]
            assert m["model"] == model
            out[a] = dict(model=model, native_cases=cases, game_state_local_closure=True,
                          conditional_global=False, conditional_objects=sorted(objects),
                          game_state_immutable=not is_tree, guarded_fp_semantic=not is_tree,
                          fp_domain="" if is_tree else "finite binary32; default FPCR; synthetic host cosf/sinf; guarded normal path",
                          callbacks=sorted(set(callbacks)), **{"conditional_" + folder.replace("-", "_"): True})
        assert fixture_text == "\n".join(lines) + "\n", folder
    assert len(out) == 27 and sum(r["native_cases"] for r in out.values()) == 464
    return out
