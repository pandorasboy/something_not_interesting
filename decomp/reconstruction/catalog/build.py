#!/usr/bin/env python3
"""Build a whole-native-function evidence catalog and a bounded next source batch.

Direct edges are decoded from baseline Ghidra-assigned instruction ranges,
using the original hash-verified ELF. They are candidate references, not a
complete or proven call graph. Indirect calls, missing ranges, and data decoded
as instructions can affect the graph. Original artifacts are read-only.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import pathlib
import re
import struct
import subprocess
import tarfile
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"calls"))
from lift import SHA,read_elf
import lift_calls as call_lifter

BASE="16220482986"
IMAGE_BASE=0x100000
WANTED=("function-index.tsv","function-ranges.tsv","boundary-audit.tsv",
        "range-recovery/attempts.tsv","functions/manifest.txt","section-coverage.json")
NEXT=(0xd699e4,0x9ee918,0x9ef7cc)

def tsv(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8")),delimiter="\t"))

def disk_tsv(path):
    return tsv(path.read_bytes())

def write_tsv(path,fields,rows):
    with path.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="raise")
        w.writeheader()
        w.writerows(rows)

def verify_integer_normalize_copy(directory, data, boundaries, native, machine_rows, semantic_rows):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "semantic"))
    import vector_integer_normalize_copy as replay

    _, binding = replay.code_and_binding(data)
    report = json.loads((directory / "integer-normalize-copy-evidence.json").read_text())
    assert (report["elf_sha256"], report["catalog_run"], report["catalog_artifact"]) == (
        SHA, 48595108415, 16429247575)
    assert report["domain"] == replay.FP_DOMAIN and report["sqrt_fallback"] == binding
    assert report["native_cases"] == 192
    assert (directory / "compiled-native-result.txt").read_text().strip() == (
        "192 native/compiled integer normalize-copy cases passed")
    fixtures = (directory / "integer-normalize-copy-fixtures.tsv").read_bytes()
    assert hashlib.sha256(fixtures).hexdigest() == report["fixture_sha256"] == (
        "849531c31a06f7d894d9bbeb95ce8f8178873673e3ecae4a08e59a51f0cba12a")
    fixture_rows = tsv(fixtures)
    assert len(fixture_rows) == 192 and tuple(fixture_rows[0]) == replay.FIXTURE_HEADER
    evidence = {int(row["elf_va"], 16): row for row in report["methods"]}
    assert len(report["methods"]) == len(evidence) == 6 and evidence.keys() == replay.METHODS.keys()
    verified = {}
    for va, method in replay.METHODS.items():
        a = va + IMAGE_BASE
        assert native[a]["defined_symbol"] == "1" and a not in machine_rows
        assert int(boundaries[a]["max_alias_size"]) == method.size
        assert semantic_rows[a]["model"] == "VectorIntegerNormalizeCopyModel::normalize"
        assert evidence[va] == dict(
            elf_va=f"{va:08x}", symbol=method.symbol, kind=method.code, extent_bytes=method.size,
            body_sha256=method.digest, result="x8_memory" if method.indirect else "x0_packed", native_cases=32)
        cases = [row for row in fixture_rows if int(row["elf_va"], 16) == va]
        assert len(cases) == 32 and {
            (int(row["x"]), int(row["y"]), int(row["seed"])) for row in cases
        } == {(x, y, seed) for x, y in replay.COMMON + replay.BOUNDARIES[method.code] for seed in (0, 1)}
        assert all(row["kind"] == method.code and int(row["initial_fpsr"]) == 16 * int(row["seed"])
                   and int(row["fpsr"]) in (int(row["initial_fpsr"]), 16) for row in cases)
        verified[a] = dict(native_cases=len(cases), fp_domain=replay.FP_DOMAIN)
    return verified


def verify_tile_queries(directory, data, text, boundaries, native, semantic_rows):
    counts = {
        0xb78358: ("did_effect_just_end", 108),
        0xb783a4: ("did_background_effect_just_end", 108),
        0xb709f0: ("health_percent", 512),
        0xb782fc: ("is_collidable_horiz", 144),
    }
    report = json.loads((directory / "tile-query-evidence.json").read_text())
    assert report["elf_sha256"] == SHA and report["conditional_callbacks"] is True
    assert (directory / "compiled-native-result.txt").read_text().strip() == (
        "872 direct native/compiled C++ tile query cases passed"
    )
    evidence = {int(r["elf_va"], 16): r for r in report["models"]}
    assert len(report["models"]) == len(evidence) == 4 and evidence.keys() == counts.keys()
    fixtures = (directory / "tile-query-fixtures.tsv").read_bytes()
    assert hashlib.sha256(fixtures).hexdigest() == (
        "8a4be235889d81b8ff8545389e275acf8f232b4592909763ed5896f344a8ecd4"
    )
    fixture_rows = tsv(fixtures)
    assert len(fixture_rows) == sum(n for _, n in counts.values())
    assert {
        (int(r["elf_va"], 16), r["operation"], int(r["case"])) for r in fixture_rows
    } == {
        (va, operation, i) for va, (operation, count) in counts.items() for i in range(count)
    }

    stubs, _ = call_lifter.resolved_plt(data)
    result = {}
    for va, (operation, count) in counts.items():
        a = va + IMAGE_BASE
        r = evidence[va]
        size = r["extent_bytes"]
        assert a in boundaries and native[a]["defined_symbol"] == "1"
        assert int(boundaries[a]["max_alias_size"]) == size and r["native_cases"] == count
        assert r["semantic_model"] == semantic_rows[a]["model"] == f"TileQueryModel::{operation}"
        assert text[3] <= va < va + size <= text[3] + text[5]
        offset = text[4] + va - text[3]
        body = data[offset:offset + size]
        assert hashlib.sha256(body).hexdigest() == r["exact_words_sha256"]
        direct_targets = set()
        for i, (word,) in enumerate(struct.iter_unpack("<I", body)):
            if word & 0xfc000000 in (0x14000000, 0x94000000):
                dst = va + 4 * (i + call_lifter.lift.sign_value(word & 0x3ffffff, 26))
                if not va <= dst < va + size:
                    direct_targets.add(dst)
        callbacks = r["callback_boundaries"]
        assert len(callbacks) == len(direct_targets)
        assert {stub for stub, _, _ in callbacks} == direct_targets
        for stub, target, symbol in callbacks:
            assert stubs[stub]["targets"] == [target]
            assert stubs[stub]["aliases"] == [symbol + "@plt"]
        fp_domain = {
            "health_percent": "FPCR=0, positive u8 capacity, binary32 divide and subtract, cumulative IXC",
            "is_collidable_horiz": "FPCR=0, finite normal or signed zero direction",
        }.get(operation, "unsigned 32-bit tick comparison")
        result[a] = dict(native_cases=str(count), callbacks=[symbol for _, _, symbol in callbacks],
                         fp_domain=fp_domain)
    return result


def verify_clothing_queries(directory, verified_closure, semantic_rows):
    roots = {0x1093b6c, 0x10a5648, 0x10a9978, 0x10ac674, 0x11f5f0c, 0x11fe098}
    neon = 0x110cdd8
    counts = {a: ("growformer_offset", 216) for a in roots}
    counts[neon] = ("allow_neon_wings", 6)
    report = json.loads((directory / "clothing-query-evidence.json").read_text())
    assert report["elf_sha256"] == SHA and report["source_machine_artifact"] == 16410486587
    assert (directory / "compiled-native-result.txt").read_text().strip() == (
        "1302 direct native/compiled C++ clothing query cases passed"
    )
    evidence = {int(r["elf_va"], 16): r for r in report["models"]}
    assert len(report["models"]) == len(evidence) == 7 and evidence.keys() == counts.keys()
    fixtures = (directory / "clothing-query-fixtures.tsv").read_bytes()
    assert hashlib.sha256(fixtures).hexdigest() == (
        "53d912e25e8eb62afcb1d5648e8a051c21d2a47217ef65e5b05ab8cd603bd22f"
    )
    rows = tsv(fixtures)
    assert len(rows) == sum(n for _, n in counts.values())
    assert {
        (int(r["elf_va"], 16), r["operation"], int(r["case"])) for r in rows
    } == {
        (va, operation, i) for va, (operation, count) in counts.items() for i in range(count)
    }
    result = {}
    for va, (operation, count) in counts.items():
        r = evidence[va]
        a = va + IMAGE_BASE
        assert r["semantic_model"] == semantic_rows[a]["model"] == f"ClothingQueryModel::{operation}"
        assert r["native_cases"] == count
        addresses = call_lifter.closure(va, verified_closure)
        by_address = {item["va"]: item for item in r["closure"]}
        assert len(r["closure"]) == len(by_address) and set(addresses) == by_address.keys()
        for address, item in by_address.items():
            manifest = verified_closure[address]
            assert item["extent_bytes"] == manifest["size"]
            raw = b"".join(int(word, 16).to_bytes(4, "little") for word in manifest["words"])
            assert item["exact_words_sha256"] == hashlib.sha256(raw).hexdigest()
        result[a] = dict(native_cases=str(count))
    return result


def baseline_metadata(path):
    data={}
    with tarfile.open(path,"r|gz") as t:
        for member in t:
            name=member.name.removeprefix("./")
            if member.isfile() and name in WANTED:
                data[name]=t.extractfile(member).read()
            if len(data)==len(WANTED):
                break
    if set(data)!=set(WANTED):
        raise ValueError(f"baseline metadata missing: {set(WANTED)-set(data)}")
    assert data["functions/manifest.txt"].decode()==f"sha256={SHA}\nghidra=12.1.4\nimageBase=00100000\n"
    return data

def branch_target(word,pc):
    key=word&0xfc000000
    if key not in (0x94000000,0x14000000):
        return None
    imm=word&0x03ffffff
    if imm&0x02000000:
        imm-=0x04000000
    return ("BL" if key==0x94000000 else "B",pc+4*imm)

def scope(name):
    if name.startswith("FUN_"):
        return "(unnamed)"
    if "::" not in name:
        return "(global)"
    return name.split("::",1)[0].split("<",1)[0].strip() or "(unknown)"

def components(graph):
    # Iterative Kosaraju: no Python recursion limit on large C++ graphs.
    rev={v:set() for v in graph}
    for v,targets in graph.items():
        for w in targets:
            rev[w].add(v)
    seen=set()
    order=[]
    for root in sorted(graph):
        if root in seen:
            continue
        seen.add(root)
        stack=[(root,iter(sorted(graph[root])))]
        while stack:
            v,it=stack[-1]
            w=next(it,None)
            if w is None:
                order.append(v); stack.pop()
            elif w not in seen:
                seen.add(w);stack.append((w,iter(sorted(graph[w]))))
    ids={}
    groups=[]
    for root in reversed(order):
        if root in ids:
            continue
        cid=len(groups)
        group=[]
        stack=[root]
        ids[root]=cid
        while stack:
            v=stack.pop();group.append(v)
            for w in rev[v]:
                if w not in ids:
                    ids[w]=cid;stack.append(w)
        groups.append(group)
    dependencies=[set() for _ in groups]
    incoming=[set() for _ in groups]
    for v,targets in graph.items():
        a=ids[v]
        for w in targets:
            b=ids[w]
            if a!=b:
                dependencies[a].add(b)
                incoming[b].add(a)
    remaining=[len(d) for d in dependencies]
    depth=[0]*len(groups)
    q=collections.deque(i for i,n in enumerate(remaining) if not n)
    processed=0
    while q:
        b=q.popleft();processed+=1
        for a in incoming[b]:
            depth[a]=max(depth[a],depth[b]+1)
            remaining[a]-=1
            if remaining[a]==0:
                q.append(a)
    assert processed==len(groups)
    return ids,groups,depth,rev

def verify_indirect(data,indirect,text,native,image_base):
    report=json.loads((indirect/"coverage.json").read_text())
    assert report["elf_sha256"]==SHA
    roots=json.loads((indirect/"manifest.json").read_text())
    closure_records=json.loads((indirect/"closure-manifest.json").read_text())
    closure={row["va"]:row for row in closure_records}
    assert len(roots)==report["lifted"]
    assert len(closure)==len(closure_records)==report["closure_functions"]
    assert len(closure)==len(roots)+sum(row["kind"]=="plt" for row in closure_records if row["va"] not in {x["va"] for x in roots})+sum(row["va"] not in {x["va"] for x in roots} and row["kind"]!="plt" for row in closure_records)
    oracle_records=json.loads((indirect/"native-oracle-functions.json").read_text())
    assert len(oracle_records)==len(roots)
    assert {row["va"]:row["native_cases_passed"] for row in oracle_records}=={row["va"]:2 for row in roots}
    assert report["native_cases_passed"]==2*len(roots)
    assert report.get("compiled_cpp_replay_status")=="passed"
    assert report.get("compiled_cpp_cases_passed")==2*len(roots)
    assert (indirect/"native-cpp-result.txt").read_text().strip()==f"{2*len(roots)} direct native/compiled C++ fixture cases passed"
    fde_report=json.loads((indirect/"fde-direct-target-report.json").read_text())
    plt_report=json.loads((indirect/"plt-symbol-fde-report.json").read_text())
    fde_verified={row["va"]:row for row in fde_report["records"] if row.get("status")=="native_verified"}
    plt_verified={row["va"]:row for row in plt_report["records"] if row.get("status")=="native_verified"}
    stubs,_=call_lifter.resolved_plt(data)
    root_addresses={row["va"] for row in roots}
    assert all(row["va"] in closure and closure[row["va"]]==row for row in roots)
    for row in closure_records:
        va=row["va"]
        assert all(target in closure for target in row["targets"])
        if row["kind"]=="plt":
            stub=stubs.get(va)
            assert stub is not None
            for key in ("size","words","targets","got_slot","relocation_symbol_index"):
                assert row[key]==stub[key],(va,key)
            # JSON manifests serialize operation tuples as arrays.
            assert row["ops"]==json.loads(json.dumps(stub["ops"])),(va,"ops")
            continue
        assert row["kind"] in ("text","eh_frame","indirect")
        assert va+image_base in native
        assert row["size"]>0 and row["size"]%4==0
        assert text[3]<=va and va+row["size"]<=text[3]+text[5]
        offset=text[4]+va-text[3]
        words=b"".join(int(word,16).to_bytes(4,"little") for word in row["words"])
        assert len(words)==row["size"] and data[offset:offset+row["size"]]==words
    for row in roots:
        if row["kind"]=="eh_frame":
            evidence=fde_verified.get(row["va"])
            assert evidence is not None and evidence["size"]==row["size"]
            assert evidence["words"]==row["words"]
        elif row["kind"]=="text" and row["va"] in plt_verified:
            evidence=plt_verified[row["va"]]
            words=b"".join(int(word,16).to_bytes(4,"little") for word in row["words"])
            assert evidence["size"]==row["size"] and evidence["words_sha256"]==hashlib.sha256(words).hexdigest()
    assert report.get("lifted_fde_dependencies",0)==sum(row["kind"]=="eh_frame" for row in roots)
    assert report.get("lifted_plt_dependencies",0)==sum(row["kind"]=="text" for row in roots)
    return {row["va"]+image_base:row for row in roots},report

def make_catalog(elf,base,control,leaf,semantic,out,calls=None,elf_data=None,virtual=None,fp_data=None,indirect=None,vector_arithmetic=None,vector_geometry=None,vector_point_conversion=None,vector_integer_geometry=None,vector_integer_distance=None,vector_normalize=None,vector_integer_normalize=None,vector_small_integer_normalize=None,vector_normalize_copy=None,bulk_local_fp=None,bulk_closed=None,bulk_closed_tail=None,bulk_extended=None,bulk_simd=None,bulk_integer_simd=None,bulk_aligned=None,recovered_geometry=None,bulk_global=None,bulk_provenance=None,avatar_tile_fields=None,bulk_fde=None,bulk_objects=None,bulk_virtual=None,display_coordinates=None,bulk_immutable_retry=None,bulk_switch=None,origin_ratio=None,bulk_scheduled_switch=None,scheduled_semantics=None,tile_queries=None,clothing_queries=None,angle_normalize=None,integer_normalize_copy=None,bulk_recovery=None,bulk_recovery_retry=None,bulk_facade_deque=None,bulk_last_facade=None,deque_subtract=None,avatar_pose=None,bulk_range=None,bulk_iterator_range=None,bulk_pose_more=None,bulk_pose_tile=None,bulk_linear_fit=None,tile_coordinate=None,bulk_ui_query=None,bulk_display_object=None,bulk_world_count=None,bulk_remaining_query=None,bulk_hud_object=None,bulk_expanded_graph=None,bulk_reachable_cfg=None,primitive_models=None,leaf_family=None,scalar_contracts=None,image_references=None,relational_queries=None,bulk_recursive=None,forwarding_contracts=None,direct_forwarding=None,framed_delegation=None,bulk_memory=None,ordered_delegation=None,bounded_geometry=None,bounded_bytes=None,transform_matrix=None,transform_normalize=None,matrix_closure=None,game_state=None,clock_state=None,clock_extension=None,bulk_memory_selector_switch=None,clock_family=None,renderer_state=None,renderer_extended=None,bulk_nested_primary=None,game_mutations=None,game_storage=None,game_respawn=None,json_index=None,bulk_renderer_child=None,renderer_family=None,short_geometry=None,short_geometry_retry=None,renderer_wings=None,bulk_concrete_targets=None,renderer_actions=None,renderer_timers=None,drones_captures=None,scrollbar_getters=None,renderer_cached_state=None,short_fp=None,fpsr_effect=None,scarf_cape=None,terminal_break=None,renderer_clock_dependencies=None,renderer_virtual=None,renderer_vectors_final=None,draconic_cached=None,renderer_guards=None,tile_lifecycle=None,renderer_math=None,mechanical_dove=None,world_list_removal=None,entity_list_reorder=None,mystical_state=None,mystical_update=None,particle_lifecycle=None,particle_follow=None,particle_follow_dispatch=None,particle_ownership=None,particle_destruction=None,particle_init=None,particle_v2_state=None,particle_active=None,particle_emission=None,particle_vector=None,particle_constructor=None,particle_vector_copy=None,particle_settings_copy=None,particle_emission_array=None,particle_emission_203=None,particle_vector_growth=None,particle_emitter_growth=None,particle_random_shrink=None,particle_math=None,bulk_embedded_dispose=None,embedded_dispose_baseline=None,random_range_int=None,scalar_state_dispose=None,file_read=None,file_read_inspection=None,simd_state_dispose=None,multi_state_dispose=None,long_dispose_inspection=None,dual_vptr_dispose=None,rift_tree_dispose=None,shared_state_dispose=None,inline_shared_dispose=None,json_cow_dispose=None,thread_base_dispose=None,bulk_shared_families=None,scale_family_inspection=None,avatar_deleting_families=None,boost_functor_managers=None,smartptr_assignment_families=None,allocator_families=None,allocator_closure=None,allocator_fde=None,vector_deallocation_families=None,allocator_growth_consolidated=None,copy_destruction_consolidated=None,element_destruction_consolidated=None,refcounted_destruction_consolidated=None,copy_construction_consolidated=None):
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    text,symbols=read_elf(data)
    meta=baseline_metadata(base)
    index={int(r["ghidra_address"],16):r for r in tsv(meta["function-index.tsv"])}
    native={a:r for a,r in index.items() if r["section"]=="text"}
    assert len(index)==90871 and len(native)==57572
    assert len(symbols)==48120 and sum(r["defined_symbol"]=="1" for r in native.values())==48120
    boundaries={int(r["elf_va"],16)+IMAGE_BASE:r for r in tsv(meta["boundary-audit.tsv"])}
    expanded={int(r["entry"],16):r for r in tsv(meta["range-recovery/attempts.tsv"])}
    control_report=json.loads((control/"coverage.json").read_text())
    assert control_report["baseline_artifact"]==BASE and control_report["attempted"]==710
    control_rows={int(r["entry"],16):r for r in disk_tsv(control/"attempts.tsv")}
    unattempted={int(r["entry"],16) for r in disk_tsv(control/"unattempted.tsv")}
    assert unattempted=={0x0101f898}
    leaf_report=json.loads((leaf/"coverage.json").read_text())
    assert leaf_report["elf_sha256"]==SHA
    leaf_rows={r["va"]+IMAGE_BASE:r for r in json.loads((leaf/"manifest.json").read_text())}
    oracle_records=json.loads((leaf/"native-oracle-functions.json").read_text())
    oracle={r["va"]+IMAGE_BASE:r["native_cases_passed"] for r in oracle_records}
    prefixes={r["va"]+IMAGE_BASE:r.get("native_budget_prefix_cases",0) for r in oracle_records}
    assert len(oracle)==len(oracle_records)
    assert all(0<=oracle[a]<=2 and 0<=prefixes[a]<=2-oracle[a] for a in oracle)
    oracle_report=json.loads((leaf/"native-oracle.json").read_text())
    assert sum(oracle.values())==oracle_report["native_cases_passed"]
    assert sum(prefixes.values())==oracle_report.get("budget_prefix_cases",0)
    assert set(leaf_rows)==set(oracle) and len(leaf_rows)==leaf_report["lifted"]
    assert set(leaf_rows)<=set(native)
    extended_leaf={a:r for a,r in leaf_rows.items() if r["size"]>256}
    if extended_leaf:
        retention=json.loads((leaf/"extent-retention.json").read_text())
        assert retention["elf_sha256"]==SHA
        assert retention["retained"]+retention["new_roots"]==len(leaf_rows)
        assert len(extended_leaf)==leaf_report["roots_over_256_bytes"]
        new_addresses={r["va"]+IMAGE_BASE:(r["size"],r["native_cases"]) for r in retention["new_addresses"]}
        assert len(new_addresses)==retention["new_roots"] and set(new_addresses)<=set(leaf_rows)
        assert new_addresses=={a:(leaf_rows[a]["size"],oracle[a]) for a in new_addresses}
        new_extended={a for a,(size,_) in new_addresses.items() if size>256}
        assert retention["new_extended_roots"]==len(new_extended)
        assert new_extended<=set(extended_leaf)
        distribution=lambda addresses:{str(n):sum(oracle[a]==n for a in addresses) for n in (0,1,2)}
        assert retention["new_roots_by_native_cases"]==distribution(new_addresses)
        assert retention["new_extended_by_native_cases"]==distribution(new_extended)
        assert retention["added_native_cases"]==sum(oracle[a] for a in new_addresses)
        assert retention["added_prefix_cases"]==sum(prefixes[a] for a in new_addresses)
        for a,row in extended_leaf.items():
            va=a-IMAGE_BASE
            assert 256<row["size"]<=1024 and va in symbols
            assert {size for size,_ in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3]
            assert data[off:off+row["size"]]==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    call_rows={}
    call_report={}
    call_local_binding={}
    call_guarded_fp={}
    if calls is not None:
        call_report=json.loads((calls/"coverage.json").read_text())
        assert call_report["elf_sha256"]==SHA
        roots=json.loads((calls/"manifest.json").read_text())
        closure_records=json.loads((calls/"closure-manifest.json").read_text())
        closure={row["va"]:row for row in closure_records}
        assert len(closure)==len(closure_records)==call_report["closure_functions"]
        assert len({row["va"] for row in roots})==len(roots)==call_report["lifted"]
        call_rows={row["va"]+IMAGE_BASE:row for row in roots}
        assert not set(call_rows)&set(leaf_rows)
        assert set(call_rows)<=set(native)
        assert call_report["native_cases_passed"]==2*len(roots)
        assert (calls/"native-cpp-result.txt").read_text().strip()==f"{2*len(roots)} direct native/compiled C++ fixture cases passed"
        call_oracle=json.loads((calls/"native-oracle-functions.json").read_text())
        assert len(call_oracle)==len(roots)
        assert {row["va"]:row["native_cases_passed"] for row in call_oracle}=={row["va"]:2 for row in roots}
        # Verify exact original text words and all dependency edges in the
        # preserved closure. PLT dependencies do not count as text addresses.
        local={}
        guarded_fp={}
        for row in sorted(closure_records,key=lambda r:r["depth"]):
            va=row["va"]
            assert all(t in local and closure[t]["depth"]<row["depth"] for t in row["targets"])
            local[va]=row["kind"]=="plt" or any(local[t] for t in row["targets"])
            guarded_fp[va]=any(op[0].startswith("fp_") for op in row["ops"]) or any(guarded_fp[t] for t in row["targets"])
            assert bool(row.get("contains_fp",False))==guarded_fp[va]
            if row["kind"]=="text":
                assert va in symbols and {size for size,_ in symbols[va]}=={row["size"]}
                off=text[4]+va-text[3]
                assert data[off:off+row["size"]]==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            else:
                assert row["kind"]=="plt" and row["size"]==16 and "got_slot" in row
        for row in roots:
            assert row==closure[row["va"]] and row["kind"]=="text" and (row["targets"] or guarded_fp[row["va"]])
            call_local_binding[row["va"]+IMAGE_BASE]=local[row["va"]]
            call_guarded_fp[row["va"]+IMAGE_BASE]=guarded_fp[row["va"]]
        assert sum(call_guarded_fp.values())==call_report.get("guarded_fp_roots",0)
        assert sum(not row["targets"] for row in roots)==call_report.get("guarded_fp_standalone_roots",0)
    immutable_data={}
    fp_immutable_data={}
    data_report={}
    virtual_rows={}
    virtual_bindings={}
    virtual_fp={}
    virtual_report={}
    if elf_data is not None or virtual is not None or fp_data is not None:
        from extra_evidence import Image,verify_immutable,verify_virtual,verify_fp_immutable
        image=Image(data)
        if elf_data is not None:
            immutable_data,data_report=verify_immutable(data,image,elf_data,leaf_rows,oracle,IMAGE_BASE)
        if fp_data is not None:
            fp_immutable_data=verify_fp_immutable(image,fp_data,call_rows,call_guarded_fp,IMAGE_BASE)
        if virtual is not None:
            virtual_rows,virtual_bindings,virtual_fp,virtual_report=verify_virtual(data,image,virtual,text,symbols,{**leaf_rows,**call_rows},native,IMAGE_BASE)
    indirect_rows={}
    indirect_report={}
    if indirect is not None:
        indirect_rows,indirect_report=verify_indirect(data,indirect,text,native,IMAGE_BASE)
    leaf_addresses=set(leaf_rows)
    machine_rows={**leaf_rows,**call_rows,**virtual_rows}
    for address,row in indirect_rows.items():
        if address in machine_rows:
            existing=machine_rows[address]
            assert existing["words"]==row["words"] and existing["ops"]==row["ops"]
        else:
            machine_rows[address]=row
    bulk_fp_rows={}
    bulk_fp_report={}
    if bulk_local_fp is not None:
        bulk_fp_report=json.loads((bulk_local_fp/"coverage.json").read_text())
        assert bulk_fp_report["elf_sha256"]==SHA
        assert bulk_fp_report["source_catalog_artifact"]==16400432776 and bulk_fp_report["source_plan_artifact"]==16399379065
        assert bulk_fp_report["considered"]==147 and bulk_fp_report["lifted"]==72
        assert bulk_fp_report["native_cases_passed"]==144 and bulk_fp_report["semantic_coverage_credit"]==0
        assert bulk_fp_report["fixture_memory"]=="synthetic qword inputs; not immutable original ELF data"
        assert (bulk_local_fp/"native-cpp-result.txt").read_text().strip()=="144 direct native/compiled C++ fixture cases passed"
        roots=json.loads((bulk_local_fp/"manifest.json").read_text())
        closure=json.loads((bulk_local_fp/"closure-manifest.json").read_text())
        assert roots==closure and len(roots)==bulk_fp_report["closure_functions"]==72
        assert len({row["va"] for row in roots})==72
        bulk_oracle=json.loads((bulk_local_fp/"native-oracle-functions.json").read_text())
        assert len(bulk_oracle)==72 and {row["va"]:row["native_cases_passed"] for row in bulk_oracle}=={row["va"]:2 for row in roots}
        fixtures=(bulk_local_fp/"call-fixtures.txt").read_text().splitlines()
        assert fixtures[0]=="gt403-call-fixtures-v4" and fixtures[-1]=="end 90 0"
        cases=[(int(line.split()[1],16),int(line.split()[2],16)) for line in fixtures[1:-1] if line.startswith("case ")]
        assert len(cases)==144 and set(cases)=={(row["va"],seed) for row in roots for seed in (0,1)}
        rejected=disk_tsv(bulk_local_fp/"rejected-candidates.tsv")
        assert len(rejected)==75 and len({int(row["elf_va"],16) for row in rejected})==75
        assert not {row["va"] for row in roots}&{int(row["elf_va"],16) for row in rejected}
        assert dict(collections.Counter(row["reason"] for row in rejected))==bulk_fp_report["rejection_counts"]
        starts=sorted(symbols)
        for row in roots:
            va=row["va"]; a=va+IMAGE_BASE; size=row["size"]
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==size
            assert va in symbols and {n for n,_ in symbols[va]}=={size}
            assert 4<=size<=256 and size%4==0 and va%4==0
            i=bisect.bisect_right(starts,va)
            assert i==len(starts) or starts[i]>=va+size
            off=text[4]+va-text[3]
            words=[int(w,16) for w in row["words"]]
            assert len(words)*4==size and data[off:off+size]==b"".join(w.to_bytes(4,"little") for w in words)
            decoded,reason=call_lifter.decode_extent(va,words)
            assert reason is None
            ops,targets=decoded
            assert [list(op) for op in ops]==row["ops"] and not targets and not row["targets"]
            assert row["kind"]=="text" and row["depth"]==0 and row["contains_fp"]
            assert any(op[0].startswith("fp_") for op in ops) and not call_lifter.lift.has_pc_relative(ops)
            assert not call_lifter.lift.has_back_edge(ops) and not row["contains_internal_loop"]
            assert row["expanded_instruction_bound"]==len(ops)
            assert row["fixture_memory"]=="synthetic_normal_fp_qwords"
            bulk_fp_rows[a]=row
        machine_rows.update(bulk_fp_rows)
    bulk_closed_rows={}
    bulk_closed_local={}
    bulk_closed_fp={}
    fpsr_effect_rows={};fpsr_effect_cases={}
    if fpsr_effect is not None:
        from verify_fpsr_effect import verify as verify_fpsr_effect
        row=verify_fpsr_effect(data,text,symbols,fpsr_effect)
        a=row["va"]+IMAGE_BASE
        assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
        assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
        fpsr_effect_rows[a]=row;machine_rows[a]=row;fpsr_effect_cases[a]=row["native_cases"]
    terminal_break_rows={};terminal_break_cases={}
    if terminal_break is not None:
        from verify_terminal_break import verify as verify_terminal_break
        for va,row in verify_terminal_break(data,text,symbols,terminal_break).items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            terminal_break_rows[a]=row;machine_rows[a]=row;terminal_break_cases[a]=row["native_cases"]
    bulk_closed_report={"considered":0,"closure_functions":0}
    bulk_closed_seen=set()
    bulk_closed_closure=set()
    bulk_memory_retries=set()
    bulk_extended_considered=0
    bulk_extended_accepted=0
    bulk_simd_considered=0
    bulk_simd_accepted=0
    bulk_integer_simd_accepted=0
    bulk_aligned_accepted=0
    bulk_aligned_considered=0
    bulk_global_rows=set()
    bulk_global_considered=0
    bulk_provenance_considered=0
    bulk_provenance_accepted=0
    verified_provenance_closure={}
    bulk_provenance_readonly={}
    bulk_provenance_read_counts={}
    bulk_fde_rows={}
    bulk_fde_readonly={}
    bulk_fde_read_counts={}
    bulk_fde_considered=0
    bulk_fde_dependencies=set()
    retry_pending=set()
    for batch,offset,considered,accepted,closure_count,profiles in (
            (bulk_closed,0,1000,187,534,{"pointer_fields":187}),
            (bulk_closed_tail,1000,381,168,354,{"pointer_fields":164,"normal_fp":4}),
            (bulk_extended,None,633,272,1319,{"normal_fp":8,"pointer_wide":12,"pointer_fields":12,"pointer_nested":34,"pointer_terminal":206}),
            (bulk_simd,"simd",12,11,11,{"ordinary":3,"normal_fp":8}),
            (bulk_integer_simd,"integer_simd",6,5,5,{"ordinary":5}),
            (bulk_aligned,"aligned",894,449,1271,{"aligned_plain":168,"aligned_fields":209,"aligned_small":43,"aligned_scalar":12,"aligned_ranges":16,"aligned_nested":1}),
            (bulk_global,"global",107,72,115,{"app_zero":69,"app_fields":3}),
            (bulk_provenance,"provenance",378,134,410,{"wide_zero":88,"avatar_inline":41,"aligned_normal":1,"deque_index":2,"aligned_plain":1,"aligned_scalar":1}),
            (bulk_fde,"fde",265,105,1501,{"aligned_plain":59,"aligned_nested":1,"wide_zero":6,"aligned_fields":7,"aligned_terminal":25,"aligned_ranges":7})):
        if batch is None:
            continue
        report=json.loads((batch/"coverage.json").read_text())
        assert report["elf_sha256"]==SHA
        extended=offset is None
        simd=offset=="simd"
        integer_simd=offset=="integer_simd"
        aligned=offset=="aligned"
        global_bound=offset=="global"
        provenance=offset=="provenance"
        fde=offset=="fde"
        extent_limit=8192 if provenance or fde else 4096 if aligned or global_bound else call_lifter.MAX_EXTENT
        depth_limit=32 if provenance or fde else 24 if aligned or global_bound else call_lifter.DEPTH
        budget_limit=8192 if provenance or fde else call_lifter.BUDGET
        if fde:
            assert bulk_provenance is not None and bulk_global is not None
            assert report["source_catalog_artifact"]==16409498703
            assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(8192,32,8192)
            assert report["classification"]=="exact_fde_closure_candidate_until_compiled_full_state_trace_read_write_replay"
            assert report["actual_readonly_roots"]==3 and report["conditional_global_roots"]==0
            assert report["distinct_fde_dependencies"]==35
            graph=report["graph"]
            assert (graph["decoded_fde_bodies"],graph["closed_fde_bodies"],graph["new_closed_dynamic_bodies"],graph["new_closed_plt_bodies"])==(6788,4529,265,253)
            assert graph["fde_extent_report"]["exact_nonexported_extents"]==9340
            assert (batch/"global-binding.json").read_text()==(bulk_global/"global-binding.json").read_text()
            sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"indirect"))
            from lift_indirect import eh_frame_ranges,elf_sections
            all_fdes,fde_stats=eh_frame_ranges(data,elf_sections(data))
            assert fde_stats["decoded_fdes"]==55636
            fde_by_start=collections.defaultdict(list)
            for e in all_fdes:fde_by_start[e["start_va"]].append(e)
            dynamic_extents=[(va,va+max(size,1)) for va,aliases in symbols.items() for size,_ in aliases]
        elif provenance:
            assert bulk_aligned is not None and bulk_global is not None and bulk_simd is not None
            assert report["source_catalog_artifact"]==16408536186
            assert report["source_rejection_artifacts"]==[16407261679,16408370575,16405348828]
            assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(8192,32,8192)
            assert report["eligible_by_category"]==dict(retry=374,expanded=4,fresh=0)
            assert report["considered_by_category"]==dict(retry=374,expanded=4)
            assert report["accepted_by_category"]==dict(retry=132,expanded=2)
            assert report["actual_readonly_roots"]==20 and report["conditional_global_roots"]==3
            assert report["classification"]=="candidate_until_compiled_full_state_trace_read_write_replay"
            assert (batch/"global-binding.json").read_text()==(bulk_global/"global-binding.json").read_text()
            assert getattr(call_lifter.lift,"extra_integer_simd_installed",False)
        elif global_bound:
            assert bulk_aligned is not None and bulk_integer_simd is not None
            assert report["source_catalog_artifact"]==16407547857
            assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(4096,24,2048)
            assert report["classification"]=="conditional_g_pApp_binding_candidate_until_compiled_replay"
            from extra_evidence import Image
            global_image=Image(data)
            binding=json.loads((batch/"global-binding.json").read_text())
            assert binding==dict(slot_va=0x1dfd0e8,target_va=0x1e16ec0,relocation_type=1025,
                symbol_index=36484,symbol="g_pApp",addend=0,encoding="rela",
                helper_vas=[0xb2cfa8,0xb330cc,0xb33c90])
            slot,target=binding["slot_va"],binding["target_va"]
            rels=global_image.reloc_by_offset[slot]
            assert len(rels)==1
            rel=rels[0];symbol=global_image.symbols[rel.symbol]
            assert (rel.kind,rel.symbol,rel.addend,rel.encoding)==(1025,36484,0,"rela")
            assert symbol["name"]=="g_pApp" and symbol["va"]==target and symbol["info"]&15==1 and symbol["size"]>=8
            assert 0<symbol["section"]<len(global_image.sections) and global_image.sections[symbol["section"]][2]&3==3
            assert global_image.segment(target,8) and global_image.segment(target,8)[4]&2
            assert not global_image.overlaps_reloc(target,8)
        elif integer_simd or aligned:
            assert bulk_simd is not None
            sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
            import extra_fp,extra_integer_simd
            extra_fp.install()
            if not getattr(call_lifter.lift,"extra_integer_simd_installed",False):
                extra_integer_simd.self_test()
            extra_integer_simd.install()
            assert report["source_catalog_artifact"]==16405998156
            if integer_simd:
                assert report["new_ops"]==sorted(extra_integer_simd.KINDS)
                assert (batch/"micro-result.txt").read_text().strip()=="168 direct native/compiled C++ fixture cases passed"
            else:
                assert bulk_integer_simd is not None and bulk_extended is not None
                assert report["source_retry_artifacts"]==[16401343763,16402038424,16403481382,16406880273]
                assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(4096,24,2048)
                assert (report["retried_considered"],report["expanded_considered"],report["retried_lifted"],report["expanded_lifted"])==(833,61,418,31)
        elif simd:
            assert report["source_catalog_artifact"]==16404711268
            assert report["new_ops"]==["fp_extra_cmp","fp_extra_lane","fp_extra_pair"]
            assert (batch/"micro-result.txt").read_text().strip()=="64 direct native/compiled C++ fixture cases passed"
            sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
            import extra_fp
            extra_fp.self_test()
            extra_fp.install()
        elif extended:
            assert bulk_closed is not None and bulk_closed_tail is not None
            assert report["source_catalog_artifact"]==16403815216
            assert report["source_short_artifacts"]==[16401343763,16402038424]
            assert report["retried_memory_failures"]==555 and report["larger_roots_considered"]==78
            assert report["retried_memory_lifted"]==243 and report["larger_roots_lifted"]==29
        else:
            assert report["source_catalog_artifact"]==16402271960
        assert report["source_leaf_artifact"]==16325867956
        assert report["source_calls_artifact"]==16328670471
        assert report["eligible"]==(265 if fde else 378 if provenance else 107 if global_bound else 894 if aligned else 6 if integer_simd else 12 if simd else 633 if extended else 1381) and report["considered"]==considered
        if isinstance(offset,int): assert report.get("batch_offset",0)==offset
        assert report["lifted"]==accepted and report["native_cases_passed"]==2*accepted
        assert report["semantic_coverage_credit"]==0
        assert report["profile_counts"]==profiles
        assert (batch/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
        roots=json.loads((batch/"manifest.json").read_text())
        closure_records=json.loads((batch/"closure-manifest.json").read_text())
        closure={row["va"]:row for row in closure_records}
        assert len(closure)==len(closure_records)==report["closure_functions"]==closure_count
        assert len({row["va"] for row in roots})==len(roots)==accepted
        assert all(closure[row["va"]]==row for row in roots)
        assert set(closure)==set().union(*(set(call_lifter.closure(row["va"],closure)) for row in roots))
        native_oracles=json.loads((batch/"native-oracle-functions.json").read_text())
        assert len(native_oracles)==accepted and {r["va"]:r["native_cases_passed"] for r in native_oracles}=={r["va"]:2 for r in roots}
        fixture_lines=(batch/"call-fixtures.txt").read_text().splitlines()
        assert fixture_lines[0]==("gt403-call-immutable-fixtures-v1" if provenance or fde else "gt403-call-fixtures-v4") and fixture_lines[-1]==f"end {2*accepted:x} 0"
        cases=[(int(line.split()[1],16),int(line.split()[2],16)) for line in fixture_lines[1:-1] if line.startswith("case ")]
        assert len(cases)==2*accepted and set(cases)=={(r["va"],seed) for r in roots for seed in (0,1)}
        rejected=disk_tsv(batch/"rejected-candidates.tsv")
        assert len(rejected)==considered-accepted and len({int(r["elf_va"],16) for r in rejected})==considered-accepted
        assert not {r["va"] for r in roots}&{int(r["elf_va"],16) for r in rejected}
        considered_addresses={r["va"] for r in roots}|{int(r["elf_va"],16) for r in rejected}
        assert len(considered_addresses)==considered
        if provenance or fde:
            if fde:
                assert not considered_addresses&bulk_closed_seen
                assert all(not r["conditional_global_binding"] for r in roots)
                evidence_list=json.loads((batch/"fde-evidence.json").read_text())
                evidence={e["va"]:e for e in evidence_list}
                assert len(evidence_list)==len(evidence)==accepted and set(evidence)=={r["va"] for r in roots}
                for r in roots:
                    va=r["va"]
                    deps=sorted(t for t in call_lifter.closure(va,closure) if closure[t]["kind"]=="eh_frame")
                    assert deps and deps==evidence[va]["fde_dependencies"]
                    bulk_fde_rows[va+IMAGE_BASE]=len(deps)
                    bulk_fde_dependencies.update(deps)
                assert len(bulk_fde_dependencies)==35
                assert bulk_fde_dependencies=={r["va"] for r in closure_records if r["kind"]=="eh_frame"}
            else:
                previous_rejects=retry_pending|{0xe70bf4}
                assert len(previous_rejects)==374 and considered_addresses&bulk_closed_seen==previous_rejects
                assert len(considered_addresses-bulk_closed_seen)==4
                evidence_list=json.loads((batch/"expanded-evidence.json").read_text())
                evidence={e["va"]:e for e in evidence_list}
                assert len(evidence_list)==len(evidence)==accepted and set(evidence)=={r["va"] for r in roots}
                assert {r["va"] for r in roots if evidence[r["va"]]["category"]=="expanded"}=={0x12812d0,0x1281744}
                assert all((e["va"] in previous_rejects)==(e["category"]=="retry") for e in evidence_list)
                assert all((int(r["elf_va"],16) in previous_rejects)==(r["category"]=="retry") for r in rejected)
                assert {r["va"] for r in roots if r["conditional_global_binding"]}=={0xb807ac,0x105bc0c,0x1038e90}
            # Original code words and exact relocations are independently
            # checked below. In addition every fixture image read is checked
            # byte-by-byte against original ELF data or explicit bindings.
            root_by_va={r["va"]:r for r in roots}
            header=(batch/"leaf.hpp").read_text()
            gp_count=int(re.search(r"std::array<std::uint64_t,(\d+)> x\{\}",header).group(1))
            vector_count=int(re.search(r"std::array<V128,(\d+)> v\{\}",header).group(1))
            observed=collections.defaultdict(dict)
            for line in fixture_lines[1:-1]:
                w=[int(x,16) for x in line.split()[1:]]
                va,seed,_,root,flags=w[:5]
                bias=root-va
                assert bias==call_lifter.lift.CODE_BIAS+(0x100000000 if seed else 0)
                i=5+gp_count+2*vector_count+2+gp_count+2*vector_count
                count=w[i];i+=1
                writes=set(w[i:i+2*count:2]);i+=2*count
                assert len(writes)==count
                count=w[i];i+=1
                got=dict(zip(w[i:i+2*count:2],w[i+1:i+2*count:2]));i+=2*count
                assert len(got)==count<=2048
                count=w[i];i+=1
                trace=w[i:i+count];i+=count
                assert 0<len(trace)==count<=budget_limit and trace[0]==root
                count=w[i];i+=1
                immutable=dict(zip(w[i:i+2*count:2],w[i+1:i+2*count:2]));i+=2*count
                assert len(immutable)==count<=65536
                count=w[i];i+=1
                reads=set(w[i:i+count]);i+=count
                assert i==len(w) and len(reads)==count<=65536
                assert immutable.keys()<=reads and not immutable.keys()&writes
                e=evidence[va];s=e["seeds"][seed]
                assert s["seed"]==seed and 0<=s["discovery_restarts"]<=64
                assert (len(immutable),len(reads))==(s["image_bytes"],s["read_bytes"])
                assert e["profile"]==root_by_va[va]["bulk_fixture_profile"]
                deps=call_lifter.closure(va,closure)
                code_ranges=[(bias+at,bias+at+closure[at]["size"]) for at in deps]
                assert all(any(lo<=pc<hi for lo,hi in code_ranges) and pc%4==0 for pc in trace)
                allowed={}
                for at in deps:
                    dep=closure[at]
                    if dep["kind"]=="plt":allowed[bias+dep["got_slot"]]=bias+dep["targets"][0]
                uses=bool(set(deps)&set(binding["helper_vas"]))
                assert uses==e["global_binding"]==bool(root_by_va[va]["conditional_global_binding"])
                if uses:
                    app=0x33001000+(seed<<32);game=0x33020000+(seed<<32)
                    allowed[bias+slot]=bias+target;allowed[bias+target]=app
                    assert got[app+2568]==game
                    assert any(bias+h+4 in trace and bias+h+8 in trace for h in set(deps)&set(binding["helper_vas"]))
                assert all(got[at]==value for at,value in allowed.items())
                for at,value in got.items():
                    if any(at-bias<s[2] and at+8-bias>s[0] for s in global_image.loads):
                        assert allowed[at]==value
                bound_bytes={at+j for at in allowed for j in range(8)}
                assert not bound_bytes&immutable.keys()
                for at,value in immutable.items():
                    raw=global_image.immutable(at-bias,1)
                    assert raw is not None and raw[0]==value
                for at in reads:
                    if any(seg[0]<=at-bias<seg[2] for seg in global_image.loads):
                        assert at in bound_bytes or at in immutable
                assert not any(seg[0]<=at-bias<seg[2] for at in writes for seg in global_image.loads)
                observed[va][seed]=(len(immutable),len(reads))
            for va,seeds in observed.items():
                assert set(seeds)=={0,1}
                a=va+IMAGE_BASE
                read_counts=bulk_fde_read_counts if fde else bulk_provenance_read_counts
                readonly=bulk_fde_readonly if fde else bulk_provenance_readonly
                read_counts[a]=sum(n[1] for n in seeds.values())
                if all(n[0] for n in seeds.values()):
                    readonly[a]=sum(n[0] for n in seeds.values())
            if fde:
                assert len(bulk_fde_readonly)==3 and len(bulk_fde_read_counts)==accepted
                bulk_fde_considered=considered
            else:
                assert len(bulk_provenance_readonly)==20 and len(bulk_provenance_read_counts)==accepted
                bulk_provenance_considered=considered
                bulk_provenance_accepted=accepted
                retry_pending.add(0xe70bf4)
        elif global_bound:
            assert len(retry_pending)==445 and considered_addresses<=retry_pending
            assert len(considered_addresses&bulk_closed_seen)==107
            assert all(r["conditional_global_binding"]=="g_pApp" for r in roots)
            global_records=json.loads((batch/"global-evidence.json").read_text())
            global_evidence={r["va"]:r for r in global_records}
            assert len(global_records)==len(global_evidence)==accepted
            assert set(global_evidence)=={r["va"] for r in roots}
            helpers={0xb2cfa8:["b0009688","f9407508","f9400100","d65f03c0"],
                0xb330cc:["d0009648","f9407508","f9400108","f9450500","d65f03c0"],
                0xb33c90:["d0009648","f9407508","f9400108","91286100","d65f03c0"]}
            for va,words in helpers.items():
                if va not in closure:continue
                assert closure[va]["words"]==words and not closure[va]["targets"]
                adrp,load=closure[va]["ops"][:2]
                assert adrp[:3]==["pcaddr",8,0] and adrp[5] and load[:3]==["load",8,8] and load[4]==64
                assert (va&~4095)+adrp[3]+load[3]==slot
            for r in roots:
                va=r["va"];e=global_evidence[va]
                assert e["profile"]==r["bulk_fixture_profile"]
                assert e["helper_vas"]==sorted(set(call_lifter.closure(va,closure))&helpers.keys()) and e["helper_vas"]
                qwords=e["immutable_qwords"]
                assert len({x["va"] for x in qwords})==len(qwords)
                for x in qwords:
                    assert x["va"]%8==0
                    raw=global_image.immutable(x["va"],8)
                    assert raw is not None and int.from_bytes(raw,"little")==x["word"]
            # Parse the generated fixture schema using the register count
            # from its own header; compare actual relocation/input overlays.
            header=(batch/"leaf.hpp").read_text()
            gp_count=int(re.search(r"std::array<std::uint64_t,(\d+)> x\{\}",header).group(1))
            vector_count=int(re.search(r"std::array<V128,(\d+)> v\{\}",header).group(1))
            for line in fixture_lines[1:-1]:
                w=[int(x,16) for x in line.split()[1:]]
                va,seed,_,root,flags=w[:5]
                bias=root-va
                assert bias==call_lifter.lift.CODE_BIAS+(0x100000000 if seed else 0)
                i=5+gp_count+2*vector_count+2+gp_count+2*vector_count
                count=w[i];i+=1
                writes=w[i:i+2*count:2];i+=2*count
                count=w[i];i+=1
                got=dict(zip(w[i:i+2*count:2],w[i+1:i+2*count:2]));i+=2*count
                assert len(got)==count
                count=w[i];i+=1
                trace=w[i:]
                assert len(trace)==count and count<=call_lifter.BUDGET
                app=0x33001000+(seed<<32)
                game=0x33020000+(seed<<32)
                assert got[bias+slot]==bias+target and got[bias+target]==app and got[app+2568]==game
                e=global_evidence[va]
                assert any(bias+h+4 in trace and bias+h+8 in trace for h in e["helper_vas"])
                allowed={bias+slot:bias+target,bias+target:app}
                for x in e["immutable_qwords"]:allowed[bias+x["va"]]=x["word"]
                for addr in call_lifter.closure(va,closure):
                    dep=closure[addr]
                    if dep["kind"]=="plt":allowed[bias+dep["got_slot"]]=bias+dep["targets"][0]
                assert all(got[a]==value for a,value in allowed.items())
                for a,value in got.items():
                    if any(a-bias<s[2] and a+8-bias>s[0] for s in global_image.loads):
                        assert allowed[a]==value
                assert not any(s[0]<=a-bias<s[2] for a in writes for s in global_image.loads)
            bulk_global_considered=considered
        elif aligned:
            assert len(retry_pending)==833
            assert considered_addresses&bulk_closed_seen==retry_pending
            assert len(considered_addresses-bulk_closed_seen)==61
            assert sum(r["va"] in retry_pending for r in roots)==418
            assert all(r["bulk_fixture_profile"].startswith("aligned_") for r in roots if r["va"] in retry_pending)
            bulk_aligned_considered=considered
            bulk_aligned_accepted=accepted
        elif integer_simd:
            assert not considered_addresses&bulk_closed_seen
            assert {r["va"] for r in roots}=={0x9ffe3c,0x9ffe54,0xa62fdc,0x10152c4,0x104d960}
            assert {int(r["elf_va"],16) for r in rejected}=={0x10eb038}
            assert all(any(op[0] in extra_integer_simd.KINDS for va in call_lifter.closure(r["va"],closure) for op in closure[va]["ops"]) for r in roots)
            bulk_integer_simd_accepted=accepted
        elif simd:
            assert not considered_addresses&bulk_closed_seen
            assert all(any(op[0] in extra_fp.KINDS for a in call_lifter.closure(r["va"],closure) for op in closure[a]["ops"]) for r in roots)
            assert {r["va"] for r in roots}=={0xa00718,0xa00738,0xa0912c,0xa0943c,0xa0f6d0,0xa0f6f8,0xa0f9dc,0xa0fa04,0xa4c704,0xa55ce0,0xe22290}
            assert {int(r["elf_va"],16) for r in rejected}=={0xe70bf4}
            bulk_simd_considered=considered
            bulk_simd_accepted=accepted
        elif extended:
            assert len(bulk_memory_retries)==555
            assert considered_addresses&bulk_closed_seen==bulk_memory_retries
            assert len(considered_addresses-bulk_closed_seen)==78
            assert sum(r["va"] in bulk_memory_retries for r in roots)==243
            assert all(r["bulk_fixture_profile"] in ("pointer_terminal","pointer_nested","pointer_wide") for r in roots if r["va"] in bulk_memory_retries)
            bulk_extended_considered=considered
            bulk_extended_accepted=accepted
        else:
            assert not considered_addresses&bulk_closed_seen
            bulk_memory_retries.update(int(r["elf_va"],16) for r in rejected
                if json.loads(r["reasons"])["pointer_fields"]["reason"]=="non_modelable_address_or_code_data")
        if not simd:
            retry_pending.difference_update(r["va"] for r in roots)
            retry_pending.update(int(r["elf_va"],16) for r in rejected)
        bulk_closed_seen.update(considered_addresses)
        bulk_closed_closure.update(closure)
        assert dict(collections.Counter(r["bulk_fixture_profile"] for r in roots))==profiles
        stubs,_=call_lifter.resolved_plt(data)
        starts=sorted(symbols)
        local={}
        guarded={}
        for row in sorted(closure_records,key=lambda r:r["depth"]):
            va=row["va"]
            size=row["size"]
            assert all(t in local and closure[t]["depth"]<row["depth"] for t in row["targets"])
            assert row["depth"]==(1+max(closure[t]["depth"] for t in row["targets"]) if row["targets"] else 0)
            if row["kind"] in ("text","eh_frame"):
                if row["kind"]=="eh_frame":
                    assert fde and va in bulk_fde_dependencies and not row["aliases"]
                    e=row["fde_evidence"]
                    matches=fde_by_start[va]
                    assert len(matches)==e["fde_records"] and e["start_va"]==va and e["size"]==size
                    assert {(x["size"],x["pointer_encoding"],x["augmentation"]) for x in matches}=={(size,e["pointer_encoding"],e["augmentation"])}
                    assert not any(lo<va+size and va<hi for lo,hi in dynamic_extents)
                    assert not any(x["start_va"]<va+size and va<x["start_va"]+x["size"] and (x["start_va"],x["size"])!=(va,size) for x in all_fdes)
                else:
                    assert va in symbols and {n for n,_ in symbols[va]}=={size}
                    assert row["aliases"]==sorted({name for _,name in symbols[va]})
                    i=bisect.bisect_right(starts,va)
                    assert i==len(starts) or starts[i]>=va+size
                assert 4<=size<=extent_limit and size%4==0 and va%4==0
                assert text[3]<=va<va+size<=text[3]+text[5]
                off=text[4]+va-text[3]
                words=[int(word,16) for word in row["words"]]
                assert len(words)*4==size and data[off:off+size]==b"".join(word.to_bytes(4,"little") for word in words)
                decoded,reason=call_lifter.decode_extent(va,words)
                assert reason is None
                ops,targets=decoded
                assert [list(op) for op in ops]==row["ops"] and sorted(targets)==row["targets"]
            else:
                assert row["kind"]=="plt" and va in stubs
                stub=stubs[va]
                assert all(row[k]==stub[k] for k in ("size","words","aliases","targets","got_slot","relocation_symbol_index","kind"))
                assert row["ops"]==[list(op) for op in stub["ops"]]
            local[va]=row["kind"]=="plt" or any(local[t] for t in row["targets"])
            guarded[va]=any(op[0].startswith("fp_") for op in row["ops"]) or any(guarded[t] for t in row["targets"])
            cyclic=call_lifter.lift.has_back_edge(row["ops"]) or any(closure[t]["contains_internal_loop"] for t in row["targets"])
            bound=budget_limit if cyclic else len(row["ops"])+sum(closure[op[3]]["expanded_instruction_bound"] for op in row["ops"] if op[0] in ("call","tail","plt_jump"))
            assert row["contains_fp"]==guarded[va] and row["contains_internal_loop"]==cyclic
            assert row["expanded_instruction_bound"]==bound<=budget_limit and row["depth"]<=depth_limit
        for row in roots:
            va=row["va"]; a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            assert row["kind"]=="text" and (fde or provenance or global_bound or aligned or integer_simd or row["targets"] or guarded[va])
            if simd or integer_simd or aligned or global_bound or provenance or fde:
                assert 4<=row["size"]<=extent_limit
            elif extended and va not in bulk_memory_retries:
                assert 256<row["size"]<=call_lifter.MAX_EXTENT
            else:
                assert row["size"]<=256
            assert row["bulk_fixture_profile"] in profiles
            bulk_closed_rows[a]=row
            conditional=global_bound or provenance and bool(row["conditional_global_binding"])
            bulk_closed_local[a]=local[va] or conditional
            if conditional:bulk_global_rows.add(a)
            bulk_closed_fp[a]=guarded[va]
        if provenance:
            verified_provenance_closure=closure
        machine_rows.update(bulk_closed_rows)
    bulk_new_readonly={}
    bulk_new_reads={}
    bulk_new_fde={}
    bulk_object_names={}
    bulk_scalar_roots=set()
    bulk_tree_rows=set()
    bulk_virtual_rows={}
    bulk_object_count=0
    bulk_object_considered=0
    bulk_virtual_considered=0
    bulk_new_fde_dependencies=set()
    bulk_retry_count=0
    bulk_retry_considered=0
    bulk_switch_rows={}
    bulk_switch_cases={}
    bulk_scheduled_switch_rows=set()
    bulk_memory_selector_switch_rows=set()
    if bulk_objects is not None or bulk_virtual is not None or bulk_immutable_retry is not None:
        assert bulk_fde is not None and bulk_provenance is not None and bulk_global is not None
        from verify_closure_extension import verify
        names={a-IMAGE_BASE:boundaries.get(a,{}).get("symbol") or r["name"] for a,r in native.items()}
        binding=json.loads((bulk_global/"global-binding.json").read_text())
        for batch,kind in ((bulk_objects,"objects"),(bulk_virtual,"virtual"),(bulk_immutable_retry,"immutable_retry")):
            if batch is None:continue
            v=verify(data,text,symbols,batch,kind,binding,names,bulk_closed_seen,retry_pending)
            if kind=="objects":
                bulk_object_count=len(v["roots"]);bulk_object_considered=len(v["considered"])
            elif kind=="immutable_retry":
                bulk_retry_count=len(v["roots"]);bulk_retry_considered=len(v["considered"])
            else:bulk_virtual_considered=len(v["considered"])
            for va,row in v["roots"].items():
                a=va+IMAGE_BASE
                assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
                assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
                bulk_closed_rows[a]=row;machine_rows[a]=row
                bulk_closed_local[a]=v["local"][va];bulk_closed_fp[a]=v["guarded"][va]
                if row["bulk_fixture_profile"].startswith("tree_"):bulk_tree_rows.add(a)
            bulk_closed_seen.update(v["considered"]);bulk_closed_closure.update(v["closure"])
            retry_pending.difference_update(v["roots"]);retry_pending.update(v["rejected"])
            bulk_new_readonly.update({a+IMAGE_BASE:n for a,n in v["readonly"].items()})
            bulk_new_reads.update({a+IMAGE_BASE:n for a,n in v["read_counts"].items()})
            bulk_new_fde.update({a+IMAGE_BASE:n for a,n in v["fde_counts"].items()})
            bulk_new_fde_dependencies.update(v["fde_dependencies"])
            bulk_global_rows.update(a+IMAGE_BASE for a in v["global_roots"])
            bulk_object_names.update({a+IMAGE_BASE:n for a,n in v["object_names"].items()})
            bulk_scalar_roots.update(a+IMAGE_BASE for a in v["scalar_roots"])
            bulk_virtual_rows.update({a+IMAGE_BASE:n for a,n in v["virtual_rows"].items()})
    for switch_batch,scheduled,memory in ((bulk_switch,False,False),(bulk_scheduled_switch,True,False),(bulk_memory_selector_switch,False,True)):
        if switch_batch is None:continue
        assert bulk_immutable_retry is not None and (not scheduled or bulk_switch is not None)
        assert not memory or bulk_scheduled_switch is not None
        from verify_closure_extension import verify_switch
        v=verify_switch(data,text,symbols,switch_batch,bulk_closed_seen,scheduled,memory)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=False;bulk_closed_fp[a]=v["guarded"][va]
            bulk_switch_rows[a]=row["switch_evidence"]
            if scheduled:bulk_scheduled_switch_rows.add(a)
            if memory:bulk_memory_selector_switch_rows.add(a)
            bulk_switch_cases[a]=v["counts"][va]
            bulk_new_readonly[a]=v["readonly"][va]
            bulk_new_reads[a]=v["read_counts"][va]
        bulk_closed_seen.update(v["roots"]);bulk_closed_closure.update(v["roots"])
    recovery_count=0
    bulk_function_pointer_names={}
    range_recovery_count=0
    for recovery_batch,recovery_kind in ((bulk_recovery,"first"),(bulk_recovery_retry,"retry"),(bulk_facade_deque,"facade_deque"),(bulk_last_facade,"last_facade"),(bulk_range,"range"),(bulk_iterator_range,"iterator_range"),(bulk_pose_more,"pose_more"),(bulk_pose_tile,"pose_tile"),(bulk_linear_fit,"linear_fit"),(bulk_ui_query,"ui_query"),(bulk_display_object,"display_object"),(bulk_world_count,"world_count"),(bulk_remaining_query,"remaining_query"),(bulk_hud_object,"hud_object")):
        if recovery_batch is None:continue
        from verify_recovery import verify
        v=verify(data,text,symbols,recovery_batch,recovery_kind,bulk_closed_seen,retry_pending)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=v["local"][va];bulk_closed_fp[a]=v["guarded"][va]
            bulk_new_reads[a]=v["read_counts"][va]
            if va in v["readonly"]:bulk_new_readonly[a]=v["readonly"][va]
        bulk_closed_closure.update(v["closure"])
        retry_pending.difference_update(v["roots"])
        recovery_count+=len(v["roots"])
        if recovery_kind in ("range","iterator_range"):range_recovery_count+=len(v["roots"])
        bulk_function_pointer_names.update({va+IMAGE_BASE:names for va,names in v["pointer_names"].items()})
        bulk_global_rows.update(va+IMAGE_BASE for va in v["global_roots"])
        bulk_object_names.update({va+IMAGE_BASE:names for va,names in v["object_names"].items()})
    broad_count=0
    if any(x is not None for x in (bulk_expanded_graph,bulk_reachable_cfg,bulk_recursive,bulk_memory)):
        from verify_broad_families import graph_verify
        for v in graph_verify(data,leaf,calls,(("expanded",bulk_expanded_graph),("reachable",bulk_reachable_cfg),("recursive",bulk_recursive),("memory",bulk_memory))):
            for va,row in v["roots"].items():
                a=va+IMAGE_BASE
                assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
                assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
                bulk_closed_rows[a]=row;machine_rows[a]=row
                bulk_closed_local[a]=v["local"][va];bulk_closed_fp[a]=v["guarded"][va]
            broad_count+=len(v["roots"])
            bulk_closed_seen.update(v["considered"]);bulk_closed_closure.update(v["closure"])
            retry_pending.difference_update(v["roots"]);retry_pending.update(v["rejected"])
            bulk_new_readonly.update({a+IMAGE_BASE:n for a,n in v["readonly"].items()})
            bulk_new_reads.update({a+IMAGE_BASE:n for a,n in v["read_counts"].items()})
            bulk_new_fde.update({a+IMAGE_BASE:n for a,n in v["fde_counts"].items()})
            bulk_new_fde_dependencies.update(v["fde_dependencies"])
            bulk_global_rows.update(a+IMAGE_BASE for a in v["global_roots"])
    bulk_nested_primary_rows=set()
    if bulk_nested_primary is not None:
        from verify_nested_primary import verify as verify_nested_primary
        v=verify_nested_primary(data,text,symbols,bulk_nested_primary,bulk_closed_seen)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            assert all(t+IMAGE_BASE in machine_rows for t in row["targets"])
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=False;bulk_closed_fp[a]=False
            bulk_nested_primary_rows.add(a)
            bulk_virtual_rows[a]=dict(address_point=row["virtual_binding"]["address_point"],sites=1)
            bulk_new_reads[a]=v["read_counts"][va]
            bulk_object_names[a]=[row["nested_receiver"]["expected_concrete_owner"]]
        bulk_closed_seen.update(v["roots"]);bulk_closed_closure.update(v["closure"])
    bulk_renderer_child_rows=set();bulk_renderer_child_cases={}
    if bulk_renderer_child is not None:
        from verify_renderer_child import verify as verify_renderer_child
        v=verify_renderer_child(data,text,symbols,bulk_renderer_child,bulk_closed_seen)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            assert all(t+IMAGE_BASE in machine_rows for t in row["targets"])
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=False;bulk_closed_fp[a]=False
            bulk_renderer_child_rows.add(a);bulk_renderer_child_cases[a]=v["cases"][va]
            bulk_virtual_rows[a]=dict(address_point=row["virtual_binding"]["address_point"],sites=1)
            bulk_new_reads[a]=v["read_counts"][va]
            bulk_object_names[a]=[row["nested_receiver"]["expected_concrete_owner"]]
        bulk_closed_seen.update(v["roots"]);bulk_closed_closure.update(v["closure"])
    bulk_concrete_target_rows=set();bulk_concrete_target_cases={}
    if bulk_concrete_targets is not None:
        from verify_concrete_targets import verify as verify_concrete_targets
        v=verify_concrete_targets(data,text,symbols,bulk_concrete_targets,bulk_closed_seen)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            assert all(t+IMAGE_BASE in machine_rows for t in row["targets"])
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=False;bulk_closed_fp[a]=False
            bulk_concrete_target_rows.add(a);bulk_concrete_target_cases[a]=v["cases"][va]
            bulk_virtual_rows[a]=dict(address_point=row["virtual_binding"]["address_point"],sites=1)
            bulk_new_reads[a]=v["read_counts"][va]
            bulk_object_names[a]=sorted({binding["owner"] for binding in row["concrete_bindings"]})
        bulk_closed_seen.update(v["roots"]);bulk_closed_closure.update(v["closure"])
    bulk_embedded_dispose_rows=set()
    if bulk_embedded_dispose is not None:
        from verify_embedded_dispose import verify as verify_embedded_dispose
        assert embedded_dispose_baseline is not None
        v=verify_embedded_dispose(data,text,symbols,bulk_embedded_dispose,embedded_dispose_baseline,bulk_closed_seen)
        for va,row in v["roots"].items():
            a=va+IMAGE_BASE
            assert a in native and native[a]["defined_symbol"]=="1" and a not in machine_rows
            assert a in boundaries and int(boundaries[a]["max_alias_size"])==row["size"]
            assert all(t+IMAGE_BASE in machine_rows for t in row["targets"])
            bulk_closed_rows[a]=row;machine_rows[a]=row
            bulk_closed_local[a]=False;bulk_closed_fp[a]=False
            bulk_embedded_dispose_rows.add(a)
            bulk_virtual_rows[a]=dict(address_point=row["virtual_binding"]["address_point"],sites=1)
            bulk_new_reads[a]=v["read_counts"][va]
            bulk_object_names[a]=[row["embedded_receiver"]["owner"]]
        bulk_closed_seen.update(v["considered"]);bulk_closed_closure.update(v["closure"])
        retry_pending.difference_update(v["roots"]);retry_pending.update(v["rejected"])
    bulk_closed_report={"considered":len(bulk_closed_seen),"closure_functions":len(bulk_closed_closure),
        "extended_considered":bulk_extended_considered,"extended_accepted":bulk_extended_accepted,
        "simd_considered":bulk_simd_considered,"simd_accepted":bulk_simd_accepted,
        "integer_simd_accepted":bulk_integer_simd_accepted,"aligned_considered":bulk_aligned_considered,"aligned_accepted":bulk_aligned_accepted,
        "global_considered":bulk_global_considered,"global_accepted":len(bulk_global_rows),
        "provenance_considered":bulk_provenance_considered,"provenance_accepted":bulk_provenance_accepted,
        "fde_considered":bulk_fde_considered,"fde_accepted":len(bulk_fde_rows)}
    leaf_native_cases=sum(oracle.values())
    leaf_both_cases=sum(x==2 for x in oracle.values())
    oracle.update({a:2 for a in set(call_rows)|set(virtual_rows)|set(indirect_rows)|set(bulk_fp_rows)|set(bulk_closed_rows)})
    oracle.update(bulk_switch_cases)
    oracle.update(bulk_renderer_child_cases)
    oracle.update(bulk_concrete_target_cases)
    oracle.update(fpsr_effect_cases)
    oracle.update(terminal_break_cases)
    prefixes.update({a:0 for a in set(call_rows)|set(virtual_rows)|set(indirect_rows)|set(bulk_fp_rows)|set(bulk_closed_rows)})
    prefixes.update({a:0 for a in fpsr_effect_rows})
    prefixes.update({a:0 for a in terminal_break_rows})
    sem_records=disk_tsv(semantic)
    broad_semantic_rows={}
    if any(x is not None for x in (primitive_models,leaf_family,scalar_contracts,image_references,relational_queries,forwarding_contracts,direct_forwarding,framed_delegation,ordered_delegation,bounded_geometry,bounded_bytes,transform_matrix,transform_normalize,matrix_closure,game_state,clock_state,clock_extension,clock_family,renderer_state,renderer_extended,game_mutations,game_storage,game_respawn,json_index,renderer_family,short_geometry,short_geometry_retry,renderer_wings,renderer_actions,renderer_timers,drones_captures,scrollbar_getters,renderer_cached_state,short_fp,scarf_cape,renderer_clock_dependencies,renderer_virtual,renderer_vectors_final,draconic_cached,renderer_guards,tile_lifecycle,renderer_math,mechanical_dove,world_list_removal,entity_list_reorder,mystical_state,mystical_update,particle_lifecycle,particle_follow,particle_follow_dispatch,particle_ownership,particle_destruction,particle_init,particle_v2_state,particle_active,particle_emission,particle_vector,particle_constructor,particle_vector_copy,particle_settings_copy,particle_emission_array,particle_emission_203,particle_vector_growth,particle_emitter_growth,particle_random_shrink,particle_math,random_range_int,scalar_state_dispose,file_read,simd_state_dispose,multi_state_dispose,dual_vptr_dispose,rift_tree_dispose,shared_state_dispose,inline_shared_dispose,json_cow_dispose,thread_base_dispose,bulk_shared_families,avatar_deleting_families,boost_functor_managers,smartptr_assignment_families,allocator_families,vector_deallocation_families,allocator_growth_consolidated,copy_destruction_consolidated,element_destruction_consolidated,refcounted_destruction_consolidated,copy_construction_consolidated)):
        from verify_broad_families import semantic_verify
        names={a:boundaries.get(a,{}).get("symbol") or r["name"] for a,r in native.items()}
        for batch,kind in ((primitive_models,"primitive"),(leaf_family,"leaf-family"),(scalar_contracts,"scalar-contract"),(image_references,"image-reference"),(relational_queries,"relational-query")):
            if batch is None:continue
            rows=semantic_verify(data,text,symbols,batch,kind,leaf_rows,oracle,names,IMAGE_BASE)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        from verify_forwarding import verify as verify_forwarding
        for batch,kind in ((forwarding_contracts,"forwarding"),(direct_forwarding,"direct-forwarding"),(framed_delegation,"framed-delegation"),(ordered_delegation,"ordered-delegation")):
            if batch is None:continue
            rows=verify_forwarding(data,text,symbols,batch,kind,names,IMAGE_BASE,machine_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        from verify_bounded_intrinsic import verify as verify_intrinsic
        for batch,kind in ((bounded_geometry,"geometry"),(bounded_bytes,"bytes")):
            if batch is None:continue
            rows=verify_intrinsic(data,text,symbols,batch,kind,names,IMAGE_BASE,machine_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        from verify_transforms import verify as verify_transforms
        for batch,kind in ((transform_matrix,"matrix"),(transform_normalize,"normalize")):
            if batch is None:continue
            rows=verify_transforms(data,text,symbols,batch,kind,names,IMAGE_BASE,machine_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if matrix_closure is not None:
            from verify_matrix_closure import verify as verify_matrix_closure
            rows=verify_matrix_closure(data,text,symbols,matrix_closure,names,IMAGE_BASE,machine_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        from verify_game_clock_state import verify as verify_game_clock_state
        for batch,kind in ((game_state,"game"),(clock_state,"clock"),(clock_family,"family"),(renderer_state,"renderer-state"),(renderer_extended,"renderer-extended"),(game_mutations,"game-mutations"),(game_storage,"game-storage"),(game_respawn,"game-respawn"),(json_index,"json-index"),(renderer_family,"renderer-family"),(short_geometry,"short-geometry"),(short_geometry_retry,"short-geometry-retry"),(renderer_wings,"renderer-wings"),(renderer_actions,"renderer-actions"),(renderer_timers,"renderer-timers"),(drones_captures,"drones-captures"),(scrollbar_getters,"scrollbar-getters"),(renderer_cached_state,"renderer-cached-state"),(short_fp,"short-fp"),(scarf_cape,"scarf-cape"),(renderer_clock_dependencies,"renderer-clock-dependencies"),(renderer_virtual,"renderer-virtual"),(renderer_vectors_final,"renderer-vectors-final"),(draconic_cached,"draconic-cached"),(renderer_guards,"renderer-guards"),(tile_lifecycle,"tile-lifecycle"),(renderer_math,"renderer-math"),(mechanical_dove,"mechanical-dove"),(world_list_removal,"world-list-removal"),(entity_list_reorder,"entity-list-reorder"),(mystical_state,"mystical-state"),(mystical_update,"mystical-update"),(particle_lifecycle,"particle-lifecycle"),(particle_follow,"particle-follow"),(particle_follow_dispatch,"particle-follow-dispatch"),(particle_ownership,"particle-ownership"),(particle_destruction,"particle-destruction"),(particle_init,"particle-init"),(particle_v2_state,"particle-v2-state"),(particle_active,"particle-active"),(particle_emission,"particle-emission"),(particle_vector,"particle-vector"),(particle_constructor,"particle-constructor"),(particle_vector_copy,"particle-vector-copy"),(particle_settings_copy,"particle-settings-copy")):
            if batch is None:continue
            rows=verify_game_clock_state(data,text,symbols,batch,names,IMAGE_BASE,machine_rows,kind)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if particle_emission_array is not None:
            from verify_game_clock_state import verify_emission_array
            assert verify_emission_array(data,text,symbols,particle_emission_array,names,IMAGE_BASE,machine_rows,broad_semantic_rows)==160
        for batch,kind in ((particle_emission_203,"particle-emission-203"),(particle_vector_growth,"particle-vector-growth"),(particle_emitter_growth,"particle-emitter-growth"),(particle_random_shrink,"particle-random-shrink"),(particle_math,"particle-math"),(random_range_int,"random-range-int")):
            if batch is None:continue
            from verify_game_clock_state import verify_particle_batch
            rows=verify_particle_batch(data,text,symbols,batch,names,IMAGE_BASE,machine_rows,broad_semantic_rows,kind)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if scalar_state_dispose is not None:
            from verify_scalar_state_dispose import verify as verify_scalar_state_dispose
            assert bulk_embedded_dispose is not None
            rows=verify_scalar_state_dispose(data,text,symbols,scalar_state_dispose,bulk_embedded_dispose,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if file_read is not None:
            from verify_file_read import verify as verify_file_read
            assert file_read_inspection is not None
            rows=verify_file_read(data,text,symbols,file_read,file_read_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if simd_state_dispose is not None:
            from verify_simd_state_dispose import verify as verify_simd_state_dispose
            assert bulk_embedded_dispose is not None
            rows=verify_simd_state_dispose(data,text,symbols,simd_state_dispose,bulk_embedded_dispose,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if multi_state_dispose is not None:
            from verify_multi_state_dispose import verify as verify_multi_state_dispose
            assert long_dispose_inspection is not None
            rows=verify_multi_state_dispose(data,text,symbols,multi_state_dispose,long_dispose_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        for batch,kind in ((dual_vptr_dispose,"dual"),(rift_tree_dispose,"rift")):
            if batch is None:continue
            assert long_dispose_inspection is not None
            if kind=="dual":
                from verify_dual_vptr_dispose import verify as verify_extra_dispose
            else:
                from verify_rift_tree_dispose import verify as verify_extra_dispose
            rows=verify_extra_dispose(data,text,symbols,batch,long_dispose_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        for batch,kind in ((shared_state_dispose,"shared"),(inline_shared_dispose,"inline")):
            if batch is None:continue
            assert long_dispose_inspection is not None
            from verify_shared_state_dispose import verify as verify_shared_state_dispose
            rows=verify_shared_state_dispose(data,text,symbols,batch,long_dispose_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows,kind)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        for batch,kind in ((json_cow_dispose,"json"),(thread_base_dispose,"thread")):
            if batch is None:continue
            assert long_dispose_inspection is not None
            from verify_json_thread_dispose import verify as verify_json_thread_dispose
            rows=verify_json_thread_dispose(data,text,symbols,batch,long_dispose_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows,kind)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if bulk_shared_families is not None:
            assert scale_family_inspection is not None
            from verify_bulk_shared_families import verify as verify_bulk_shared_families
            rows=verify_bulk_shared_families(data,text,symbols,bulk_shared_families,scale_family_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if avatar_deleting_families is not None:
            assert scale_family_inspection is not None
            from verify_avatar_deleting_families import verify as verify_avatar_deleting_families
            rows=verify_avatar_deleting_families(data,text,symbols,avatar_deleting_families,scale_family_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if boost_functor_managers is not None:
            assert scale_family_inspection is not None
            from verify_boost_functor_managers import verify as verify_boost_functor_managers
            rows=verify_boost_functor_managers(data,text,symbols,boost_functor_managers,scale_family_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if smartptr_assignment_families is not None:
            assert scale_family_inspection is not None
            from verify_smartptr_assignment_families import verify as verify_smartptr_assignment_families
            rows=verify_smartptr_assignment_families(data,text,symbols,smartptr_assignment_families,scale_family_inspection,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if allocator_families is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_allocator_families import verify as verify_allocator_families
            rows=verify_allocator_families(data,text,symbols,allocator_families,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if allocator_growth_consolidated is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_allocator_growth_consolidated import verify as verify_allocator_growth_consolidated
            rows=verify_allocator_growth_consolidated(data,text,symbols,allocator_growth_consolidated,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if copy_destruction_consolidated is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_copy_destruction_consolidated import verify as verify_copy_destruction_consolidated
            rows=verify_copy_destruction_consolidated(data,text,symbols,copy_destruction_consolidated,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if element_destruction_consolidated is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_element_destruction_consolidated import verify as verify_element_destruction_consolidated
            rows=verify_element_destruction_consolidated(data,text,symbols,element_destruction_consolidated,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if refcounted_destruction_consolidated is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_refcounted_destruction_consolidated import verify as verify_refcounted_destruction_consolidated
            rows=verify_refcounted_destruction_consolidated(data,text,symbols,refcounted_destruction_consolidated,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if copy_construction_consolidated is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_copy_construction_consolidated import verify as verify_copy_construction_consolidated
            rows=verify_copy_construction_consolidated(data,text,symbols,copy_construction_consolidated,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if vector_deallocation_families is not None:
            assert scale_family_inspection is not None and allocator_closure is not None and allocator_fde is not None
            from verify_vector_deallocation_families import verify as verify_vector_deallocation_families
            rows=verify_vector_deallocation_families(data,text,symbols,vector_deallocation_families,scale_family_inspection,allocator_closure,allocator_fde,names,IMAGE_BASE,machine_rows,broad_semantic_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        if clock_extension is not None:
            from verify_clock_extension import verify as verify_clock_extension
            rows=verify_clock_extension(data,text,symbols,clock_extension,names,IMAGE_BASE,machine_rows)
            assert not set(rows)&set(broad_semantic_rows)
            broad_semantic_rows.update(rows)
        derived=[dict(elf_va=f"{a-IMAGE_BASE:08x}",model=r["model"]) for a,r in sorted(broad_semantic_rows.items())]
        assert not {r["elf_va"] for r in derived}&{r["elf_va"] for r in sem_records}
        sem_records.extend(derived)
    semantic_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in sem_records}
    assert len(sem_records)==len(semantic_rows) and set(semantic_rows)<=set(native)
    recovered_geometry_models={a for a,r in semantic_rows.items() if r["model"].startswith("RecoveredGeometryModel::")}
    avatar_tile_models={a for a,r in semantic_rows.items() if r["model"].startswith("AvatarTileFieldModel::")}
    display_models={a for a,r in semantic_rows.items() if r["model"].startswith("DisplayCoordinateModel::")}
    origin_ratio_models={a for a,r in semantic_rows.items() if r["model"].startswith("OriginRatioModel::")}
    assert origin_ratio_models<=set(bulk_switch_rows)
    scheduled_semantic_models={a for a,r in semantic_rows.items() if r["model"].startswith("ScheduledSwitchModel::")}
    assert scheduled_semantic_models<=bulk_scheduled_switch_rows
    clothing_query_models={a for a,r in semantic_rows.items() if r["model"].startswith("ClothingQueryModel::")}
    assert clothing_query_models<=set(bulk_closed_rows)
    deque_subtract_models={a for a,r in semantic_rows.items() if r["model"].startswith("DequeSubtractModel::")}
    assert deque_subtract_models<=set(bulk_closed_rows)
    avatar_pose_models={a for a,r in semantic_rows.items() if r["model"].startswith("AvatarPoseModel::")}
    assert avatar_pose_models<=set(bulk_closed_rows)
    tile_coordinate_models={a for a,r in semantic_rows.items() if r["model"].startswith("TileCoordinateModel::")}
    assert tile_coordinate_models<=set(bulk_closed_rows)&bulk_global_rows
    assert not (set(bulk_fp_rows)|set(bulk_closed_rows))&(set(semantic_rows)-recovered_geometry_models-avatar_tile_models-display_models-origin_ratio_models-scheduled_semantic_models-clothing_query_models-deque_subtract_models-avatar_pose_models-tile_coordinate_models)
    assert display_models<=set(machine_rows)
    assert avatar_tile_models<=set(machine_rows)
    assert recovered_geometry_models<=set(bulk_closed_rows)
    deque_distance_addresses={IMAGE_BASE+va for va in (0x015bedc0,0x0160d29c,0x0167d828,0x01687e6c,0x0168e0d0)}
    deque_distance_models={a for a,r in semantic_rows.items() if r["model"].startswith("DequeDistanceModel::")}
    assert deque_distance_models==deque_distance_addresses
    assert deque_distance_models<=set(call_rows) and all(oracle[a]==2 for a in deque_distance_models)
    library_prefixes=("PointerIteratorModel::","NodeLinksModel::","TreeHeaderModel::","VectorSpanModel::","DequeDistanceModel::","DequeSubtractModel::","NonOwningHelperModel::","LibraryQueryModel::","LibraryStateModel::")
    library_models={a for a,r in semantic_rows.items() if r["model"].startswith(library_prefixes)}
    library_models.update(a for a,r in broad_semantic_rows.items() if names[a].startswith(("std::","__gnu_cxx::","SIMPL_NS::EalStdAllocator<","ubiservices::ContainerAllocator<")) or r["model"]=="LeafFamilyModel::allocator_no_object_write")
    nonowning_models={a for a,r in semantic_rows.items() if r["model"].startswith("NonOwningHelperModel::")}
    assert nonowning_models<=set(leaf_rows) and all(oracle[a]==2 for a in nonowning_models)
    library_queries={a for a,r in semantic_rows.items() if r["model"].startswith("LibraryQueryModel::")}
    assert library_queries<=set(leaf_rows) and all(oracle[a]==2 for a in library_queries)
    library_state_models={a for a,r in semantic_rows.items() if r["model"].startswith("LibraryStateModel::")}
    assert library_state_models<=set(leaf_rows) and all(oracle[a]==2 for a in library_state_models)
    avatar_models={a for a,r in semantic_rows.items() if r["model"].startswith("AvatarPropertyModel::")}
    assert avatar_models<=set(leaf_rows) and all(oracle[a]==2 for a in avatar_models)
    matrix_models={a for a,r in semantic_rows.items() if r["model"].startswith("MatrixModel<")}
    assert matrix_models<=set(leaf_rows) and all(oracle[a]==2 for a in matrix_models)
    immutable_property_models={a for a,r in semantic_rows.items() if r["model"].startswith("ImmutablePropertyModel::")}
    assert immutable_property_models<=set(immutable_data) and all(oracle[a]==2 for a in immutable_property_models)
    core_read_models={a for a,r in semantic_rows.items() if r["model"].startswith("CoreReadModel::")}
    core_write_models={a for a,r in semantic_rows.items() if r["model"].startswith("CoreWriteModel::")}
    core_fields=core_read_models|core_write_models
    assert core_fields<=set(leaf_rows) and all(oracle[a]==2 for a in core_fields)
    item_id_models={a for a,r in semantic_rows.items() if r["model"].startswith("ItemIdPredicates::")}
    assert item_id_models<=set(leaf_rows) and all(oracle[a]==2 for a in item_id_models)
    font_particle_models={a for a,r in semantic_rows.items() if r["model"].startswith(("FontLineHeightModel::","ParticleModel::"))}
    assert font_particle_models<=set(call_rows) and all(oracle[a]==2 and call_guarded_fp[a] for a in font_particle_models)
    math_rounding_models={a for a,r in semantic_rows.items() if r["model"].startswith("MathRoundingModel::")}
    assert math_rounding_models<=set(call_rows) and all(oracle[a]==2 and call_guarded_fp[a] for a in math_rounding_models)
    avatar_camera_models={a for a,r in semantic_rows.items() if r["model"].startswith(("NetAvatarFields::","AvatarDataClothing::","WorldCameraFields::"))}
    assert avatar_camera_models<=set(leaf_rows) and all(oracle[a]==2 for a in avatar_camera_models)
    world_state_models={a for a,r in semantic_rows.items() if r["model"].startswith("WorldStateModel::")}
    avatar_state_models={a for a,r in semantic_rows.items() if r["model"].startswith("AvatarStateModel::")}
    assert (world_state_models|avatar_state_models)<=set(leaf_rows) and all(oracle[a]==2 for a in world_state_models|avatar_state_models)
    immutable_math_models={a for a,r in semantic_rows.items() if r["model"].startswith("ImmutableMathModel::")}
    pixel_unpack_models={a for a,r in semantic_rows.items() if r["model"].startswith("PixelUnpackModel::")}
    assert (immutable_math_models|pixel_unpack_models)<=set(fp_immutable_data)
    assert all(oracle[a]==2 and call_guarded_fp[a] for a in immutable_math_models|pixel_unpack_models)
    indexed_fp_models={a for a,r in semantic_rows.items() if r["model"].startswith("IndexedFPModel::")}
    assert indexed_fp_models<=set(call_rows) and all(oracle[a]==2 and call_guarded_fp[a] for a in indexed_fp_models)
    vector_query_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorQueryModel::")}
    assert vector_query_models<=set(leaf_rows)|set(call_rows)
    assert all(oracle[a]==2 and (a in leaf_rows or call_guarded_fp[a]) for a in vector_query_models)
    vector_arithmetic_rows={}
    vector_arithmetic_cpp_verified=False
    vector_arithmetic_fixture_cases=collections.Counter()
    if vector_arithmetic is not None:
        vector_report=json.loads((vector_arithmetic/"vector-arithmetic-summary.json").read_text())
        assert vector_report["elf_sha256"]==SHA and vector_report["catalog_artifact_id"]==16367318513
        assert vector_report["candidate_functions"]==5 and vector_report["native_cases"]==80
        assert (vector_arithmetic/"compiled-native-result.txt").read_text().strip()=="80 direct native/compiled C++ vector arithmetic cases passed"
        vector_arithmetic_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_arithmetic/"vector-arithmetic-evidence.tsv")}
        vector_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_arithmetic/"semantic-addresses-candidate.tsv")}
        assert len(vector_arithmetic_rows)==5 and vector_candidates=={a:r["semantic_model"] for a,r in vector_arithmetic_rows.items()}
        fixture_rows=disk_tsv(vector_arithmetic/"vector-arithmetic-fixtures.tsv")
        vector_arithmetic_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in fixture_rows)
        assert len(fixture_rows)==80 and set(vector_arithmetic_fixture_cases)==set(vector_arithmetic_rows)
        assert all(count==16 for count in vector_arithmetic_fixture_cases.values())
        for a,row in vector_arithmetic_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; finite normal/signed-zero inputs and outputs; FPSR.IXC only"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_arithmetic_cpp_verified=True
    vector_arithmetic_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorArithmeticModel::")}
    assert vector_arithmetic_models==set(vector_arithmetic_rows)
    vector_geometry_rows={}
    vector_geometry_cpp_verified=False
    vector_geometry_fixture_cases=collections.Counter()
    if vector_geometry is not None:
        geometry_report=json.loads((vector_geometry/"vector-geometry-summary.json").read_text())
        assert geometry_report["elf_sha256"]==SHA and geometry_report["catalog_artifact_id"]==16381820393
        assert geometry_report["catalog_run_id"]==48503037062
        assert geometry_report["candidate_functions"]==7 and geometry_report["native_cases"]==112
        assert geometry_report["machine_lift_coverage_credit"]==0
        assert (vector_geometry/"compiled-native-result.txt").read_text().strip()=="112 direct native/compiled C++ vector geometry cases passed"
        vector_geometry_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_geometry/"vector-geometry-evidence.tsv")}
        geometry_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_geometry/"semantic-addresses-candidate.tsv")}
        assert len(vector_geometry_rows)==7 and geometry_candidates=={a:r["semantic_model"] for a,r in vector_geometry_rows.items()}
        geometry_fixtures=disk_tsv(vector_geometry/"vector-geometry-fixtures.tsv")
        vector_geometry_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in geometry_fixtures)
        assert len(geometry_fixtures)==112 and set(vector_geometry_fixture_cases)==set(vector_geometry_rows)
        assert all(count==16 for count in vector_geometry_fixture_cases.values())
        for a,row in vector_geometry_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; finite normal/signed-zero inputs, intermediates and outputs; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"] in ("checked","not_claimed_for_round")
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_geometry_cpp_verified=True
    vector_geometry_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorGeometryModel::")}
    assert vector_geometry_models==set(vector_geometry_rows)
    vector_point_conversion_rows={}
    vector_point_conversion_cpp_verified=False
    vector_point_conversion_fixture_cases=collections.Counter()
    if vector_point_conversion is not None:
        point_report=json.loads((vector_point_conversion/"vector-point-conversion-summary.json").read_text())
        assert point_report["elf_sha256"]==SHA and point_report["catalog_artifact_id"]==16380423565
        assert point_report["catalog_run_id"]==48501902653
        assert point_report["candidate_functions"]==12 and point_report["native_cases"]==192
        assert point_report["machine_lift_coverage_credit"]==0
        assert (vector_point_conversion/"compiled-native-result.txt").read_text().strip()=="192 direct native/compiled C++ point conversion cases passed"
        vector_point_conversion_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_point_conversion/"vector-point-conversion-evidence.tsv")}
        point_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_point_conversion/"semantic-addresses-candidate.tsv")}
        assert len(vector_point_conversion_rows)==12 and point_candidates=={a:r["semantic_model"] for a,r in vector_point_conversion_rows.items()}
        point_fixtures=disk_tsv(vector_point_conversion/"vector-point-conversion-fixtures.tsv")
        vector_point_conversion_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in point_fixtures)
        assert len(point_fixtures)==192 and set(vector_point_conversion_fixture_cases)==set(vector_point_conversion_rows)
        assert all(count==16 for count in vector_point_conversion_fixture_cases.values())
        for a,row in vector_point_conversion_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; finite normal/signed-zero inputs and biased intermediates; representable destination values; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_conversion"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_point_conversion_cpp_verified=True
    vector_point_conversion_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorPointConversionModel::")}
    assert vector_point_conversion_models==set(vector_point_conversion_rows)
    vector_integer_geometry_rows={}
    vector_integer_geometry_cpp_verified=False
    vector_integer_geometry_fixture_cases=collections.Counter()
    if vector_integer_geometry is not None:
        integer_report=json.loads((vector_integer_geometry/"vector-integer-length-summary.json").read_text())
        assert integer_report["elf_sha256"]==SHA and integer_report["catalog_artifact_id"]==16383900691
        assert integer_report["catalog_run_id"]==48505306152
        assert integer_report["candidate_functions"]==6 and integer_report["native_cases"]==96
        assert integer_report["machine_lift_coverage_credit"]==0
        assert (vector_integer_geometry/"compiled-native-result.txt").read_text().strip()=="96 direct native/compiled C++ integer geometry cases passed"
        vector_integer_geometry_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_integer_geometry/"vector-integer-length-evidence.tsv")}
        integer_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_integer_geometry/"semantic-addresses-candidate.tsv")}
        assert len(vector_integer_geometry_rows)==6 and integer_candidates=={a:r["semantic_model"] for a,r in vector_integer_geometry_rows.items()}
        integer_fixtures=disk_tsv(vector_integer_geometry/"vector-integer-length-fixtures.tsv")
        vector_integer_geometry_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in integer_fixtures)
        assert len(integer_fixtures)==96 and set(vector_integer_geometry_fixture_cases)==set(vector_integer_geometry_rows)
        assert all(count==16 for count in vector_integer_geometry_fixture_cases.values())
        for a,row in vector_integer_geometry_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; integer lanes; 32-bit wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_integer_conversion"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_integer_geometry_cpp_verified=True
    vector_integer_geometry_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorIntegerGeometryModel::")}
    assert vector_integer_geometry_models==set(vector_integer_geometry_rows)
    vector_integer_distance_rows={}
    vector_integer_distance_cpp_verified=False
    vector_integer_distance_fixture_cases=collections.Counter()
    if vector_integer_distance is not None:
        distance_report=json.loads((vector_integer_distance/"vector-integer-distance-summary.json").read_text())
        assert distance_report["elf_sha256"]==SHA and distance_report["catalog_artifact_id"]==16384846038
        assert distance_report["catalog_run_id"]==48506800020
        assert distance_report["candidate_functions"]==6 and distance_report["native_cases"]==96
        assert distance_report["machine_lift_coverage_credit"]==0
        assert (vector_integer_distance/"compiled-native-result.txt").read_text().strip()=="96 direct native/compiled C++ integer distance cases passed"
        vector_integer_distance_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_integer_distance/"vector-integer-distance-evidence.tsv")}
        distance_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_integer_distance/"semantic-addresses-candidate.tsv")}
        assert len(vector_integer_distance_rows)==6 and distance_candidates=={a:r["semantic_model"] for a,r in vector_integer_distance_rows.items()}
        distance_fixtures=disk_tsv(vector_integer_distance/"vector-integer-distance-fixtures.tsv")
        vector_integer_distance_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in distance_fixtures)
        assert len(distance_fixtures)==96 and set(vector_integer_distance_fixture_cases)==set(vector_integer_distance_rows)
        assert all(count==16 for count in vector_integer_distance_fixture_cases.values())
        for a,row in vector_integer_distance_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; integer lane deltas bounded to +/-2048; binary32 subtract/convert/square/sum then binary64 sqrt/add-half; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_integer_conversion"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_integer_distance_cpp_verified=True
    vector_integer_distance_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorIntegerDistanceModel::")}
    assert vector_integer_distance_models==set(vector_integer_distance_rows)
    vector_normalize_rows={}
    vector_normalize_cpp_verified=False
    vector_normalize_fixture_cases=collections.Counter()
    if vector_normalize is not None:
        normalize_report=json.loads((vector_normalize/"vector-normalize-summary.json").read_text())
        assert normalize_report["elf_sha256"]==SHA and normalize_report["catalog_artifact_id"]==16384572373
        assert normalize_report["catalog_run_id"]==48508021494
        assert normalize_report["candidate_functions"]==2 and normalize_report["native_cases"]==32
        assert normalize_report["machine_lift_coverage_credit"]==0
        assert (vector_normalize/"compiled-native-result.txt").read_text().strip()=="32 direct native/compiled C++ normalize cases passed"
        vector_normalize_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_normalize/"vector-normalize-evidence.tsv")}
        normalize_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_normalize/"semantic-addresses-candidate.tsv")}
        assert len(vector_normalize_rows)==2 and normalize_candidates=={a:r["semantic_model"] for a,r in vector_normalize_rows.items()}
        normalize_fixtures=disk_tsv(vector_normalize/"vector-normalize-fixtures.tsv")
        vector_normalize_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in normalize_fixtures)
        assert len(normalize_fixtures)==32 and set(vector_normalize_fixture_cases)==set(vector_normalize_rows)
        assert all(count==16 for count in vector_normalize_fixture_cases.values())
        for a,row in vector_normalize_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; finite normal/signed-zero inputs, squared intermediates, magnitude and normalized outputs; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_normalize"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_normalize_cpp_verified=True
    vector_normalize_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorNormalizeModel::")}
    assert vector_normalize_models==set(vector_normalize_rows)
    vector_integer_normalize_rows={}
    vector_integer_normalize_cpp_verified=False
    vector_integer_normalize_fixture_cases=collections.Counter()
    if vector_integer_normalize is not None:
        integer_normalize_report=json.loads((vector_integer_normalize/"vector-integer-normalize-summary.json").read_text())
        assert integer_normalize_report["elf_sha256"]==SHA and integer_normalize_report["catalog_artifact_id"]==16383744445
        assert integer_normalize_report["catalog_run_id"]==48509167061
        assert integer_normalize_report["candidate_functions"]==2 and integer_normalize_report["native_cases"]==32
        assert integer_normalize_report["machine_lift_coverage_credit"]==0
        assert (vector_integer_normalize/"compiled-native-result.txt").read_text().strip()=="32 direct native/compiled C++ integer normalize cases passed"
        vector_integer_normalize_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_integer_normalize/"vector-integer-normalize-evidence.tsv")}
        integer_normalize_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_integer_normalize/"semantic-addresses-candidate.tsv")}
        assert len(vector_integer_normalize_rows)==2 and integer_normalize_candidates=={a:r["semantic_model"] for a,r in vector_integer_normalize_rows.items()}
        integer_normalize_fixtures=disk_tsv(vector_integer_normalize/"vector-integer-normalize-fixtures.tsv")
        vector_integer_normalize_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in integer_normalize_fixtures)
        assert len(integer_normalize_fixtures)==32 and set(vector_integer_normalize_fixture_cases)==set(vector_integer_normalize_rows)
        assert all(count==16 for count in vector_integer_normalize_fixture_cases.values())
        for a,row in vector_integer_normalize_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; integer lanes; wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; signed/unsigned integer division"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_integer_normalize"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_integer_normalize_cpp_verified=True
    vector_integer_normalize_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorIntegerNormalizeModel::")}
    assert vector_integer_normalize_models==set(vector_integer_normalize_rows)
    vector_small_integer_normalize_rows={}
    vector_small_integer_normalize_cpp_verified=False
    vector_small_integer_normalize_fixture_cases=collections.Counter()
    if vector_small_integer_normalize is not None:
        small_normalize_report=json.loads((vector_small_integer_normalize/"vector-small-integer-normalize-summary.json").read_text())
        assert small_normalize_report["elf_sha256"]==SHA and small_normalize_report["catalog_artifact_id"]==16387550089
        assert small_normalize_report["catalog_run_id"]==48510110886
        assert small_normalize_report["candidate_functions"]==4 and small_normalize_report["native_cases"]==64
        assert small_normalize_report["machine_lift_coverage_credit"]==0
        assert (vector_small_integer_normalize/"compiled-native-result.txt").read_text().strip()=="64 direct native/compiled C++ small integer normalize cases passed"
        vector_small_integer_normalize_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_small_integer_normalize/"vector-small-integer-normalize-evidence.tsv")}
        small_normalize_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_small_integer_normalize/"semantic-addresses-candidate.tsv")}
        assert len(vector_small_integer_normalize_rows)==4 and small_normalize_candidates=={a:r["semantic_model"] for a,r in vector_small_integer_normalize_rows.items()}
        small_normalize_fixtures=disk_tsv(vector_small_integer_normalize/"vector-small-integer-normalize-fixtures.tsv")
        vector_small_integer_normalize_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in small_normalize_fixtures)
        assert len(small_normalize_fixtures)==64 and set(vector_small_integer_normalize_fixture_cases)==set(vector_small_integer_normalize_rows)
        assert all(count==16 for count in vector_small_integer_normalize_fixture_cases.values())
        for a,row in vector_small_integer_normalize_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; byte/short integer lanes; wrap-safe square/sum <= 2^24; binary32 conversion then binary64 sqrt/add-half; signed/unsigned integer division"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_integer_normalize"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_small_integer_normalize_cpp_verified=True
    vector_small_integer_normalize_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorSmallIntegerNormalizeModel::")}
    assert vector_small_integer_normalize_models==set(vector_small_integer_normalize_rows)
    vector_normalize_copy_rows={}
    vector_normalize_copy_cpp_verified=False
    vector_normalize_copy_fixture_cases=collections.Counter()
    if vector_normalize_copy is not None:
        copy_normalize_report=json.loads((vector_normalize_copy/"vector-normalize-copy-summary.json").read_text())
        assert copy_normalize_report["elf_sha256"]==SHA and copy_normalize_report["catalog_artifact_id"]==16387550089
        assert copy_normalize_report["catalog_run_id"]==48510110886
        assert copy_normalize_report["candidate_functions"]==2 and copy_normalize_report["native_cases"]==32
        assert copy_normalize_report["machine_lift_coverage_credit"]==0
        assert (vector_normalize_copy/"compiled-native-result.txt").read_text().strip()=="32 direct native/compiled C++ normalize-copy cases passed"
        vector_normalize_copy_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in disk_tsv(vector_normalize_copy/"vector-normalize-copy-evidence.tsv")}
        copy_normalize_candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(vector_normalize_copy/"semantic-addresses-candidate.tsv")}
        assert len(vector_normalize_copy_rows)==2 and copy_normalize_candidates=={a:r["semantic_model"] for a,r in vector_normalize_copy_rows.items()}
        copy_normalize_fixtures=disk_tsv(vector_normalize_copy/"vector-normalize-copy-fixtures.tsv")
        vector_normalize_copy_fixture_cases=collections.Counter(int(r["elf_va"],16)+IMAGE_BASE for r in copy_normalize_fixtures)
        assert len(copy_normalize_fixtures)==32 and set(vector_normalize_copy_fixture_cases)==set(vector_normalize_copy_rows)
        assert all(count==16 for count in vector_normalize_copy_fixture_cases.values())
        for a,row in vector_normalize_copy_rows.items():
            va=a-IMAGE_BASE
            size=int(row["extent_bytes"])
            assert a in native and a in boundaries and native[a]["defined_symbol"]=="1"
            assert int(boundaries[a]["max_alias_size"])==size
            assert row["native_symbol"] and row["machine_lift"]=="not_claimed"
            assert row["native_cases"]=="16"
            assert row["fp_domain"]=="FPCR=0; finite normal/signed-zero input, squared intermediates, magnitude and normalized output; FPSR.IXC only"
            assert row["fpsr_compiled_comparison"]=="not_claimed_for_normalize"
            assert semantic_rows[a]["model"]==row["semantic_model"]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==row["exact_words_sha256"]
        vector_normalize_copy_cpp_verified=True
    vector_normalize_copy_models={a for a,r in semantic_rows.items() if r["model"].startswith("VectorNormalizeCopyModel::")}
    assert vector_normalize_copy_models==set(vector_normalize_copy_rows)
    angle_normalize_rows={}
    angle_normalize_fixture_cases=collections.Counter()
    angle_normalize_cpp_verified=False
    if angle_normalize is not None:
        angle_report=json.loads((angle_normalize/"angle-normalize-evidence.json").read_text())
        assert angle_report["elf_sha256"]==SHA and angle_report["fpcr"]==0
        assert angle_report["cases"]==104 and len(angle_report["methods"])==2
        assert angle_report["input_domain"]=="finite normal binary32 and signed zero on the listed bounded grid; fmod divisor is finite nonzero"
        assert len(angle_report["import_bindings"])==2
        for binding in angle_report["import_bindings"]:
            assert (binding["import"],binding["relocation_type"],binding["addend"],binding["plt_va"],binding["plt_sha256"],binding["binding"])==("fmod",1026,0,"00979310","5661cba1871b8e65c50d5b7d2fce0b7f6f8155076fb4ade97bd224ae496e20ab","synthetic callback after exact JUMP_SLOT identity proof")
        assert (angle_normalize/"compiled-native-result.txt").read_text().strip()=="104 native/compiled CL_Angle normalization cases passed"
        from extra_evidence import Image as EvidenceImage
        angle_image=EvidenceImage(data)
        angle_plt=angle_image.file_bytes(0x00979310,16)
        assert angle_plt is not None and hashlib.sha256(angle_plt).hexdigest()=="5661cba1871b8e65c50d5b7d2fce0b7f6f8155076fb4ade97bd224ae496e20ab"
        angle_relocs=[r for r in angle_image.reloc_by_offset.get(0x01de1d58,[]) if r.kind==1026]
        assert len(angle_relocs)==1 and angle_relocs[0].symbol==41628 and angle_relocs[0].addend==0
        assert angle_image.symbols[angle_relocs[0].symbol]["name"]=="fmod"
        assert angle_image.symbols[angle_relocs[0].symbol]["section"]==0
        expected_angle_methods={
            0x009f1530:("normalize","AngleNormalizeModel::normalize",80,"f5a238ea65daf40cf3ba6686edaaada3d2aa6b90ba8668773e9228e0191a5f9b"),
            0x009f1580:("normalize_180","AngleNormalizeModel::normalize_180",108,"39ad2a2cee9e51fb82eb09c07014d9f9008e95bbeb4d8ddc95564e173a3a8bfb"),
        }
        angle_normalize_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in angle_report["methods"]}
        assert set(angle_normalize_rows)=={va+IMAGE_BASE for va in expected_angle_methods}
        angle_fixture_lines=(angle_normalize/"angle-normalize-fixtures.tsv").read_text().splitlines()
        assert angle_fixture_lines[0]=="gt403-angle-normalize-v1" and len(angle_fixture_lines)==105
        for va,(name,model,size,body_hash) in expected_angle_methods.items():
            a=va+IMAGE_BASE
            row=angle_normalize_rows[a]
            assert row["name"]==name and row["extent_bytes"]==size and row["cases"]==52
            assert row["exact_words_sha256"]==body_hash
            assert row["fmod_call_target_va"]=="00979310" and row["fmod_call_target_sha256"]=="5661cba1871b8e65c50d5b7d2fce0b7f6f8155076fb4ade97bd224ae496e20ab"
            for literal_va,literal_hex in row["literal_bytes"].items():
                literal=bytes.fromhex(literal_hex)
                literal_address=int(literal_va,16)
                assert angle_image.file_bytes(literal_address,len(literal))==literal
                assert not angle_image.overlaps_reloc(literal_address,len(literal))
            assert len(row["case_evidence"])==52 and all(c["return_x0"] in ("0000000000300000","0000000000310000") for c in row["case_evidence"])
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size
            assert {n for n,_ in symbols[va]}=={size}
            assert semantic_rows[a]["model"]==model
            assert a not in machine_rows
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==body_hash
            method_cases=[line.split() for line in angle_fixture_lines[1:] if line.split()[0]==name]
            assert len(method_cases)==52 and len({(int(r[1],16),int(r[4],16)) for r in method_cases})==52
            native_case_map={(int(c["input_bits"],16),int(c["seed"])):c for c in row["case_evidence"]}
            assert set(native_case_map)=={(int(r[1],16),int(r[4],16)) for r in method_cases}
            for fixture in method_cases:
                case=native_case_map[(int(fixture[1],16),int(fixture[4],16))]
                assert int(fixture[2],16)==int(case["result_bits"],16)
                assert int(fixture[3],16)==int(case["fpsr"],16)
                read_count=int(fixture[6],16)
                assert [int(x,16) for x in fixture[7:7+read_count]]==case["object_reads"]
                write_count_index=7+read_count
                write_count=int(fixture[write_count_index],16)
                assert [int(x,16) for x in fixture[write_count_index+1:write_count_index+1+write_count]]==case["object_writes"]
                assert write_count_index+1+write_count==len(fixture)
            angle_normalize_fixture_cases[a]=len(method_cases)
            angle_normalize_rows[a]={"native_cases":52,"fp_domain":"FPCR=0; finite normal binary32 and signed-zero inputs on the bounded grid; exact fmod(double(float), widened binary32 full-turn literal) PLT call with synthetic callback; unconditional FP add candidates and conditional selects; FPSR.IXC compared","model":model}
        angle_normalize_cpp_verified=True
    angle_normalize_models={a for a,r in semantic_rows.items() if r["model"].startswith("AngleNormalizeModel::")}
    assert angle_normalize_models==set(angle_normalize_rows)
    recovered_geometry_rows={}
    if recovered_geometry is not None:
        report=json.loads((recovered_geometry/"geometry-summary.json").read_text())
        assert report["elf_sha256"]==SHA and report["catalog_artifact_id"]==16405998156
        assert report["candidate_functions"]==15 and report["native_cases"]==480
        assert report["machine_lift_coverage_credit"]==0 and report["abi_claim"] is False
        assert report["matrix_aliasing"]=="disjoint output only"
        assert (recovered_geometry/"compiled-native-result.txt").read_text().strip()=="480 direct native/compiled C++ recovered geometry cases passed"
        evidence=disk_tsv(recovered_geometry/"geometry-evidence.tsv")
        recovered_geometry_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in evidence}
        candidate={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(recovered_geometry/"semantic-addresses-candidate.tsv")}
        assert len(evidence)==len(recovered_geometry_rows)==len(candidate)==15
        assert candidate=={a:r["semantic_model"] for a,r in recovered_geometry_rows.items()}
        fixtures=disk_tsv(recovered_geometry/"geometry-fixtures.tsv")
        assert len(fixtures)==480
        assert {(int(r["elf_va"],16)+IMAGE_BASE,int(r["seed"])) for r in fixtures}=={(a,seed) for a in candidate for seed in range(32)}
        for r in fixtures:
            a=int(r["elf_va"],16)+IMAGE_BASE
            assert r["operation"]==recovered_geometry_rows[a]["operation"] and r["width"]==recovered_geometry_rows[a]["width"]
        for a,r in recovered_geometry_rows.items():
            va=a-IMAGE_BASE
            size=int(r["extent_bytes"])
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size and r["native_cases"]=="32"
            assert semantic_rows[a]["model"]==r["semantic_model"] and a in bulk_closed_rows
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==r["exact_words_sha256"]
            r["fp_domain"]="integer exact words" if r["operation"] in ("ioverlap","ibounds") else report["fp_domain"]
    assert recovered_geometry_models==set(recovered_geometry_rows)
    avatar_tile_rows={}
    avatar_tile_global=set()
    if avatar_tile_fields is not None:
        report=json.loads((avatar_tile_fields/"named-field-summary.json").read_text())
        assert report["elf_sha256"]==SHA and report["catalog_artifact_id"]==16408536186
        assert report["source_leaf_artifact"]==16325867956 and report["source_calls_artifact"]==16328670471
        assert report["candidate_functions"]==11 and report["native_cases"]==704
        assert report["machine_lift_coverage_credit"]==0 and report["abi_claim"] is False
        assert report["global_binding"]==json.loads((bulk_global/"global-binding.json").read_text())
        assert (avatar_tile_fields/"compiled-native-result.txt").read_text().strip()=="704 direct native/compiled C++ avatar and tile field cases passed"
        evidence=json.loads((avatar_tile_fields/"named-field-evidence.json").read_text())
        avatar_tile_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in evidence}
        candidate={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(avatar_tile_fields/"semantic-addresses-candidate.tsv")}
        assert len(evidence)==len(avatar_tile_rows)==len(candidate)==11
        assert candidate=={a:r["semantic_model"] for a,r in avatar_tile_rows.items()}
        fixtures=disk_tsv(avatar_tile_fields/"named-field-fixtures.tsv")
        assert len(fixtures)==704
        assert {(int(r["elf_va"],16)+IMAGE_BASE,int(r["seed"])) for r in fixtures}=={(a,seed) for a in candidate for seed in range(64)}
        for r in fixtures:
            a=int(r["elf_va"],16)+IMAGE_BASE
            assert r["operation"]==avatar_tile_rows[a]["operation"]
            assert len(r["inputs"].split(","))==16 and int(r["fpsr"],16) in (0,16)
        stubs,_=call_lifter.resolved_plt(data)
        for a,r in avatar_tile_rows.items():
            va=a-IMAGE_BASE;size=r["extent_bytes"]
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size and r["native_cases"]==64
            assert semantic_rows[a]["model"]==r["semantic_model"] and a in machine_rows
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==r["exact_words_sha256"]
            deps={x["va"]:x for x in r["closure"]}
            assert len(deps)==len(r["closure"]) and va in deps
            reachable=set();pending=[va]
            while pending:
                t=pending.pop()
                if t in reachable:continue
                reachable.add(t);dep=deps[t];n=dep["size"]
                if t in stubs:
                    stub=stubs[t];assert stub["size"]==n
                    raw=b"".join(int(w,16).to_bytes(4,"little") for w in stub["words"])
                    targets=stub["targets"]
                else:
                    assert t in symbols and {s for s,_ in symbols[t]}=={n}
                    pos=text[4]+t-text[3]
                    assert text[3]<=t<t+n<=text[3]+text[5]
                    raw=data[pos:pos+n]
                    decoded,why=call_lifter.decode_extent(t,struct.unpack("<"+"I"*(n//4),raw))
                    assert why is None
                    targets=decoded[1]
                assert hashlib.sha256(raw).hexdigest()==dep["words_sha256"]
                pending.extend(targets)
            assert reachable==set(deps)
            uses=bool(reachable&set(report["global_binding"]["helper_vas"]))
            assert r["conditional_global_binding"]==("g_pApp" if uses else "")
            if uses:avatar_tile_global.add(a)
            r["native_cases"]="64"
            r["fp_domain"]=report["fp_domain"] if r["operation"] in ("reset_punch","parent_facing") else "integer/field effects; explicit local binding where recorded"
        assert len(avatar_tile_global)==7
    assert avatar_tile_models==set(avatar_tile_rows)
    display_rows={}
    display_conditional=set()
    if display_coordinates is not None:
        assert bulk_objects is not None
        from elf_image import Image
        report=json.loads((display_coordinates/"display-summary.json").read_text())
        assert report["elf_sha256"]==SHA and report["catalog_artifact_id"]==16410979521
        assert report["source_object_artifact"]==16412659186
        assert report["source_leaf_artifact"]==16325867956 and report["source_calls_artifact"]==16328670471
        assert report["candidate_functions"]==24 and report["native_cases"]==1536
        assert report["machine_lift_coverage_credit"]==0 and report["abi_claim"] is False
        assert report["classification"]=="candidate_until_compiled_semantic_replay_pass"
        assert (display_coordinates/"compiled-native-result.txt").read_text().strip()=="1536 direct native/compiled C++ display coordinate cases passed"
        object_slots={r["symbol"]:r for r in json.loads((bulk_objects/"object-slots.json").read_text()) if r["symbol"] in ("g_screenSizeX","g_screenSizeY","g_emulatedPlatformID")}
        assert len(object_slots)==3 and report["object_slots"]==object_slots
        image=Image(data)
        constants={r["va"]:r["bits"] for r in report["immutable_constants"]}
        assert len(constants)==len(report["immutable_constants"])==12
        assert all(image.immutable(va,4)==bits.to_bytes(4,"little") for va,bits in constants.items())
        evidence=json.loads((display_coordinates/"display-evidence.json").read_text())
        display_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in evidence}
        candidate={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(display_coordinates/"semantic-addresses-candidate.tsv")}
        assert len(evidence)==len(display_rows)==len(candidate)==24
        assert candidate=={a:r["semantic_model"] for a,r in display_rows.items()}
        fixtures=disk_tsv(display_coordinates/"display-fixtures.tsv")
        assert len(fixtures)==1536
        assert {(int(r["elf_va"],16)+IMAGE_BASE,int(r["seed"])) for r in fixtures}=={(a,seed) for a in candidate for seed in range(64)}
        used=collections.defaultdict(set)
        for r in fixtures:
            a=int(r["elf_va"],16)+IMAGE_BASE
            assert r["operation"]==display_rows[a]["operation"]
            assert len(r["inputs"].split(","))==16 and int(r["fpsr"],16) in (0,16)
            names=set() if r["used_objects"]=="-" else set(filter(None,r["used_objects"].split(",")))
            assert names<=set(object_slots)
            used[a].update(names)
        stubs,_=call_lifter.resolved_plt(data)
        for a,r in display_rows.items():
            va=a-IMAGE_BASE;size=r["extent_bytes"]
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size and r["native_cases"]==64
            assert semantic_rows[a]["model"]==r["semantic_model"] and a in machine_rows
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==r["exact_words_sha256"]
            deps={x["va"]:x for x in r["closure"]}
            assert len(deps)==len(r["closure"]) and va in deps
            reachable=set();pending=[va]
            while pending:
                t=pending.pop()
                if t in reachable:continue
                reachable.add(t);dep=deps[t];n=dep["size"]
                if t in stubs:
                    stub=stubs[t];assert stub["size"]==n
                    raw=b"".join(int(w,16).to_bytes(4,"little") for w in stub["words"])
                    targets=stub["targets"]
                else:
                    assert t in symbols and {s for s,_ in symbols[t]}=={n}
                    pos=text[4]+t-text[3]
                    assert text[3]<=t<t+n<=text[3]+text[5]
                    raw=data[pos:pos+n]
                    decoded,why=call_lifter.decode_extent(t,struct.unpack("<"+"I"*(n//4),raw))
                    assert why is None
                    targets=decoded[1]
                assert hashlib.sha256(raw).hexdigest()==dep["words_sha256"]
                pending.extend(targets)
            assert reachable==set(deps)
            assert sorted(used[a])==r["conditional_objects"]
            if used[a]:
                display_conditional.add(a)
                assert a in bulk_object_names and set(bulk_object_names[a])<=used[a]
            r["native_cases"]="64"
            r["fp_domain"]=report["fp_domain"]
        assert len(display_conditional)==20
    assert display_models==set(display_rows)
    origin_ratio_rows={}
    if origin_ratio is not None:
        assert bulk_switch is not None
        report=json.loads((origin_ratio/"origin-ratio-summary.json").read_text())
        assert report["elf_sha256"]==SHA and report["source_switch_artifact"]==16414294376
        assert report["candidate_functions"]==7 and report["native_cases"]==1344
        selectors=list(range(10))+[0xffffffff,0x80000000]
        assert report["selectors"]==selectors and report["pairs_per_selector"]==16
        assert report["machine_lift_coverage_credit"]==0 and report["abi_claim"] is False
        assert report["texture_ratio_aliasing"]=="identical or disjoint 16-bit storage"
        assert (origin_ratio/"compiled-native-result.txt").read_text().strip()=="1344 direct native/compiled C++ origin and texture ratio cases passed"
        records=json.loads((origin_ratio/"origin-ratio-evidence.json").read_text())
        origin_ratio_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in records}
        candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(origin_ratio/"semantic-addresses-candidate.tsv")}
        assert len(records)==len(origin_ratio_rows)==len(candidates)==7
        assert candidates=={a:r["semantic_model"] for a,r in origin_ratio_rows.items()}
        assert set(candidates)==set(bulk_switch_rows)-bulk_scheduled_switch_rows-bulk_memory_selector_switch_rows==origin_ratio_models
        fixtures=disk_tsv(origin_ratio/"origin-ratio-fixtures.tsv")
        assert len(fixtures)==1344
        assert {(int(r["elf_va"],16)+IMAGE_BASE,int(r["selector"],16),int(r["pair"])) for r in fixtures}=={(a,sel,k) for a in candidates for sel in selectors for k in range(16)}
        for r in fixtures:
            a=int(r["elf_va"],16)+IMAGE_BASE
            e=origin_ratio_rows[a];width=int(r["width"])
            assert r["operation"]==e["operation"] and width==e["width"] in (8,16,32)
            assert all(0<=int(r[k],16)<1<<width for k in ("input_a","input_b","output_a","output_b"))
            assert int(r["alias"])==int(e["operation"]=="texture_ratio" and int(r["pair"])%2==1)
            if r["alias"]=="1":assert r["input_a"]==r["input_b"] and r["output_a"]==r["output_b"]
        for a,r in origin_ratio_rows.items():
            va=a-IMAGE_BASE;size=r["extent_bytes"]
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size and r["native_cases"]==192
            assert semantic_rows[a]["model"]==r["semantic_model"] and r["switch"]==bulk_switch_rows[a]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==r["exact_words_sha256"]
            r["native_cases"]="192";r["fp_domain"]="integer raw storage; explicit alias domain"
    assert origin_ratio_models==set(origin_ratio_rows)
    scheduled_semantic_rows={}
    if scheduled_semantics is not None:
        assert bulk_scheduled_switch is not None
        report=json.loads((scheduled_semantics/"scheduled-semantics-summary.json").read_text())
        assert report["elf_sha256"]==SHA and report["source_switch_artifact"]==16415738865
        assert report["candidate_functions"]==6 and report["native_cases"]==1107
        assert report["machine_lift_coverage_credit"]==0 and report["abi_claim"] is False
        assert (scheduled_semantics/"compiled-native-result.txt").read_text().strip()=="1107 direct native/compiled C++ scheduled switch semantic cases passed"
        evidence=json.loads((scheduled_semantics/"scheduled-semantics-evidence.json").read_text())
        scheduled_semantic_rows={int(r["elf_va"],16)+IMAGE_BASE:r for r in evidence}
        candidates={int(r["elf_va"],16)+IMAGE_BASE:r["model"] for r in disk_tsv(scheduled_semantics/"semantic-addresses-candidate.tsv")}
        assert len(evidence)==len(scheduled_semantic_rows)==len(candidates)==6
        assert candidates=={a:r["semantic_model"] for a,r in scheduled_semantic_rows.items()}
        assert set(candidates)==bulk_scheduled_switch_rows==scheduled_semantic_models
        expected_counts={"origin_float":192,"origin_double":192,"alignment_offset":192,"short_root":97,"mature_root":104,"particle_aim":330}
        expected_cases=set()
        for a,r in scheduled_semantic_rows.items():
            va=a-IMAGE_BASE;size=r["extent_bytes"];op=r["operation"]
            assert a in native and native[a]["defined_symbol"]=="1" and a in boundaries
            assert int(boundaries[a]["max_alias_size"])==size and r["native_cases"]==expected_counts[op]
            assert semantic_rows[a]["model"]==r["semantic_model"] and r["switch"]==bulk_switch_rows[a]
            off=text[4]+va-text[3]
            assert hashlib.sha256(data[off:off+size]).hexdigest()==r["exact_words_sha256"]
            if op in ("origin_float","origin_double","alignment_offset"):
                selectors=list(range(10))+[0xffffffff,0x80000000];pairs=16
            else:
                e=r["switch"];start=(-e["selector_delta"])&0xffffffff
                selectors=list(range(start-1,start+e["limit"]+2))+[0,0xffffffff,0x80000000,0x7fffffff]
                if op=="mature_root":selectors.extend(range(9673,9680))
                pairs=1
            assert r["selectors"]==selectors and r["pairs_per_selector"]==pairs
            assert len(selectors)==len(set(selectors)) and len(selectors)*pairs==r["native_cases"]
            expected_cases.update((a,sel,k) for sel in selectors for k in range(pairs))
            r["native_cases"]=str(r["native_cases"])
            r["fp_domain"]=report["fp_domain"] if pairs==16 else "integer exact selector predicate"
        fixtures=disk_tsv(scheduled_semantics/"scheduled-semantics-fixtures.tsv")
        assert len(fixtures)==len(expected_cases)==1107
        assert {(int(r["elf_va"],16)+IMAGE_BASE,int(r["selector"],16),int(r["pair"])) for r in fixtures}==expected_cases
        for r in fixtures:
            a=int(r["elf_va"],16)+IMAGE_BASE;e=scheduled_semantic_rows[a];width=int(r["width"])
            assert r["operation"]==e["operation"] and width==e["width"] in (32,64)
            assert all(0<=int(r[k],16)<1<<width for k in ("input_a","input_b","output_a","output_b"))
            if e["pairs_per_selector"]==1:
                assert r["input_a"]==r["input_b"]==r["output_b"]=="0" and int(r["output_a"],16) in (0,1)
    assert scheduled_semantic_models==set(scheduled_semantic_rows)
    tile_query_models={a for a,r in semantic_rows.items() if r["model"].startswith("TileQueryModel::")}
    tile_query_rows={}
    if tile_queries is not None:
        tile_query_rows=verify_tile_queries(tile_queries,data,text,boundaries,native,semantic_rows)
    assert tile_query_models==set(tile_query_rows)
    assert not tile_query_models&set(machine_rows)
    clothing_query_rows={}
    if clothing_queries is not None:
        clothing_query_rows=verify_clothing_queries(clothing_queries,verified_provenance_closure,semantic_rows)
    assert clothing_query_models==set(clothing_query_rows)
    integer_normalize_copy_models = {a for a, row in semantic_rows.items()
                                     if row["model"].startswith("VectorIntegerNormalizeCopyModel::")}
    integer_normalize_copy_rows = {}
    if integer_normalize_copy is not None:
        integer_normalize_copy_rows = verify_integer_normalize_copy(
            integer_normalize_copy, data, boundaries, native, machine_rows, semantic_rows)
    assert integer_normalize_copy_models == set(integer_normalize_copy_rows)
    deque_distance_replay={a:dict(native_cases=16,fp_domain="") for a in deque_distance_models}
    deque_subtract_rows={}
    if deque_subtract is not None:
        assert bulk_facade_deque is not None
        from verify_deque_subtract import verify as verify_deque
        deque_subtract_rows=verify_deque(deque_subtract,bulk_facade_deque,semantic_rows,bulk_closed_rows,IMAGE_BASE)
    assert deque_subtract_models==set(deque_subtract_rows)
    avatar_pose_rows={}
    if avatar_pose is not None:
        assert bulk_recovery_retry is not None
        from verify_avatar_pose import verify as verify_pose
        avatar_pose_rows=verify_pose(avatar_pose,bulk_recovery_retry,data,semantic_rows,bulk_closed_rows,IMAGE_BASE)
    assert avatar_pose_models==set(avatar_pose_rows)
    tile_coordinate_rows={}
    if tile_coordinate is not None:
        assert bulk_pose_tile is not None
        from verify_tile_coordinate import verify as verify_tile_coord
        tile_coordinate_rows=verify_tile_coord(tile_coordinate,bulk_pose_tile,semantic_rows,bulk_closed_rows,IMAGE_BASE)
    assert tile_coordinate_models==set(tile_coordinate_rows)
    semantic_replay_rows={**vector_arithmetic_rows,**vector_geometry_rows,**vector_point_conversion_rows,**vector_integer_geometry_rows,**vector_integer_distance_rows,**vector_normalize_rows,**vector_integer_normalize_rows,**vector_small_integer_normalize_rows,**vector_normalize_copy_rows,**angle_normalize_rows,**recovered_geometry_rows,**avatar_tile_rows,**display_rows,**origin_ratio_rows,**scheduled_semantic_rows,**tile_query_rows,**clothing_query_rows,**deque_distance_replay,**integer_normalize_copy_rows,**deque_subtract_rows,**avatar_pose_rows,**tile_coordinate_rows,**broad_semantic_rows}
    semantic_compiled_replay_rows={**recovered_geometry_rows,**avatar_tile_rows,**display_rows,**origin_ratio_rows,**scheduled_semantic_rows,**tile_query_rows,**clothing_query_rows,**deque_distance_replay,**integer_normalize_copy_rows,**deque_subtract_rows,**avatar_pose_rows,**tile_coordinate_rows,**broad_semantic_rows}
    if vector_arithmetic_cpp_verified:
        semantic_compiled_replay_rows.update(vector_arithmetic_rows)
    if vector_geometry_cpp_verified:
        semantic_compiled_replay_rows.update(vector_geometry_rows)
    if vector_point_conversion_cpp_verified:
        semantic_compiled_replay_rows.update(vector_point_conversion_rows)
    if vector_integer_geometry_cpp_verified:
        semantic_compiled_replay_rows.update(vector_integer_geometry_rows)
    if vector_integer_distance_cpp_verified:
        semantic_compiled_replay_rows.update(vector_integer_distance_rows)
    if vector_normalize_cpp_verified:
        semantic_compiled_replay_rows.update(vector_normalize_rows)
    if vector_integer_normalize_cpp_verified:
        semantic_compiled_replay_rows.update(vector_integer_normalize_rows)
    if vector_small_integer_normalize_cpp_verified:
        semantic_compiled_replay_rows.update(vector_small_integer_normalize_rows)
    if vector_normalize_copy_cpp_verified:
        semantic_compiled_replay_rows.update(vector_normalize_copy_rows)
    if angle_normalize_cpp_verified:
        semantic_compiled_replay_rows.update(angle_normalize_rows)
    native_cpp_result=leaf/"native-cpp-result.txt"
    native_cpp_verified=False
    if native_cpp_result.is_file():
        assert native_cpp_result.read_text().strip()==f"{leaf_native_cases} direct native/compiled C++ fixture cases passed"
        native_cpp_verified=True
    ranges=collections.defaultdict(list)
    for r in tsv(meta["function-ranges.tsv"]):
        a=int(r["entry"],16)
        if a in native:
            start,end=int(r["start"],16),int(r["end_exclusive"],16)
            if start<end:
                ranges[a].append((start,end))
    graph={a:set() for a in native}
    edges=collections.Counter()
    read_bytes=0
    text_start=text[3]+IMAGE_BASE
    text_end=text_start+text[5]
    for entry,spans in ranges.items():
        for start,end in spans:
            lo=(max(start,text_start)+3)&~3
            hi=min(end,text_end)&~3
            if lo>=hi:
                continue
            off=text[4]+lo-text_start
            read_bytes+=hi-lo
            for i,(word,) in enumerate(struct.iter_unpack("<I",data[off:off+hi-lo])):
                pc=lo+4*i
                branch=branch_target(word,pc)
                if branch is None:
                    continue
                op,target=branch
                if op=="B":
                    # Exact known external entry only; not a proven tail call.
                    if target not in index or any(s<=target<e for s,e in spans):
                        continue
                kind=index[target]["section"] if target in index else "unknown"
                edges[(entry,target,op,kind)]+=1
                if kind=="text":
                    graph[entry].add(target)
    ids,groups,depth,reverse=components(graph)
    edge_counts=collections.Counter()
    unknown_counts=collections.Counter()
    for (a,b,op,kind),count in edges.items():
        edge_counts[a]+=count
        if kind=="unknown":
            unknown_counts[a]+=count
    out.mkdir(parents=True,exist_ok=False)
    if broad_semantic_rows:
        write_tsv(out/"semantic-family-addresses.tsv",["elf_va","model"],derived)
    fields=["ghidra_address","elf_va","name","scope","defined_symbol","symbol_extent_bytes",
            "baseline_body_bytes","baseline_status","baseline_warning","baseline_path",
            "range_status","range_candidate_path","control_status","control_candidate_path",
            "machine_lift","bulk_fixture_profile","conditional_global_binding","bulk_exact_image_read_bytes","bulk_full_read_set_bytes","bulk_fde_dependencies","bulk_object_bindings","bulk_function_pointer_bindings","bulk_synthetic_scalar_binding","bulk_primary_vtable","bulk_primary_virtual_sites","bulk_switch_table","bulk_switch_entries","native_oracle_cases","compiled_native_oracle_cases","native_budget_prefix_cases","closed_call_depth","closed_call_instruction_bound","closed_call_bound_kind","closed_call_local_binding","guarded_fp_domain","virtual_primary_vtable","virtual_dispatch_sites","indirect_dependency_source","indirect_dependency_targets","indirect_dependency_depth","indirect_dependency_instruction_bound","immutable_elf_data_verified","immutable_elf_data_read_bytes","guarded_fp_immutable_data_verified","guarded_fp_immutable_data_read_bytes","semantic_model","semantic_kind","semantic_conditional_global_binding","semantic_conditional_object_bindings","semantic_conditional_call_bindings","semantic_native_replay_cases","semantic_compiled_cpp_replay_cases","semantic_replay_source","semantic_replay_fp_domain","direct_native_callees",
            "direct_native_callers","direct_reference_sites","unknown_direct_sites",
            "scc_size","dependency_depth","next_review"]
    rows=[]
    for a,r in sorted(native.items()):
        va=a-IMAGE_BASE
        b=boundaries.get(a,{})
        name=b.get("symbol") or r["name"]
        k=f"{a:08x}"
        range_status=expanded.get(a,{}).get("status","")
        control_status=control_rows.get(a,{}).get("status","unattempted" if a in unattempted else "")
        sem=semantic_rows.get(a,{})
        rows.append({
            "ghidra_address":k,"elf_va":f"{va:08x}","name":name,"scope":scope(name),
            "defined_symbol":r["defined_symbol"],"symbol_extent_bytes":b.get("max_alias_size",""),
            "baseline_body_bytes":r["body_address_count"],"baseline_status":r["status"],
            "baseline_warning":r["warning"],
            "baseline_path":f"functions/{'ok' if r['status']=='exported' else 'failed'}/{k[:-3]}/{k}.jsonl",
            "range_status":range_status,
            "range_candidate_path":f"range-recovery/{k[:-3]}/{k}/candidate.c" if range_status=="candidate_c_exported" else "",
            "control_status":control_status,
            "control_candidate_path":f"functions/{k[:-3]}/{k}/candidate.c" if control_status in ("candidate_c_exported","verified_target_set_c_candidate") else "",
            "machine_lift":"terminal_breakpoint_exception_boundary" if a in terminal_break_rows else "exact_fpsr_effect_default_fpcr" if a in fpsr_effect_rows else ("bulk_closed_switch_table" if a in bulk_switch_rows else "bulk_closed_nested_primary_vtable" if a in bulk_nested_primary_rows else "bulk_closed_guarded_renderer_child" if a in bulk_renderer_child_rows else "bulk_closed_concrete_primary_target_set" if a in bulk_concrete_target_rows else "bulk_closed_embedded_primary_dispose" if a in bulk_embedded_dispose_rows else "bulk_closed_primary_vtable" if a in bulk_virtual_rows else "bulk_closed_object_binding" if a in bulk_object_names else "bulk_closed_tree" if a in bulk_tree_rows else "bulk_closed_global_binding" if a in bulk_global_rows else ("bulk_closed_fde_local_binding" if bulk_closed_local[a] else "bulk_closed_fde") if a in bulk_fde_rows else "bulk_closed_local_binding" if bulk_closed_local[a] else "bulk_closed") + ("_guarded_fp" if bulk_closed_fp[a] else "") if a in bulk_closed_rows else "bulk_seeded_guarded_fp" if a in bulk_fp_rows else ("closed_virtual_primary_binding"+("_guarded_fp" if virtual_fp[a] else "")) if a in virtual_rows else (("closed_call_local_binding" if call_local_binding[a] else "closed_call") + ("_guarded_fp" if call_guarded_fp[a] else "")) if a in call_rows and call_rows[a]["targets"] else "guarded_fp_standalone" if a in call_rows else "relocation_indirect_dependency" if a in indirect_rows else "generated" if a in leaf_rows else "",
            "bulk_fixture_profile":"terminal_brk_pre_handler_no_return" if a in terminal_break_rows else "fpsr_all_masks_default_fpcr" if a in fpsr_effect_rows else "nested_primary_exact_receiver" if a in bulk_nested_primary_rows else bulk_closed_rows[a]["bulk_fixture_profile"] if a in bulk_closed_rows else "normal_fp" if a in bulk_fp_rows else "",
            "conditional_global_binding":"g_pApp" if a in bulk_global_rows else "",
            "bulk_exact_image_read_bytes":bulk_provenance_readonly.get(a,bulk_fde_readonly.get(a,bulk_new_readonly.get(a,""))),
            "bulk_full_read_set_bytes":bulk_provenance_read_counts.get(a,bulk_fde_read_counts.get(a,bulk_new_reads.get(a,""))),
            "bulk_fde_dependencies":bulk_fde_rows.get(a,bulk_new_fde.get(a,"")),
            "bulk_object_bindings":",".join(bulk_object_names.get(a,[])),
            "bulk_function_pointer_bindings":",".join(bulk_function_pointer_names.get(a,[])),
            "bulk_synthetic_scalar_binding":int(a in bulk_scalar_roots) if a in bulk_object_names else "",
            "bulk_primary_vtable":f'{bulk_virtual_rows[a]["address_point"]:08x}' if a in bulk_virtual_rows else "",
            "bulk_primary_virtual_sites":bulk_virtual_rows.get(a,{}).get("sites",""),
            "bulk_switch_table":f'{bulk_switch_rows[a]["table_va"]:08x}' if a in bulk_switch_rows else "",
            "bulk_switch_entries":bulk_switch_rows[a]["limit"]+1 if a in bulk_switch_rows else "",
            "semantic_conditional_global_binding":"g_pApp" if a in (avatar_tile_global|tile_coordinate_models) or broad_semantic_rows.get(a,{}).get("conditional_global") else "",
            "semantic_conditional_call_bindings":",".join(tile_query_rows.get(a,{}).get("callbacks",[])+broad_semantic_rows.get(a,{}).get("callbacks",[])),
            "semantic_conditional_object_bindings":",".join(display_rows.get(a,{}).get("conditional_objects",[])+broad_semantic_rows.get(a,{}).get("conditional_objects",[])),
            "native_oracle_cases":oracle.get(a,""),"compiled_native_oracle_cases":oracle.get(a,"") if native_cpp_verified or a in call_rows or a in virtual_rows or a in indirect_rows or a in bulk_fp_rows or a in bulk_closed_rows or a in fpsr_effect_rows or a in terminal_break_rows else "",
            "native_budget_prefix_cases":prefixes.get(a,""),
            "closed_call_depth":machine_rows.get(a,{}).get("depth","") if a in call_rows or a in virtual_rows or a in bulk_closed_rows else "",
            "closed_call_instruction_bound":machine_rows.get(a,{}).get("expanded_instruction_bound","") if a in call_rows or a in virtual_rows or a in bulk_closed_rows else "",
            "closed_call_bound_kind":("dynamic_execution_cap" if machine_rows[a].get("contains_internal_loop") else "static_expanded_upper_bound") if a in call_rows or a in virtual_rows or a in bulk_closed_rows else "",
            "closed_call_local_binding":int(bulk_closed_local[a]) if a in bulk_closed_rows else int(call_local_binding[a]) if a in call_rows else "",
            "guarded_fp_domain":1 if a in fpsr_effect_rows else int(bulk_closed_fp[a]) if a in bulk_closed_rows else 1 if a in bulk_fp_rows else int(virtual_fp[a]) if a in virtual_rows else int(call_guarded_fp[a]) if a in call_rows else "",
            "virtual_primary_vtable":virtual_bindings.get(a,""),
            "virtual_dispatch_sites":virtual_rows.get(a,{}).get("virtual_sites",""),
            "indirect_dependency_source":("fde_direct_target" if indirect_rows[a]["kind"]=="eh_frame" else "plt_symbol_fde" if indirect_rows[a]["kind"]=="text" else "indirect_root") if a in indirect_rows else "",
            "indirect_dependency_targets":",".join(f"{target:08x}" for target in indirect_rows[a]["targets"]) if a in indirect_rows else "",
            "indirect_dependency_depth":indirect_rows[a].get("depth","") if a in indirect_rows else "",
            "indirect_dependency_instruction_bound":indirect_rows[a].get("expanded_instruction_bound","") if a in indirect_rows else "",
            "immutable_elf_data_verified":int(a in immutable_data) if a in leaf_rows else "",
            "immutable_elf_data_read_bytes":immutable_data.get(a,""),
            "guarded_fp_immutable_data_verified":int(a in fp_immutable_data) if a in call_rows and call_guarded_fp[a] else "",
            "guarded_fp_immutable_data_read_bytes":fp_immutable_data.get(a,""),
            "semantic_model":sem.get("model",""),
            "semantic_native_replay_cases":semantic_replay_rows.get(a,{}).get("native_cases",""),
            "semantic_compiled_cpp_replay_cases":semantic_compiled_replay_rows.get(a,{}).get("native_cases",""),
            "semantic_replay_source":"unicorn_original_bounded_closure_or_concrete_dispatch_and_independent_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_incremental_frontier") else "unicorn_original_recursive_tree_copy_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_copy_bulk") else "unicorn_original_rotated_hand_geometry_synthetic_host_trig_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_hand_rotation") else "unicorn_original_parameterized_avatar_map_and_item_bounds_synthetic_malloc_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_parameterized") else "unicorn_original_typed_job_and_virtual_destructor_forwarding_synthetic_teardown_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_destructor_forwarding") else "unicorn_original_tree_node_clone_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_clone_bulk") else "unicorn_original_vector_copy_and_storage_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_copy_bulk") else "unicorn_original_tree_clear_and_header_reset_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_clear_bulk") else "unicorn_original_direct_recursive_erase_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_direct_erase") else "unicorn_original_numeric_tree_insert_FDE_rebalance_synthetic_allocation_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_insert_bulk") else "unicorn_original_tagged_slot_empty_tracking_vector_growth_synthetic_malloc_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_boost_tracked_slot") else "unicorn_original_vector_range_erase_explicit_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_range_erase") else "unicorn_original_tree_erase_bulk_explicit_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_erase_bulk") else "unicorn_original_deleting_wrapper_bulk_explicit_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_deleting_wrapper_bulk") else "unicorn_original_tree_create_bulk_explicit_typed_boundaries_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_tree_create_bulk") else "unicorn_original_iterator_copy_closure_with_explicit_synthetic_assignment_or_memmove_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_iterator_copy_bulk") else "unicorn_original_tagged_inline_Boost_assignment_move_swap_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_boost_inline_assignment") else "unicorn_original_numeric_RB_tree_find_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_numeric_tree_find") else "unicorn_original_avatar_map_and_original_FDE_RB_tree_closure_with_synthetic_malloc_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_tree_construction") else "unicorn_original_finite_avatar_transform_and_length_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_transform") else "unicorn_original_initialized_particle_pool_or_finite_position_clamp_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_game_render_state_models") else "unicorn_original_empty_String_and_concrete_HttpResponse_construction_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_http_default_construction") else "unicorn_original_HttpResponse_AsyncResult_allocation_and_adoption_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_http_async_construction") else "unicorn_original_initialized_Facade_and_null_populations_header_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_facade_construction") else "unicorn_original_typed_JobUbiservicesCall_reference_base_construction_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_ubiservices_call_constructors") else "unicorn_original_Facade_copy_and_population_refresh_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_facade_copy_construction") else "unicorn_original_typed_JobUbiservicesCall_copy_base_construction_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_ubiservices_copy_constructors") else "unicorn_original_typed_empty_container_storage_and_concrete_RefCountedObject_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_typed_async_storage") else "unicorn_original_typed_AsyncResult_allocation_and_atomic_adoption_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_typed_async_construction") else "unicorn_original_RootObject_delete_and_concrete_owned_CriticalSection_release_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_root_delete_chains") else "unicorn_original_COW_sentinel_and_nonterminal_atomic_copy_disposal_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_custom_cow_string_families") else "unicorn_original_small_COW_allocation_and_bounded_string_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_custom_string_allocation") else "unicorn_original_concrete_Surface_control_construction_with_synthetic_malloc_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_surface_construction") else "unicorn_original_String_ErrorDetails_COW_construction_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_string_error_constructors") else "unicorn_original_AsyncResultBase_private_allocation_and_pthread_initialization_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_async_private_construction") else "unicorn_original_typed_JobAsyncWait_constructor_and_allocating_wait_state_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_async_wait_constructors") else "unicorn_original_JobAsync_nonterminal_destructor_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_async_destructors") else "unicorn_original_JobAsync_constructor_default_Step_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_job_async_constructors") else "unicorn_original_typed_direct_member_callback_leaf_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_boost_member_invokers") else "unicorn_original_game_destructor_and_owned_region_release_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_game_destructor_chains") else "unicorn_original_mutex_constructor_with_synthetic_pthread_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_critical_section_constructors") else "unicorn_original_typed_reference_reset_and_allocator_accounting_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_typed_free_reference_families") else "unicorn_original_trivial_copy_forwarding_and_memmove_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_trivial_copy_forwarders") else "unicorn_original_allocator_and_pointer_copy_loop_with_explicit_construct_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocate_copy_pointer_families") else "unicorn_original_copy_constructor_and_atomic_increment_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_async_result_copy_families") else "unicorn_original_allocator_and_iterator_copy_loop_with_explicit_construct_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocate_copy_iterator_families") else "unicorn_original_concrete_nondeleting_base_vptr_chain_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_base_destructors") else "unicorn_original_refcounted_vector_member_and_allocator_closure_with_explicit_trait_destroy_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_vector_destructors") else "unicorn_original_smartptr_atomic_exchange_and_nonterminal_reference_release_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_smartptr_destructors") else "unicorn_original_async_result_null_parent_and_nonterminal_atomic_release_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_async_result_destructors") else "unicorn_original_element_iteration_and_optional_allocator_closure_with_explicit_trait_destroy_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_element_destruction_families") else "unicorn_original_background_sound_and_owned_buffer_destructor_closure_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_background_vector_delete_families") else "unicorn_original_copy_loop_and_forwarder_with_explicit_normal_return_assignment_or_memmove_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_copy_loop_families") else "unicorn_original_avatar_logic_overlay_replacement_destructor_and_tree_closure_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_extra_deleting_families") else "unicorn_original_remaining_custom_allocator_argument_dataflow_and_allocation_closure_with_synthetic_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocation_final_families") else "unicorn_original_vector_base_capacity_and_deallocation_closure_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_base_destruction_families") else "unicorn_original_allocator_stride_8_16_48_and_vector_allocation_with_synthetic_heap_and_lock_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocation_growth_families") else "unicorn_original_affine_container_and_vector_allocation_with_synthetic_heap_and_lock_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocation_extension_families") else "unicorn_original_avatar_clothing_end_store_and_exact_virtual_entry_boundary_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_clothing_end_families") else "unicorn_original_nonthrowing_vector_capacity_size_and_allocator_limit_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_capacity_families") else "unicorn_original_vector_deallocate_and_exact_allocator_closure_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_vector_deallocation_families") else "unicorn_original_allocator_header_and_accounting_with_bounded_synthetic_heap_and_lock_imports_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocator_families") else "unicorn_original_smartptr_atomic_copy_and_nonterminal_release_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_smartptr_assignment_families") else "unicorn_original_boost_functor_manager_with_exact_RTTI_and_bounded_synthetic_strcmp_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_boost_functor_managers") else "unicorn_original_avatar_deleting_destructor_and_tree_closure_with_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_avatar_deleting_families") else "unicorn_original_RTTI_make_shared_tag_with_bounded_synthetic_strcmp_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_bulk_deleter") else "unicorn_original_atomic_SmartPtr_release_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_bulk_smartptr") else "unicorn_original_JSON_COW_tree_dispose_with_exact_sentinel_and_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_json_cow_dispose") else "unicorn_original_inherited_thread_base_dispose_with_nonterminal_reference_count_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_thread_base_dispose") else "unicorn_original_inline_nonterminal_shared_dispose_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_inline_shared_dispose") else "unicorn_original_nonterminal_shared_state_dispose_with_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_shared_state_dispose") else "unicorn_original_RiftWings_recursive_tree_disposal_closure_with_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_rift_tree_dispose") else "unicorn_original_dual_vptr_disposal_closure_with_secondary_header_RTTI_and_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_dual_vptr_dispose") else "unicorn_original_multi_state_disposal_closure_with_exact_vtable_relocations_and_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_multi_state_dispose") else "unicorn_original_concrete_file_read_closure_with_explicit_synthetic_fread_delivery_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_file_read") else "unicorn_original_simd_state_destructor_closure_with_exact_vtable_relocations_and_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_simd_state_dispose") else "unicorn_original_scalar_state_destructor_closure_with_exact_vtable_relocations_and_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_state_dispose") else "unicorn_original_closure_with_explicit_synthetic_rand_response_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_rng") else "unicorn_original_growth_closure_with_synthetic_malloc_free_and_exact_85_byte_memcpy_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_growth") and broad_semantic_rows.get(a,{}).get("conditional_memcpy") else "unicorn_original_growth_closure_with_synthetic_malloc_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_growth") else "unicorn_original_closure_with_synthetic_malloc_and_exact_85_byte_memcpy_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_memcpy") and broad_semantic_rows.get(a,{}).get("conditional_allocator") else "unicorn_original_closure_with_exact_85_byte_synthetic_memcpy_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_memcpy") else "unicorn_original_nonterminal_release_delete_closure_with_ordered_synthetic_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_particle_ownership") else "unicorn_original_FDE_hook_unhook_new_delete_closure_with_synthetic_malloc_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_list_reorder") else "unicorn_original_FDE_unlink_delete_closure_with_synthetic_ordered_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_list_free") else "unicorn_original_closure_with_synthetic_scalar_math_returns_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_external_math") else "unicorn_original_new_delete_closure_with_synthetic_malloc_free_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_allocator") else "unicorn_original_forwarding_body_with_synthetic_callback_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("conditional_boundary") else "unicorn_original_body_with_synthetic_fmod_callback_and_compiled_cpp" if a in angle_normalize_models else "unicorn_original_body_with_synthetic_callbacks_and_compiled_cpp" if a in tile_query_models else "unicorn_original_locally_bound_closure_and_compiled_cpp" if a in (clothing_query_models|deque_distance_models|deque_subtract_models|avatar_pose_models|tile_coordinate_models) else "unicorn_original_locally_bound_game_state_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("game_state_local_closure") else "unicorn_original_locally_bound_matrix_closure_and_compiled_cpp" if broad_semantic_rows.get(a,{}).get("matrix_local_closure") else "unicorn_original_body_and_compiled_cpp" if a in semantic_replay_rows else "",
            "semantic_replay_fp_domain":semantic_replay_rows.get(a,{}).get("fp_domain",""),
            "semantic_kind":"conditional_verified_incremental_frontier" if broad_semantic_rows.get(a,{}).get("conditional_incremental_frontier") else "conditional_tree_copy_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_copy_bulk") else "conditional_avatar_hand_rotation_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_hand_rotation") else "conditional_avatar_parameterized_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_parameterized") else "conditional_job_destructor_forwarding_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_destructor_forwarding") else "conditional_tree_clone_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_clone_bulk") else "conditional_vector_copy_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_copy_bulk") else "conditional_tree_clear_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_clear_bulk") else "conditional_tree_direct_erase_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_direct_erase") else "conditional_tree_insert_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_insert_bulk") else "conditional_boost_tracked_slot_boundary" if broad_semantic_rows.get(a,{}).get("conditional_boost_tracked_slot") else "conditional_vector_range_erase_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_range_erase") else "conditional_tree_erase_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_erase_bulk") else "conditional_deleting_wrapper_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_deleting_wrapper_bulk") else "conditional_tree_create_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_tree_create_bulk") else "conditional_iterator_copy_bulk_boundary" if broad_semantic_rows.get(a,{}).get("conditional_iterator_copy_bulk") else "conditional_boost_inline_assignment_boundary" if broad_semantic_rows.get(a,{}).get("conditional_boost_inline_assignment") else "conditional_numeric_tree_find_boundary" if broad_semantic_rows.get(a,{}).get("conditional_numeric_tree_find") else "conditional_avatar_tree_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_tree_construction") else "conditional_avatar_transform_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_transform") else "conditional_game_render_state_boundary" if broad_semantic_rows.get(a,{}).get("conditional_game_render_state_models") else "conditional_http_default_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_http_default_construction") else "conditional_http_async_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_http_async_construction") else "conditional_facade_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_facade_construction") else "conditional_job_ubiservices_call_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_ubiservices_call_constructors") else "conditional_facade_copy_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_facade_copy_construction") else "conditional_job_ubiservices_copy_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_ubiservices_copy_constructors") else "conditional_typed_async_storage_boundary" if broad_semantic_rows.get(a,{}).get("conditional_typed_async_storage") else "conditional_typed_async_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_typed_async_construction") else "conditional_root_delete_chains_boundary" if broad_semantic_rows.get(a,{}).get("conditional_root_delete_chains") else "conditional_custom_cow_string_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_custom_cow_string_families") else "conditional_custom_string_allocation_boundary" if broad_semantic_rows.get(a,{}).get("conditional_custom_string_allocation") else "conditional_surface_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_surface_construction") else "conditional_string_error_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_string_error_constructors") else "conditional_async_private_construction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_async_private_construction") else "conditional_job_async_wait_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_async_wait_constructors") else "conditional_job_async_destructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_async_destructors") else "conditional_job_async_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_job_async_constructors") else "conditional_boost_member_invokers_boundary" if broad_semantic_rows.get(a,{}).get("conditional_boost_member_invokers") else "conditional_game_destructor_chains_boundary" if broad_semantic_rows.get(a,{}).get("conditional_game_destructor_chains") else "conditional_critical_section_constructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_critical_section_constructors") else "conditional_typed_free_reference_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_typed_free_reference_families") else "conditional_trivial_copy_forwarders_boundary" if broad_semantic_rows.get(a,{}).get("conditional_trivial_copy_forwarders") else "conditional_allocate_copy_pointer_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocate_copy_pointer_families") else "conditional_async_result_copy_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_async_result_copy_families") else "conditional_allocate_copy_iterator_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocate_copy_iterator_families") else "conditional_refcounted_base_destructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_base_destructors") else "conditional_refcounted_vector_destructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_vector_destructors") else "conditional_refcounted_smartptr_destructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_refcounted_smartptr_destructors") else "conditional_async_result_destructors_boundary" if broad_semantic_rows.get(a,{}).get("conditional_async_result_destructors") else "conditional_vector_element_destruction_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_element_destruction_families") else "conditional_background_owned_buffer_destruction" if broad_semantic_rows.get(a,{}).get("conditional_background_vector_delete_families") else "conditional_copy_loop_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_copy_loop_families") else "conditional_avatar_extra_deleting_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_extra_deleting_families") else "conditional_allocation_final_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocation_final_families") else "conditional_vector_base_destruction_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_base_destruction_families") else "conditional_allocation_growth_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocation_growth_families") else "conditional_allocation_extension_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocation_extension_families") else "conditional_avatar_clothing_end_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_clothing_end_families") else "conditional_vector_capacity_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_capacity_families") else "conditional_vector_deallocation_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_vector_deallocation_families") else "conditional_allocator_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocator_families") else "conditional_smartptr_assignment_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_smartptr_assignment_families") else "conditional_boost_functor_managers_boundary" if broad_semantic_rows.get(a,{}).get("conditional_boost_functor_managers") else "conditional_avatar_deleting_families_boundary" if broad_semantic_rows.get(a,{}).get("conditional_avatar_deleting_families") else "conditional_bulk_make_shared_deleter_boundary" if broad_semantic_rows.get(a,{}).get("conditional_bulk_deleter") else "conditional_bulk_nonterminal_smartptr_boundary" if broad_semantic_rows.get(a,{}).get("conditional_bulk_smartptr") else "conditional_json_cow_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_json_cow_dispose") else "conditional_thread_base_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_thread_base_dispose") else "conditional_inline_shared_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_inline_shared_dispose") else "conditional_shared_state_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_shared_state_dispose") else "conditional_rift_tree_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_rift_tree_dispose") else "conditional_dual_vptr_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_dual_vptr_dispose") else "conditional_multi_state_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_multi_state_dispose") else "conditional_file_read_boundary" if broad_semantic_rows.get(a,{}).get("conditional_file_read") else "conditional_simd_state_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_simd_state_dispose") else "conditional_scalar_state_dispose_boundary" if broad_semantic_rows.get(a,{}).get("conditional_state_dispose") else "conditional_rng_boundary" if broad_semantic_rows.get(a,{}).get("conditional_rng") else "conditional_allocator_memcpy_growth_boundary" if broad_semantic_rows.get(a,{}).get("conditional_growth") and broad_semantic_rows.get(a,{}).get("conditional_memcpy") else "conditional_allocator_growth_boundary" if broad_semantic_rows.get(a,{}).get("conditional_growth") else "conditional_allocator_memcpy_boundary" if broad_semantic_rows.get(a,{}).get("conditional_memcpy") and broad_semantic_rows.get(a,{}).get("conditional_allocator") else "conditional_memcpy_boundary" if broad_semantic_rows.get(a,{}).get("conditional_memcpy") else "conditional_particle_ownership_release_boundary" if broad_semantic_rows.get(a,{}).get("conditional_particle_ownership") else "conditional_list_node_replacement_boundary" if broad_semantic_rows.get(a,{}).get("conditional_list_reorder") else "conditional_list_unlink_free_boundary" if broad_semantic_rows.get(a,{}).get("conditional_list_free") else "conditional_external_scalar_math" if broad_semantic_rows.get(a,{}).get("conditional_external_math") else "conditional_allocator_boundary" if broad_semantic_rows.get(a,{}).get("conditional_allocator") else "conditional_forwarding_boundary" if broad_semantic_rows.get(a,{}).get("conditional_boundary") else "bounded_original_body_intrinsic" if broad_semantic_rows.get(a,{}).get("bounded_intrinsic") else "conditional_game_state_local_closure" if broad_semantic_rows.get(a,{}).get("game_state_local_closure") else "independent_leaf_family" if a in broad_semantic_rows else "tile_coordinate" if a in tile_coordinate_models else "avatar_pose" if a in avatar_pose_models else "clothing_query" if a in clothing_query_models else "tile_query_with_callbacks" if a in tile_query_models else "angle_normalize" if a in angle_normalize_models else "scheduled_switch" if a in scheduled_semantic_models else "origin_ratio" if a in origin_ratio_models else "display_coordinate" if a in display_models else "avatar_tile_field_effect" if a in avatar_tile_models else "recovered_geometry" if a in recovered_geometry_models else "vector_integer_normalize_copy" if a in integer_normalize_copy_models else "vector_normalize_copy" if a in vector_normalize_copy_models else "vector_small_integer_normalize" if a in vector_small_integer_normalize_models else "vector_integer_normalize" if a in vector_integer_normalize_models else "vector_normalize" if a in vector_normalize_models else "vector_integer_distance" if a in vector_integer_distance_models else "vector_integer_geometry" if a in vector_integer_geometry_models else "vector_point_conversion" if a in vector_point_conversion_models else "vector_geometry" if a in vector_geometry_models else "vector_arithmetic" if a in vector_arithmetic_models else "standard_library_helper" if a in library_models else "avatar_render_property" if a in avatar_models else "typed_matrix" if a in matrix_models else "immutable_property" if a in immutable_property_models else "core_read_field" if a in core_read_models else "core_write_field" if a in core_write_models else "item_id_predicate" if a in item_id_models else "guarded_font_particle" if a in font_particle_models else "vector_query" if a in vector_query_models else "guarded_math_rounding" if a in math_rounding_models else "avatar_camera_field_effect" if a in avatar_camera_models else "guarded_indexed_fp_method" if a in indexed_fp_models else "world_state_field_effect" if a in world_state_models else "avatar_state_field_effect" if a in avatar_state_models else "immutable_guarded_math" if a in immutable_math_models else "immutable_pixel_unpack" if a in pixel_unpack_models else "other_named_semantic_model" if sem else "",
            "direct_native_callees":len(graph[a]),"direct_native_callers":len(reverse[a]),
            "direct_reference_sites":edge_counts[a],"unknown_direct_sites":unknown_counts[a],
            "scc_size":len(groups[ids[a]]),"dependency_depth":depth[ids[a]],
            "next_review":"semantic_abi_validation" if sem else "type_and_named_source" if a in machine_rows else "semantic_lift"})
    write_tsv(out/"native-functions.tsv",fields,rows)
    write_tsv(out/"direct-edges.tsv",["caller","target","instruction","target_section","sites"],
        (dict(caller=f"{a:08x}",target=f"{b:08x}",instruction=op,target_section=kind,sites=n)
         for (a,b,op,kind),n in sorted(edges.items())))
    by_scope=collections.defaultdict(list)
    for r in rows:
        by_scope[r["scope"]].append(r)
    module_rows=[]
    for name,group in sorted(by_scope.items(),key=lambda kv:(-len(kv[1]),kv[0])):
        module_rows.append(dict(scope=name,native_entries=len(group),
            defined_symbols=sum(r["defined_symbol"]=="1" for r in group),
            machine_lifts=sum(bool(r["machine_lift"]) for r in group),
            semantic_models=sum(bool(r["semantic_model"]) for r in group),
            baseline_assigned_bytes=sum(int(r["baseline_body_bytes"]) for r in group)))
    write_tsv(out/"scope-inventory.tsv",list(module_rows[0]),module_rows)
    queue=sorted((r for r in rows if not r["semantic_model"]),
        key=lambda r:(r["next_review"]!="type_and_named_source",r["dependency_depth"],
                      r["scc_size"],-r["direct_native_callers"],int(r["baseline_body_bytes"]),
                      r["ghidra_address"]))
    write_tsv(out/"reconstruction-queue.tsv",fields,queue)
    # First three larger manually identified audio/music functions; then
    # tractable non-leaf entries in related classes and frequently used core.
    by_va={int(r["elf_va"],16):r for r in rows}
    explicit=[by_va[v] for v in NEXT if not by_va[v]['semantic_model']]
    scopes={"AudioManagerAndroid","WorldRenderer","GameLogicComponent","BaseApp","Variant","CL_Vec2","WorldTileMap","Tile","TileExtra"}
    candidates=[r for r in queue if r["scope"] in scopes and r["defined_symbol"]=="1"
        and not r["machine_lift"] and 4<=int(r["symbol_extent_bytes"] or 0)<=1024
        and int(r["elf_va"],16) not in NEXT]
    # Balanced selection across classes, not simply the largest class.
    per_scope=collections.defaultdict(collections.deque)
    for r in candidates:
        per_scope[r["scope"]].append(r)
    selected=list(explicit)
    while len(selected)<100 and any(per_scope.values()):
        for name in sorted(per_scope):
            if per_scope[name] and len(selected)<100:
                selected.append(per_scope[name].popleft())
    write_tsv(out/"next-evidence-batch.tsv",fields,selected)
    unique_modeled=set(machine_rows)|set(semantic_rows)
    summary={
        "elf_sha256":SHA,"baseline_artifact":BASE,"native_text_entries":len(native),
        "defined_dynamic_starts":len(symbols),"plt_entries":sum(r["section"]=="plt" for r in index.values()),
        "external_placeholders":sum(r["section"]=="outside_executable_sections" for r in index.values()),
        "baseline_text_exports":sum(r["status"]=="exported" for r in native.values()),
        "baseline_text_failures":sum(r["status"]!="exported" for r in native.values()),
        "machine_lifts":len(machine_rows),"machine_lift_bytes":leaf_report["lifted_instruction_bytes"]+call_report.get("lifted_instruction_bytes",0)+virtual_report.get("lifted_instruction_bytes",0)+indirect_report.get("lifted_instruction_bytes",0)+sum(row["size"] for row in bulk_fp_rows.values())+sum(row["size"] for row in bulk_closed_rows.values())+sum(row["size"] for row in fpsr_effect_rows.values())+sum(row["size"] for row in terminal_break_rows.values()),
        "terminal_breakpoint_models":len(terminal_break_rows),"terminal_breakpoint_native_cases":sum(terminal_break_cases.values()),
        "returning_machine_lifts":len(machine_rows)-len(terminal_break_rows),
        "fpsr_effect_models":len(fpsr_effect_rows),"fpsr_effect_native_cases":sum(fpsr_effect_cases.values()),
        "fpsr_effect_exact_executable_literal_read_bytes":sum(row["exact_literal_read_bytes"] for row in fpsr_effect_rows.values()),
        "bulk_closed_models":len(bulk_closed_rows),"bulk_closed_native_cases":2*(len(bulk_closed_rows)-len(bulk_switch_rows)-len(bulk_renderer_child_rows)-len(bulk_concrete_target_rows))+sum(bulk_switch_cases.values())+sum(bulk_renderer_child_cases.values())+sum(bulk_concrete_target_cases.values()),
        "bulk_targeted_recovery_models":recovery_count,"bulk_targeted_recovery_native_cases":2*recovery_count,
        "bulk_function_pointer_binding_models":len(bulk_function_pointer_names),
        "bulk_range_recovery_models":range_recovery_count,
        "bulk_range_recovery_native_cases":2*range_recovery_count,
        "bulk_immutable_retry_models":bulk_retry_count,"bulk_immutable_retry_considered":bulk_retry_considered,
        "bulk_switch_models":len(bulk_switch_rows),"bulk_switch_native_cases":sum(bulk_switch_cases.values()),
        "bulk_memory_selector_switch_models":len(bulk_memory_selector_switch_rows),
        "bulk_memory_selector_switch_native_cases":sum(bulk_switch_cases[a] for a in bulk_memory_selector_switch_rows),
        "bulk_scheduled_switch_models":len(bulk_scheduled_switch_rows),
        "bulk_scheduled_switch_native_cases":sum(bulk_switch_cases[a] for a in bulk_scheduled_switch_rows),
        "bulk_object_tree_models":bulk_object_count,"bulk_object_tree_considered":bulk_object_considered,
        "bulk_object_binding_models":len(bulk_object_names),"bulk_tree_fixture_models":len(bulk_tree_rows),
        "bulk_synthetic_scalar_models":len(bulk_scalar_roots),
        "bulk_nested_primary_vtable_models":len(bulk_nested_primary_rows),
        "bulk_nested_primary_vtable_native_cases":2*len(bulk_nested_primary_rows),
        "bulk_renderer_child_models":len(bulk_renderer_child_rows),
        "bulk_renderer_child_native_cases":sum(bulk_renderer_child_cases.values()),
        "bulk_concrete_primary_target_set_models":len(bulk_concrete_target_rows),
        "bulk_concrete_primary_target_set_native_cases":sum(bulk_concrete_target_cases.values()),
        "bulk_embedded_primary_dispose_models":len(bulk_embedded_dispose_rows),
        "bulk_embedded_primary_dispose_native_cases":2*len(bulk_embedded_dispose_rows),
        "bulk_forward_primary_vtable_models":len(bulk_virtual_rows)-len(bulk_nested_primary_rows)-len(bulk_renderer_child_rows)-len(bulk_concrete_target_rows)-len(bulk_embedded_dispose_rows),"bulk_forward_primary_vtable_considered":bulk_virtual_considered,
        "bulk_forward_primary_vtable_sites":sum(r["sites"] for a,r in bulk_virtual_rows.items() if a not in bulk_nested_primary_rows and a not in bulk_renderer_child_rows and a not in bulk_concrete_target_rows and a not in bulk_embedded_dispose_rows),
        "bulk_object_virtual_read_set_models":len(bulk_new_reads),"bulk_object_virtual_actual_immutable_models":len(bulk_new_readonly),
        "bulk_object_virtual_actual_immutable_native_cases":2*(len(bulk_new_readonly)-len(bulk_switch_rows)),
        "bulk_switch_actual_table_read_cases":sum(n-2 for n in bulk_switch_cases.values()),
        "bulk_object_virtual_fde_dependencies":len(bulk_new_fde_dependencies),
        "bulk_fde_models":len(bulk_fde_rows),"bulk_fde_considered":bulk_fde_considered,
        "bulk_fde_distinct_dependency_extents":len(bulk_fde_dependencies),
        "bulk_fde_full_read_set_models":len(bulk_fde_read_counts),"bulk_fde_actual_immutable_models":len(bulk_fde_readonly),
        "bulk_fde_actual_immutable_native_cases":2*len(bulk_fde_readonly),
        "bulk_provenance_models":bulk_closed_report.get("provenance_accepted",0),
        "bulk_provenance_considered":bulk_closed_report.get("provenance_considered",0),
        "bulk_provenance_full_read_set_models":len(bulk_provenance_read_counts),
        "bulk_provenance_actual_immutable_models":len(bulk_provenance_readonly),
        "bulk_global_models":bulk_closed_report.get("global_accepted",0),"bulk_global_considered":bulk_closed_report.get("global_considered",0),
        "bulk_global_native_cases":2*len(bulk_global_rows),
        "bulk_integer_simd_models":bulk_closed_report.get("integer_simd_accepted",0),
        "bulk_aligned_models":bulk_closed_report.get("aligned_accepted",0),"bulk_aligned_considered":bulk_closed_report.get("aligned_considered",0),
        "bulk_simd_considered":bulk_closed_report.get("simd_considered",0),"bulk_simd_models":bulk_closed_report.get("simd_accepted",0),
        "bulk_extended_considered":bulk_closed_report.get("extended_considered",0),"bulk_extended_models":bulk_closed_report.get("extended_accepted",0),
        "bulk_closed_considered":bulk_closed_report.get("considered",0),"bulk_closed_closure_functions":bulk_closed_report.get("closure_functions",0),
        "bulk_closed_local_binding_models":sum(bulk_closed_local.values()),"bulk_closed_guarded_fp_models":sum(bulk_closed_fp.values()),
        "bulk_seeded_guarded_fp_models":len(bulk_fp_rows),"bulk_seeded_guarded_fp_native_cases":2*len(bulk_fp_rows),
        "bulk_seeded_guarded_fp_considered":bulk_fp_report.get("considered",0),
        "relocation_indirect_dependency_models":len(indirect_rows),
        "relocation_fde_dependency_models":sum(row["kind"]=="eh_frame" for row in indirect_rows.values()),
        "relocation_plt_symbol_fde_models":sum(row["kind"]=="text" for row in indirect_rows.values()),
        "relocation_indirect_root_models":sum(row["kind"]=="indirect" for row in indirect_rows.values()),
        "relocation_indirect_native_cases":indirect_report.get("native_cases_passed",0),
        "relocation_indirect_closure_functions":indirect_report.get("closure_functions",0),
        "relocation_indirect_structurally_closed_roots":indirect_report.get("structurally_closed_roots",0),
        "leaf_machine_lifts":len(leaf_rows),"leaf_machine_oracle_both_cases":leaf_both_cases,
        "extended_leaf_models":len(extended_leaf),
        "extended_leaf_both_cases":sum(oracle[a]==2 for a in extended_leaf),
        "extended_leaf_one_case":sum(oracle[a]==1 for a in extended_leaf),
        "extended_leaf_no_complete_case":sum(oracle[a]==0 for a in extended_leaf),
        "extended_leaf_native_cases":sum(oracle[a] for a in extended_leaf),
        "extended_leaf_budget_prefix_cases":sum(prefixes[a] for a in extended_leaf),
        "call_pipeline_machine_lifts":len(call_rows),
        "closed_call_machine_lifts":sum(bool(row["targets"]) for row in call_rows.values()),"closed_call_local_binding_models":sum(call_local_binding.values()),
        "closed_call_native_cases":2*sum(bool(row["targets"]) for row in call_rows.values()),"call_pipeline_native_cases":2*len(call_rows),"closed_call_closure_functions":call_report.get("closure_functions",0),
        "guarded_fp_machine_models":sum(call_guarded_fp.values())+sum(virtual_fp.values())+len(bulk_fp_rows)+sum(bulk_closed_fp.values()),
        "virtual_primary_binding_models":len(virtual_rows),"virtual_primary_native_cases":2*len(virtual_rows),
        "virtual_primary_guarded_fp_models":sum(virtual_fp.values()),
        "virtual_primary_dispatch_sites":sum(row["virtual_sites"] for row in virtual_rows.values()),
        "unique_modeled_without_virtual_binding":len(set(leaf_rows)|set(call_rows)|set(indirect_rows)|set(semantic_rows)|set(bulk_fp_rows)|set(fpsr_effect_rows)|set(terminal_break_rows)|(set(bulk_closed_rows)-set(bulk_virtual_rows))),
        "immutable_elf_data_verified_models":len(immutable_data),
        "immutable_elf_data_extra_native_cases":2*len(immutable_data),
        "guarded_fp_immutable_data_verified_models":len(fp_immutable_data),
        "guarded_fp_immutable_data_extra_native_cases":2*len(fp_immutable_data),
        "all_actual_immutable_data_verified_models":len(set(immutable_data)|set(fp_immutable_data)|set(bulk_provenance_readonly)|set(bulk_fde_readonly)|set(bulk_new_readonly)),
        "all_actual_immutable_data_extra_native_cases":2*(len(immutable_data)+len(fp_immutable_data)),
        "bulk_provenance_actual_immutable_native_cases":2*len(bulk_provenance_readonly),
        "exact_dynamic_relocation_records":data_report.get("dynamic_relocations"),
        "exact_function_relocation_slots":data_report.get("exact_function_relocation_slots"),
        "vtable_resolved_function_relocation_records":data_report.get("vtable_resolved_function_records"),
        "guarded_fp_standalone_models":sum(not row["targets"] for row in call_rows.values())+len(bulk_fp_rows)+sum(not row["targets"] and bulk_closed_fp[a] for a,row in bulk_closed_rows.items()),
        "guarded_fp_local_binding_models":sum(call_guarded_fp[a] and call_local_binding[a] for a in call_rows),
        "unique_modeled_without_local_binding_or_guarded_fp":len(set(leaf_rows)|(set(semantic_rows)-avatar_tile_global-display_conditional-tile_coordinate_models-{a for a,r in broad_semantic_rows.items() if r.get("conditional_objects") or r.get("conditional_boundary") or r.get("guarded_fp_semantic")})|{a for a in call_rows if not call_guarded_fp[a] and not call_local_binding[a]}|{a for a in bulk_closed_rows if not bulk_closed_fp[a] and not bulk_closed_local[a]}),
        "unique_modeled_without_local_binding":len(set(leaf_rows)|(set(semantic_rows)-avatar_tile_global-display_conditional-tile_coordinate_models-{a for a,r in broad_semantic_rows.items() if r.get("conditional_objects") or r.get("conditional_boundary")})|set(bulk_fp_rows)|set(fpsr_effect_rows)|{a for a in call_rows if not call_local_binding[a]}|{a for a in bulk_closed_rows if not bulk_closed_local[a]}),
        "closed_call_loop_containing_models":sum(bool(row.get("contains_internal_loop")) for row in call_rows.values()),
        "closed_call_roots_over_256_bytes":sum(row["size"]>256 for row in call_rows.values()),
        "machine_oracle_both_cases":sum(x==2 for x in oracle.values()),
        "machine_native_budget_prefix_cases":sum(prefixes.values()),
        "cyclic_machine_models":leaf_report.get("cyclic_models",0),
        "simd_machine_models":leaf_report.get("simd_models",0),
        "pc_relative_machine_models":leaf_report.get("pc_relative_models",0),
        "compiled_native_oracle_cases":sum(oracle.values()) if native_cpp_verified else None,
        "compiled_native_oracle_both_cases":sum(x==2 for x in oracle.values()) if native_cpp_verified else None,
        "semantic_models":len(semantic_rows),"standard_library_helper_models":len(library_models),
        "deque_distance_semantic_models":len(deque_distance_models),
        "deque_distance_native_semantic_cases":sum(r["native_cases"] for r in deque_distance_replay.values()),
        "deque_subtract_semantic_models":len(deque_subtract_rows),
        "deque_subtract_native_semantic_cases":sum(r["native_cases"] for r in deque_subtract_rows.values()),
        "deque_subtract_compiled_cpp_replay_cases":sum(r["native_cases"] for r in deque_subtract_rows.values()),
        "avatar_pose_semantic_models":len(avatar_pose_rows),
        "avatar_pose_native_semantic_cases":sum(r["native_cases"] for r in avatar_pose_rows.values()),
        "avatar_pose_compiled_cpp_replay_cases":sum(r["native_cases"] for r in avatar_pose_rows.values()),
        "tile_coordinate_semantic_models":len(tile_coordinate_rows),
        "tile_coordinate_native_semantic_cases":sum(r["native_cases"] for r in tile_coordinate_rows.values()),
        "tile_coordinate_compiled_cpp_replay_cases":sum(r["native_cases"] for r in tile_coordinate_rows.values()),
        "broad_graph_new_models":broad_count,
        "broad_family_semantic_models":len(broad_semantic_rows),
        "broad_family_semantic_cases":sum(r["native_cases"] for r in broad_semantic_rows.values()),
        "conditional_external_scalar_math_models":sum(bool(r.get("conditional_external_math")) for r in broad_semantic_rows.values()),
        "conditional_external_scalar_math_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_external_math")),
        "conditional_list_reorder_models":sum(bool(r.get("conditional_list_reorder")) for r in broad_semantic_rows.values()),
        "conditional_list_reorder_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_list_reorder")),
        "conditional_list_unlink_free_models":sum(bool(r.get("conditional_list_free")) for r in broad_semantic_rows.values()),
        "conditional_list_unlink_free_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_list_free")),
        "conditional_particle_ownership_models":sum(bool(r.get("conditional_particle_ownership")) for r in broad_semantic_rows.values()),
        "conditional_particle_ownership_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_particle_ownership")),
        "conditional_dual_vptr_dispose_models":sum(bool(r.get("conditional_dual_vptr_dispose")) for r in broad_semantic_rows.values()),
        "conditional_dual_vptr_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_dual_vptr_dispose")),
        "conditional_allocation_growth_families_models":sum(bool(r.get("conditional_allocation_growth_families")) for r in broad_semantic_rows.values()),
        "conditional_allocation_growth_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocation_growth_families")),
        "conditional_allocation_extension_families_models":sum(bool(r.get("conditional_allocation_extension_families")) for r in broad_semantic_rows.values()),
        "conditional_allocation_extension_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocation_extension_families")),
        "conditional_avatar_clothing_end_families_models":sum(bool(r.get("conditional_avatar_clothing_end_families")) for r in broad_semantic_rows.values()),
        "conditional_avatar_clothing_end_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_avatar_clothing_end_families")),
        "conditional_vector_capacity_families_models":sum(bool(r.get("conditional_vector_capacity_families")) for r in broad_semantic_rows.values()),
        "conditional_vector_capacity_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_vector_capacity_families")),
        "conditional_copy_loop_families_models":sum(bool(r.get("conditional_copy_loop_families")) for r in broad_semantic_rows.values()),
        "conditional_copy_loop_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_copy_loop_families")),
        "conditional_avatar_extra_deleting_families_models":sum(bool(r.get("conditional_avatar_extra_deleting_families")) for r in broad_semantic_rows.values()),
        "conditional_avatar_extra_deleting_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_avatar_extra_deleting_families")),
        "conditional_allocation_final_families_models":sum(bool(r.get("conditional_allocation_final_families")) for r in broad_semantic_rows.values()),
        "conditional_allocation_final_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocation_final_families")),
        "conditional_incremental_frontier_models":sum(bool(r.get("conditional_incremental_frontier")) for r in broad_semantic_rows.values()),
        "conditional_incremental_frontier_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_incremental_frontier")),
        "conditional_job_async_destructors_models":sum(bool(r.get("conditional_job_async_destructors")) for r in broad_semantic_rows.values()),
        "conditional_job_async_destructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_job_async_destructors")),
        "conditional_job_async_constructors_models":sum(bool(r.get("conditional_job_async_constructors")) for r in broad_semantic_rows.values()),
        "conditional_job_async_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_job_async_constructors")),
        "conditional_boost_member_invokers_models":sum(bool(r.get("conditional_boost_member_invokers")) for r in broad_semantic_rows.values()),
        "conditional_boost_member_invokers_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_boost_member_invokers")),
        "conditional_game_destructor_chains_models":sum(bool(r.get("conditional_game_destructor_chains")) for r in broad_semantic_rows.values()),
        "conditional_game_destructor_chains_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_game_destructor_chains")),
        "conditional_critical_section_constructors_models":sum(bool(r.get("conditional_critical_section_constructors")) for r in broad_semantic_rows.values()),
        "conditional_critical_section_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_critical_section_constructors")),
        "conditional_typed_free_reference_families_models":sum(bool(r.get("conditional_typed_free_reference_families")) for r in broad_semantic_rows.values()),
        "conditional_typed_free_reference_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_typed_free_reference_families")),
        "conditional_root_delete_chains_models":sum(bool(r.get("conditional_root_delete_chains")) for r in broad_semantic_rows.values()),
        "conditional_root_delete_chains_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_root_delete_chains")),
        "conditional_custom_cow_string_families_models":sum(bool(r.get("conditional_custom_cow_string_families")) for r in broad_semantic_rows.values()),
        "conditional_custom_cow_string_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_custom_cow_string_families")),
        "conditional_custom_string_allocation_models":sum(bool(r.get("conditional_custom_string_allocation")) for r in broad_semantic_rows.values()),
        "conditional_custom_string_allocation_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_custom_string_allocation")),
        "conditional_surface_construction_models":sum(bool(r.get("conditional_surface_construction")) for r in broad_semantic_rows.values()),
        "conditional_surface_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_surface_construction")),
        "conditional_string_error_constructors_models":sum(bool(r.get("conditional_string_error_constructors")) for r in broad_semantic_rows.values()),
        "conditional_string_error_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_string_error_constructors")),
        "conditional_async_private_construction_models":sum(bool(r.get("conditional_async_private_construction")) for r in broad_semantic_rows.values()),
        "conditional_async_private_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_async_private_construction")),
        "conditional_job_async_wait_constructors_models":sum(bool(r.get("conditional_job_async_wait_constructors")) for r in broad_semantic_rows.values()),
        "conditional_job_async_wait_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_job_async_wait_constructors")),
        "conditional_typed_async_storage_models":sum(bool(r.get("conditional_typed_async_storage")) for r in broad_semantic_rows.values()),
        "conditional_typed_async_storage_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_typed_async_storage")),
        "conditional_typed_async_construction_models":sum(bool(r.get("conditional_typed_async_construction")) for r in broad_semantic_rows.values()),
        "conditional_typed_async_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_typed_async_construction")),
        "conditional_http_default_construction_models":sum(bool(r.get("conditional_http_default_construction")) for r in broad_semantic_rows.values()),
        "conditional_http_default_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_http_default_construction")),
        "conditional_http_async_construction_models":sum(bool(r.get("conditional_http_async_construction")) for r in broad_semantic_rows.values()),
        "conditional_http_async_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_http_async_construction")),
        "conditional_facade_construction_models":sum(bool(r.get("conditional_facade_construction")) for r in broad_semantic_rows.values()),
        "conditional_facade_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_facade_construction")),
        "conditional_job_ubiservices_call_constructors_models":sum(bool(r.get("conditional_job_ubiservices_call_constructors")) for r in broad_semantic_rows.values()),
        "conditional_job_ubiservices_call_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_job_ubiservices_call_constructors")),
        "conditional_facade_copy_construction_models":sum(bool(r.get("conditional_facade_copy_construction")) for r in broad_semantic_rows.values()),
        "conditional_facade_copy_construction_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_facade_copy_construction")),
        "conditional_job_ubiservices_copy_constructors_models":sum(bool(r.get("conditional_job_ubiservices_copy_constructors")) for r in broad_semantic_rows.values()),
        "conditional_job_ubiservices_copy_constructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_job_ubiservices_copy_constructors")),
        "conditional_trivial_copy_forwarders_models":sum(bool(r.get("conditional_trivial_copy_forwarders")) for r in broad_semantic_rows.values()),
        "conditional_trivial_copy_forwarders_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_trivial_copy_forwarders")),
        "conditional_allocate_copy_pointer_families_models":sum(bool(r.get("conditional_allocate_copy_pointer_families")) for r in broad_semantic_rows.values()),
        "conditional_allocate_copy_pointer_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocate_copy_pointer_families")),
        "conditional_async_result_copy_families_models":sum(bool(r.get("conditional_async_result_copy_families")) for r in broad_semantic_rows.values()),
        "conditional_async_result_copy_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_async_result_copy_families")),
        "conditional_allocate_copy_iterator_families_models":sum(bool(r.get("conditional_allocate_copy_iterator_families")) for r in broad_semantic_rows.values()),
        "conditional_allocate_copy_iterator_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocate_copy_iterator_families")),
        "conditional_refcounted_base_destructors_models":sum(bool(r.get("conditional_refcounted_base_destructors")) for r in broad_semantic_rows.values()),
        "conditional_refcounted_base_destructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_refcounted_base_destructors")),
        "conditional_refcounted_vector_destructors_models":sum(bool(r.get("conditional_refcounted_vector_destructors")) for r in broad_semantic_rows.values()),
        "conditional_refcounted_vector_destructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_refcounted_vector_destructors")),
        "conditional_refcounted_smartptr_destructors_models":sum(bool(r.get("conditional_refcounted_smartptr_destructors")) for r in broad_semantic_rows.values()),
        "conditional_refcounted_smartptr_destructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_refcounted_smartptr_destructors")),
        "conditional_async_result_destructors_models":sum(bool(r.get("conditional_async_result_destructors")) for r in broad_semantic_rows.values()),
        "conditional_async_result_destructors_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_async_result_destructors")),
        "conditional_vector_element_destruction_families_models":sum(bool(r.get("conditional_vector_element_destruction_families")) for r in broad_semantic_rows.values()),
        "conditional_vector_element_destruction_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_vector_element_destruction_families")),
        "conditional_background_vector_delete_families_models":sum(bool(r.get("conditional_background_vector_delete_families")) for r in broad_semantic_rows.values()),
        "conditional_background_vector_delete_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_background_vector_delete_families")),
        "conditional_vector_base_destruction_families_models":sum(bool(r.get("conditional_vector_base_destruction_families")) for r in broad_semantic_rows.values()),
        "conditional_vector_base_destruction_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_vector_base_destruction_families")),
        "conditional_vector_deallocation_families_models":sum(bool(r.get("conditional_vector_deallocation_families")) for r in broad_semantic_rows.values()),
        "conditional_vector_deallocation_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_vector_deallocation_families")),
        "conditional_allocator_families_models":sum(bool(r.get("conditional_allocator_families")) for r in broad_semantic_rows.values()),
        "conditional_allocator_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocator_families")),
        "conditional_smartptr_assignment_families_models":sum(bool(r.get("conditional_smartptr_assignment_families")) for r in broad_semantic_rows.values()),
        "conditional_smartptr_assignment_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_smartptr_assignment_families")),
        "conditional_boost_functor_managers_models":sum(bool(r.get("conditional_boost_functor_managers")) for r in broad_semantic_rows.values()),
        "conditional_boost_functor_managers_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_boost_functor_managers")),
        "conditional_avatar_deleting_families_models":sum(bool(r.get("conditional_avatar_deleting_families")) for r in broad_semantic_rows.values()),
        "conditional_avatar_deleting_families_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_avatar_deleting_families")),
        "conditional_bulk_deleter_models":sum(bool(r.get("conditional_bulk_deleter")) for r in broad_semantic_rows.values()),
        "conditional_bulk_deleter_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_bulk_deleter")),
        "conditional_bulk_smartptr_models":sum(bool(r.get("conditional_bulk_smartptr")) for r in broad_semantic_rows.values()),
        "conditional_bulk_smartptr_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_bulk_smartptr")),
        "conditional_json_cow_dispose_models":sum(bool(r.get("conditional_json_cow_dispose")) for r in broad_semantic_rows.values()),
        "conditional_json_cow_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_json_cow_dispose")),
        "conditional_thread_base_dispose_models":sum(bool(r.get("conditional_thread_base_dispose")) for r in broad_semantic_rows.values()),
        "conditional_thread_base_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_thread_base_dispose")),
        "conditional_shared_state_dispose_models":sum(bool(r.get("conditional_shared_state_dispose")) for r in broad_semantic_rows.values()),
        "conditional_shared_state_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_shared_state_dispose")),
        "conditional_inline_shared_dispose_models":sum(bool(r.get("conditional_inline_shared_dispose")) for r in broad_semantic_rows.values()),
        "conditional_inline_shared_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_inline_shared_dispose")),
        "conditional_rift_tree_dispose_models":sum(bool(r.get("conditional_rift_tree_dispose")) for r in broad_semantic_rows.values()),
        "conditional_rift_tree_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_rift_tree_dispose")),
        "conditional_multi_state_dispose_models":sum(bool(r.get("conditional_multi_state_dispose")) for r in broad_semantic_rows.values()),
        "conditional_multi_state_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_multi_state_dispose")),
        "conditional_file_read_models":sum(bool(r.get("conditional_file_read")) for r in broad_semantic_rows.values()),
        "conditional_file_read_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_file_read")),
        "conditional_simd_state_dispose_models":sum(bool(r.get("conditional_simd_state_dispose")) for r in broad_semantic_rows.values()),
        "conditional_simd_state_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_simd_state_dispose")),
        "conditional_state_dispose_models":sum(bool(r.get("conditional_state_dispose")) for r in broad_semantic_rows.values()),
        "conditional_state_dispose_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_state_dispose")),
        "conditional_rng_models":sum(bool(r.get("conditional_rng")) for r in broad_semantic_rows.values()),
        "conditional_rng_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_rng")),
        "conditional_growth_models":sum(bool(r.get("conditional_growth")) for r in broad_semantic_rows.values()),
        "conditional_growth_replay_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_growth")),
        "conditional_memcpy_models":sum(bool(r.get("conditional_memcpy")) for r in broad_semantic_rows.values()),
        "conditional_memcpy_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_memcpy")),
        "conditional_allocator_models":sum(bool(r.get("conditional_allocator")) for r in broad_semantic_rows.values()),
        "conditional_allocator_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_allocator")),
        "conditional_forwarding_models":sum(bool(r.get("conditional_boundary")) for r in broad_semantic_rows.values()),
        "conditional_forwarding_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("conditional_boundary")),
        "bounded_original_body_intrinsic_models":sum(bool(r.get("bounded_intrinsic")) for r in broad_semantic_rows.values()),
        "bounded_original_body_intrinsic_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("bounded_intrinsic")),
        "game_state_local_closure_models":sum(bool(r.get("game_state_local_closure")) for r in broad_semantic_rows.values()),
        "game_state_local_closure_cases":sum(r["native_cases"] for r in broad_semantic_rows.values() if r.get("game_state_local_closure")),
        "game_state_immutable_models":sum(bool(r.get("game_state_immutable")) for r in broad_semantic_rows.values()),
        "other_named_semantic_models":len(semantic_rows)-len(library_models),
        "nonowning_library_helper_models":len(nonowning_models),
        "library_query_models":len(library_queries),
        "library_state_models":len(library_state_models),
        "guarded_math_rounding_models":len(math_rounding_models),
        "avatar_camera_field_models":len(avatar_camera_models),
        "world_state_models":len(world_state_models),
        "avatar_state_models":len(avatar_state_models),
        "immutable_math_models":len(immutable_math_models),
        "pixel_unpack_models":len(pixel_unpack_models),
        "guarded_indexed_fp_method_models":len(indexed_fp_models),
        "avatar_render_property_models":len(avatar_models),
        "typed_matrix_models":len(matrix_models),
        "immutable_property_models":len(immutable_property_models),
        "core_read_field_models":len(core_read_models),"core_write_field_models":len(core_write_models),
        "item_id_predicate_models":len(item_id_models),
        "guarded_font_particle_models":len(font_particle_models),
        "vector_query_models":len(vector_query_models),
        "vector_query_guarded_fp_models":len(vector_query_models&set(call_rows)),
        "vector_arithmetic_semantic_models":len(vector_arithmetic_models),
        "vector_arithmetic_native_replay_cases":sum(int(r["native_cases"]) for r in vector_arithmetic_rows.values()),
        "vector_arithmetic_compiled_cpp_replay_cases":sum(vector_arithmetic_fixture_cases.values()) if vector_arithmetic_cpp_verified else 0,
        "vector_geometry_semantic_models":len(vector_geometry_models),
        "vector_geometry_native_replay_cases":sum(int(r["native_cases"]) for r in vector_geometry_rows.values()),
        "vector_geometry_compiled_cpp_replay_cases":sum(vector_geometry_fixture_cases.values()) if vector_geometry_cpp_verified else 0,
        "vector_geometry_fpsr_compared_cases":sum(int(r["fpsr_checked"]) for r in disk_tsv(vector_geometry/"vector-geometry-fixtures.tsv")) if vector_geometry_cpp_verified else 0,
        "vector_point_conversion_semantic_models":len(vector_point_conversion_models),
        "vector_point_conversion_native_replay_cases":sum(int(r["native_cases"]) for r in vector_point_conversion_rows.values()),
        "vector_point_conversion_compiled_cpp_replay_cases":sum(vector_point_conversion_fixture_cases.values()) if vector_point_conversion_cpp_verified else 0,
        "vector_integer_geometry_semantic_models":len(vector_integer_geometry_models),
        "vector_integer_geometry_native_replay_cases":sum(int(r["native_cases"]) for r in vector_integer_geometry_rows.values()),
        "vector_integer_geometry_compiled_cpp_replay_cases":sum(vector_integer_geometry_fixture_cases.values()) if vector_integer_geometry_cpp_verified else 0,
        "vector_integer_distance_semantic_models":len(vector_integer_distance_models),
        "vector_integer_distance_native_replay_cases":sum(int(r["native_cases"]) for r in vector_integer_distance_rows.values()),
        "vector_integer_distance_compiled_cpp_replay_cases":sum(vector_integer_distance_fixture_cases.values()) if vector_integer_distance_cpp_verified else 0,
        "vector_normalize_semantic_models":len(vector_normalize_models),
        "vector_normalize_native_replay_cases":sum(int(r["native_cases"]) for r in vector_normalize_rows.values()),
        "vector_normalize_compiled_cpp_replay_cases":sum(vector_normalize_fixture_cases.values()) if vector_normalize_cpp_verified else 0,
        "vector_integer_normalize_semantic_models":len(vector_integer_normalize_models),
        "vector_integer_normalize_native_replay_cases":sum(int(r["native_cases"]) for r in vector_integer_normalize_rows.values()),
        "vector_integer_normalize_compiled_cpp_replay_cases":sum(vector_integer_normalize_fixture_cases.values()) if vector_integer_normalize_cpp_verified else 0,
        "vector_small_integer_normalize_semantic_models":len(vector_small_integer_normalize_models),
        "vector_small_integer_normalize_native_replay_cases":sum(int(r["native_cases"]) for r in vector_small_integer_normalize_rows.values()),
        "vector_small_integer_normalize_compiled_cpp_replay_cases":sum(vector_small_integer_normalize_fixture_cases.values()) if vector_small_integer_normalize_cpp_verified else 0,
        "clothing_query_semantic_models":len(clothing_query_rows),
        "clothing_query_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in clothing_query_rows.values()),
        "tile_query_semantic_models":len(tile_query_rows),
        "tile_query_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in tile_query_rows.values()),
        "scheduled_switch_semantic_models":len(scheduled_semantic_models),
        "scheduled_switch_native_replay_cases":sum(int(r["native_cases"]) for r in scheduled_semantic_rows.values()),
        "scheduled_switch_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in scheduled_semantic_rows.values()),
        "origin_ratio_semantic_models":len(origin_ratio_models),
        "origin_ratio_native_replay_cases":sum(int(r["native_cases"]) for r in origin_ratio_rows.values()),
        "origin_ratio_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in origin_ratio_rows.values()),
        "display_coordinate_semantic_models":len(display_models),
        "display_coordinate_semantic_object_binding_models":len(display_conditional),
        "display_coordinate_native_replay_cases":sum(int(r["native_cases"]) for r in display_rows.values()),
        "display_coordinate_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in display_rows.values()),
        "avatar_tile_semantic_models":len(avatar_tile_models),
        "avatar_tile_semantic_global_binding_models":len(avatar_tile_global),
        "avatar_tile_native_replay_cases":sum(int(r["native_cases"]) for r in avatar_tile_rows.values()),
        "avatar_tile_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in avatar_tile_rows.values()),
        "recovered_geometry_semantic_models":len(recovered_geometry_models),
        "recovered_geometry_native_replay_cases":sum(int(r["native_cases"]) for r in recovered_geometry_rows.values()),
        "recovered_geometry_compiled_cpp_replay_cases":sum(int(r["native_cases"]) for r in recovered_geometry_rows.values()),
        "vector_normalize_copy_semantic_models":len(vector_normalize_copy_models),
        "vector_normalize_copy_native_replay_cases":sum(int(r["native_cases"]) for r in vector_normalize_copy_rows.values()),
        "vector_normalize_copy_compiled_cpp_replay_cases":sum(vector_normalize_copy_fixture_cases.values()) if vector_normalize_copy_cpp_verified else 0,
        "angle_normalize_semantic_models":len(angle_normalize_models),
        "angle_normalize_native_replay_cases":sum(int(r["native_cases"]) for r in angle_normalize_rows.values()),
        "angle_normalize_compiled_cpp_replay_cases":sum(angle_normalize_fixture_cases.values()) if angle_normalize_cpp_verified else 0,
        "vector_integer_normalize_copy_semantic_models":len(integer_normalize_copy_rows),
        "vector_integer_normalize_copy_native_replay_cases":sum(row["native_cases"] for row in integer_normalize_copy_rows.values()),
        "vector_integer_normalize_copy_compiled_cpp_replay_cases":sum(row["native_cases"] for row in integer_normalize_copy_rows.values()),
        "model_overlap":len(set(machine_rows)&set(semantic_rows)),
        "unique_modeled_entries":len(unique_modeled),
        "unique_modeled_dynamic_starts":sum(native[a]["defined_symbol"]=="1" for a in unique_modeled),
        "native_direct_edges":sum(len(v) for v in graph.values()),
        "direct_reference_sites":sum(edges.values()),"scanned_assigned_bytes":read_bytes,
        "strongly_connected_components":len(groups),"scope_groups":len(module_rows),
        "next_batch_entries":len(selected),
        "caveat":"Entry coverage and model counts are not source-code completeness, ABI compatibility, or runtime equivalence. Direct references are only candidates from baseline assigned ranges."}
    (out/"catalog-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))
    return selected

def extract_evidence(base,control,elf,objdump,selected,out):
    evidence=out/"evidence"
    evidence.mkdir()
    wanted={}
    for r in selected:
        k=r["ghidra_address"]
        d=evidence/k
        d.mkdir()
        (d/"record.json").write_text(json.dumps(r,indent=2)+"\n")
        va=int(r["elf_va"],16)
        size=int(r["symbol_extent_bytes"])
        if size<=0:
            raise ValueError(f"missing symbol extent for {k}")
        with (d/"original.asm").open("w") as f:
            subprocess.run([objdump,"-d","--demangle",f"--start-address=0x{va:x}",
                f"--stop-address=0x{va+size:x}",str(elf)],stdout=f,check=True)
        for field,name in (("baseline_path","baseline.jsonl"),("range_candidate_path","range-candidate.c")):
            if r[field]:
                wanted[r[field]]=d/name
        if r["control_candidate_path"]:
            src=control/r["control_candidate_path"]
            if not src.is_file():
                raise ValueError(f"missing control candidate {src}")
            (d/"control-candidate.c").write_bytes(src.read_bytes())
    found=set()
    with tarfile.open(base,"r|gz") as t:
        for member in t:
            key=member.name.removeprefix("./")
            if member.isfile() and key in wanted:
                wanted[key].write_bytes(t.extractfile(member).read())
                found.add(key)
            if found==set(wanted):
                break
    if found!=set(wanted):
        raise ValueError(f"evidence files absent: {sorted(set(wanted)-found)}")

def self_test():
    assert branch_target(0x94000002,0x1000)==("BL",0x1008)
    assert branch_target(0x17ffffff,0x1000)==("B",0xffc)
    assert branch_target(0xd65f03c0,0x1000) is None
    ids,groups,depth,rev=components({1:{2},2:{1,3},3:set(),4:{2}})
    assert ids[1]==ids[2]!=ids[3]
    assert depth[ids[3]]==0 and depth[ids[1]]==1 and depth[ids[4]]==2
    assert rev[2]=={1,4}

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    p.add_argument("--elf",required=True,type=pathlib.Path)
    p.add_argument("--baseline",required=True,type=pathlib.Path)
    p.add_argument("--control",required=True,type=pathlib.Path)
    p.add_argument("--leaf",required=True,type=pathlib.Path)
    p.add_argument("--calls",type=pathlib.Path)
    p.add_argument("--elf-data",type=pathlib.Path)
    p.add_argument("--virtual",type=pathlib.Path)
    p.add_argument("--fp-data",type=pathlib.Path)
    p.add_argument("--indirect",type=pathlib.Path)
    p.add_argument("--vector-arithmetic",type=pathlib.Path)
    p.add_argument("--vector-geometry",type=pathlib.Path)
    p.add_argument("--vector-point-conversion",type=pathlib.Path)
    p.add_argument("--vector-integer-geometry",type=pathlib.Path)
    p.add_argument("--vector-integer-distance",type=pathlib.Path)
    p.add_argument("--vector-normalize",type=pathlib.Path)
    p.add_argument("--vector-integer-normalize",type=pathlib.Path)
    p.add_argument("--vector-small-integer-normalize",type=pathlib.Path)
    p.add_argument("--vector-normalize-copy",type=pathlib.Path)
    p.add_argument("--bulk-local-fp",type=pathlib.Path)
    p.add_argument("--bulk-closed",type=pathlib.Path)
    p.add_argument("--bulk-closed-tail",type=pathlib.Path)
    p.add_argument("--bulk-extended",type=pathlib.Path)
    p.add_argument("--bulk-simd",type=pathlib.Path)
    p.add_argument("--bulk-integer-simd",type=pathlib.Path)
    p.add_argument("--bulk-aligned",type=pathlib.Path)
    p.add_argument("--recovered-geometry",type=pathlib.Path)
    p.add_argument("--bulk-global",type=pathlib.Path)
    p.add_argument("--bulk-provenance",type=pathlib.Path)
    p.add_argument("--avatar-tile-fields",type=pathlib.Path)
    p.add_argument("--bulk-fde",type=pathlib.Path)
    p.add_argument("--bulk-objects",type=pathlib.Path)
    p.add_argument("--bulk-virtual",type=pathlib.Path)
    p.add_argument("--display-coordinates",type=pathlib.Path)
    p.add_argument("--bulk-immutable-retry",type=pathlib.Path)
    p.add_argument("--bulk-switch",type=pathlib.Path)
    p.add_argument("--origin-ratio",type=pathlib.Path)
    p.add_argument("--bulk-scheduled-switch",type=pathlib.Path)
    p.add_argument("--scheduled-semantics",type=pathlib.Path)
    p.add_argument("--tile-queries",type=pathlib.Path)
    p.add_argument("--clothing-queries",type=pathlib.Path)
    p.add_argument("--angle-normalize",type=pathlib.Path)
    p.add_argument("--integer-normalize-copy",type=pathlib.Path)
    p.add_argument("--bulk-recovery",type=pathlib.Path)
    p.add_argument("--bulk-recovery-retry",type=pathlib.Path)
    p.add_argument("--bulk-facade-deque",type=pathlib.Path)
    p.add_argument("--bulk-last-facade",type=pathlib.Path)
    p.add_argument("--deque-subtract",type=pathlib.Path)
    p.add_argument("--avatar-pose",type=pathlib.Path)
    p.add_argument("--bulk-range",type=pathlib.Path)
    p.add_argument("--bulk-iterator-range",type=pathlib.Path)
    p.add_argument("--bulk-pose-more",type=pathlib.Path)
    p.add_argument("--bulk-pose-tile",type=pathlib.Path)
    p.add_argument("--bulk-linear-fit",type=pathlib.Path)
    p.add_argument("--tile-coordinate",type=pathlib.Path)
    p.add_argument("--bulk-ui-query",type=pathlib.Path)
    p.add_argument("--bulk-display-object",type=pathlib.Path)
    p.add_argument("--bulk-world-count",type=pathlib.Path)
    p.add_argument("--bulk-remaining-query",type=pathlib.Path)
    p.add_argument("--bulk-hud-object",type=pathlib.Path)
    p.add_argument("--bulk-expanded-graph",type=pathlib.Path)
    p.add_argument("--bulk-reachable-cfg",type=pathlib.Path)
    p.add_argument("--primitive-models",type=pathlib.Path)
    p.add_argument("--leaf-family",type=pathlib.Path)
    p.add_argument("--scalar-contracts",type=pathlib.Path)
    p.add_argument("--image-references",type=pathlib.Path)
    p.add_argument("--relational-queries",type=pathlib.Path)
    p.add_argument("--bulk-recursive",type=pathlib.Path)
    p.add_argument("--forwarding-contracts",type=pathlib.Path)
    p.add_argument("--direct-forwarding",type=pathlib.Path)
    p.add_argument("--framed-delegation",type=pathlib.Path)
    p.add_argument("--bulk-memory",type=pathlib.Path)
    p.add_argument("--ordered-delegation",type=pathlib.Path)
    p.add_argument("--bounded-geometry",type=pathlib.Path)
    p.add_argument("--bounded-bytes",type=pathlib.Path)
    p.add_argument("--transform-matrix",type=pathlib.Path)
    p.add_argument("--transform-normalize",type=pathlib.Path)
    p.add_argument("--matrix-closure",type=pathlib.Path)
    p.add_argument("--game-state",type=pathlib.Path)
    p.add_argument("--clock-state",type=pathlib.Path)
    p.add_argument("--clock-extension",type=pathlib.Path)
    p.add_argument("--clock-family",type=pathlib.Path)
    p.add_argument("--renderer-state",type=pathlib.Path)
    p.add_argument("--renderer-extended",type=pathlib.Path)
    p.add_argument("--bulk-nested-primary",type=pathlib.Path)
    p.add_argument("--game-mutations",type=pathlib.Path)
    p.add_argument("--game-storage",type=pathlib.Path)
    p.add_argument("--game-respawn",type=pathlib.Path)
    p.add_argument("--json-index",type=pathlib.Path)
    p.add_argument("--bulk-renderer-child",type=pathlib.Path)
    p.add_argument("--renderer-family",type=pathlib.Path)
    p.add_argument("--short-geometry",type=pathlib.Path)
    p.add_argument("--short-geometry-retry",type=pathlib.Path)
    p.add_argument("--renderer-wings",type=pathlib.Path)
    p.add_argument("--bulk-concrete-targets",type=pathlib.Path)
    p.add_argument("--renderer-actions",type=pathlib.Path)
    p.add_argument("--renderer-timers",type=pathlib.Path)
    p.add_argument("--drones-captures",type=pathlib.Path)
    p.add_argument("--scrollbar-getters",type=pathlib.Path)
    p.add_argument("--renderer-cached-state",type=pathlib.Path)
    p.add_argument("--short-fp",type=pathlib.Path)
    p.add_argument("--fpsr-effect",type=pathlib.Path)
    p.add_argument("--scarf-cape",type=pathlib.Path)
    p.add_argument("--terminal-break",type=pathlib.Path)
    p.add_argument("--renderer-clock-dependencies",type=pathlib.Path)
    p.add_argument("--renderer-virtual",type=pathlib.Path)
    p.add_argument("--renderer-vectors-final",type=pathlib.Path)
    p.add_argument("--draconic-cached",type=pathlib.Path)
    p.add_argument("--renderer-guards",type=pathlib.Path)
    p.add_argument("--tile-lifecycle",type=pathlib.Path)
    p.add_argument("--renderer-math",type=pathlib.Path)
    p.add_argument("--mechanical-dove",type=pathlib.Path)
    p.add_argument("--world-list-removal",type=pathlib.Path)
    p.add_argument("--entity-list-reorder",type=pathlib.Path)
    p.add_argument("--mystical-state",type=pathlib.Path)
    p.add_argument("--mystical-update",type=pathlib.Path)
    p.add_argument("--particle-lifecycle",type=pathlib.Path)
    p.add_argument("--particle-follow",type=pathlib.Path)
    p.add_argument("--particle-follow-dispatch",type=pathlib.Path)
    p.add_argument("--particle-ownership",type=pathlib.Path)
    p.add_argument("--particle-destruction",type=pathlib.Path)
    p.add_argument("--particle-init",type=pathlib.Path)
    p.add_argument("--particle-v2-state",type=pathlib.Path)
    p.add_argument("--particle-active",type=pathlib.Path)
    p.add_argument("--particle-emission",type=pathlib.Path)
    p.add_argument("--particle-vector",type=pathlib.Path)
    p.add_argument("--particle-constructor",type=pathlib.Path)
    p.add_argument("--particle-vector-copy",type=pathlib.Path)
    p.add_argument("--particle-settings-copy",type=pathlib.Path)
    p.add_argument("--particle-emission-array",type=pathlib.Path)
    p.add_argument("--particle-emission-203",type=pathlib.Path)
    p.add_argument("--particle-vector-growth",type=pathlib.Path)
    p.add_argument("--particle-emitter-growth",type=pathlib.Path)
    p.add_argument("--particle-random-shrink",type=pathlib.Path)
    p.add_argument("--particle-math",type=pathlib.Path)
    p.add_argument("--bulk-embedded-dispose",type=pathlib.Path)
    p.add_argument("--embedded-dispose-baseline",type=pathlib.Path)
    p.add_argument("--random-range-int",type=pathlib.Path)
    p.add_argument("--scalar-state-dispose",type=pathlib.Path)
    p.add_argument("--file-read",type=pathlib.Path)
    p.add_argument("--file-read-inspection",type=pathlib.Path)
    p.add_argument("--simd-state-dispose",type=pathlib.Path)
    p.add_argument("--multi-state-dispose",type=pathlib.Path)
    p.add_argument("--long-dispose-inspection",type=pathlib.Path)
    p.add_argument("--dual-vptr-dispose",type=pathlib.Path)
    p.add_argument("--rift-tree-dispose",type=pathlib.Path)
    p.add_argument("--shared-state-dispose",type=pathlib.Path)
    p.add_argument("--inline-shared-dispose",type=pathlib.Path)
    p.add_argument("--json-cow-dispose",type=pathlib.Path)
    p.add_argument("--thread-base-dispose",type=pathlib.Path)
    p.add_argument("--bulk-shared-families",type=pathlib.Path)
    p.add_argument("--scale-family-inspection",type=pathlib.Path)
    p.add_argument("--avatar-deleting-families",type=pathlib.Path)
    p.add_argument("--boost-functor-managers",type=pathlib.Path)
    p.add_argument("--smartptr-assignment-families",type=pathlib.Path)
    p.add_argument("--allocator-families",type=pathlib.Path)
    p.add_argument("--allocator-closure",type=pathlib.Path)
    p.add_argument("--allocator-fde",type=pathlib.Path)
    p.add_argument("--vector-deallocation-families",type=pathlib.Path)
    p.add_argument("--allocator-growth-consolidated",type=pathlib.Path)
    p.add_argument("--copy-destruction-consolidated",type=pathlib.Path)
    p.add_argument("--element-destruction-consolidated",type=pathlib.Path)
    p.add_argument("--refcounted-destruction-consolidated",type=pathlib.Path)
    p.add_argument("--copy-construction-consolidated",type=pathlib.Path)
    p.add_argument("--bulk-memory-selector-switch",type=pathlib.Path)
    p.add_argument("--semantic",required=True,type=pathlib.Path)
    p.add_argument("--objdump",required=True)
    p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args()
    selected=make_catalog(a.elf,a.baseline,a.control,a.leaf,a.semantic,a.out,a.calls,a.elf_data,a.virtual,a.fp_data,a.indirect,a.vector_arithmetic,a.vector_geometry,a.vector_point_conversion,a.vector_integer_geometry,a.vector_integer_distance,a.vector_normalize,a.vector_integer_normalize,a.vector_small_integer_normalize,a.vector_normalize_copy,a.bulk_local_fp,a.bulk_closed,a.bulk_closed_tail,a.bulk_extended,a.bulk_simd,a.bulk_integer_simd,a.bulk_aligned,a.recovered_geometry,a.bulk_global,a.bulk_provenance,a.avatar_tile_fields,a.bulk_fde,a.bulk_objects,a.bulk_virtual,a.display_coordinates,a.bulk_immutable_retry,a.bulk_switch,a.origin_ratio,a.bulk_scheduled_switch,a.scheduled_semantics,a.tile_queries,a.clothing_queries,a.angle_normalize,a.integer_normalize_copy,a.bulk_recovery,a.bulk_recovery_retry,a.bulk_facade_deque,a.bulk_last_facade,a.deque_subtract,a.avatar_pose,a.bulk_range,a.bulk_iterator_range,a.bulk_pose_more,a.bulk_pose_tile,a.bulk_linear_fit,a.tile_coordinate,a.bulk_ui_query,a.bulk_display_object,a.bulk_world_count,a.bulk_remaining_query,a.bulk_hud_object,a.bulk_expanded_graph,a.bulk_reachable_cfg,a.primitive_models,a.leaf_family,a.scalar_contracts,a.image_references,a.relational_queries,a.bulk_recursive,a.forwarding_contracts,a.direct_forwarding,a.framed_delegation,a.bulk_memory,a.ordered_delegation,a.bounded_geometry,a.bounded_bytes,a.transform_matrix,a.transform_normalize,a.matrix_closure,a.game_state,a.clock_state,a.clock_extension,a.bulk_memory_selector_switch,a.clock_family,a.renderer_state,a.renderer_extended,a.bulk_nested_primary,a.game_mutations,a.game_storage,a.game_respawn,a.json_index,a.bulk_renderer_child,a.renderer_family,a.short_geometry,a.short_geometry_retry,a.renderer_wings,a.bulk_concrete_targets,a.renderer_actions,a.renderer_timers,a.drones_captures,a.scrollbar_getters,a.renderer_cached_state,a.short_fp,a.fpsr_effect,a.scarf_cape,a.terminal_break,a.renderer_clock_dependencies,a.renderer_virtual,a.renderer_vectors_final,a.draconic_cached,a.renderer_guards,a.tile_lifecycle,a.renderer_math,a.mechanical_dove,a.world_list_removal,a.entity_list_reorder,a.mystical_state,a.mystical_update,a.particle_lifecycle,a.particle_follow,a.particle_follow_dispatch,a.particle_ownership,a.particle_destruction,a.particle_init,a.particle_v2_state,a.particle_active,a.particle_emission,a.particle_vector,a.particle_constructor,a.particle_vector_copy,a.particle_settings_copy,a.particle_emission_array,a.particle_emission_203,a.particle_vector_growth,a.particle_emitter_growth,a.particle_random_shrink,a.particle_math,a.bulk_embedded_dispose,a.embedded_dispose_baseline,a.random_range_int,a.scalar_state_dispose,a.file_read,a.file_read_inspection,a.simd_state_dispose,a.multi_state_dispose,a.long_dispose_inspection,a.dual_vptr_dispose,a.rift_tree_dispose,a.shared_state_dispose,a.inline_shared_dispose,a.json_cow_dispose,a.thread_base_dispose,a.bulk_shared_families,a.scale_family_inspection,a.avatar_deleting_families,a.boost_functor_managers,a.smartptr_assignment_families,a.allocator_families,a.allocator_closure,a.allocator_fde,a.vector_deallocation_families,a.allocator_growth_consolidated,a.copy_destruction_consolidated,a.element_destruction_consolidated,a.refcounted_destruction_consolidated,a.copy_construction_consolidated)
    extract_evidence(a.baseline,a.control,a.elf,a.objdump,selected,a.out)
    print(f"Preserved original instruction and candidate evidence for {len(selected)} entries")
