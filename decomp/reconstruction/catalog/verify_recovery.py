"""Catalog promotion for the six pinned targeted-recovery batches.

Verify exact bodies, decoded closures, PLT relocation identity and full
fixture provenance against the authorized image. Only root addresses count.
"""
import bisect
import csv
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
import recovery_targets as rt
import facade_deque_recovery as fd
import range_recovery as rr
import pose_more_recovery as pm
import pose_tile_recovery as pt
import global_batch as glob
import linear_fit_recovery as lf
import ui_query_recovery as uq
import display_object_recovery as dr
import world_count_recovery as wc
import remaining_query_recovery as rq
import hud_object_recovery as hr
from local_fp import calls, lift
from elf_image import Image

LIST = set(rt.LIST)
REJECTED = {0x1489a98, 0x14a9454, 0x14d5f30, 0x14ec9e4}
PUNCH = set(rt.PUNCH)
FACADE = set(rt.FACADE)
PINS = {
    "first": (LIST, LIST | PUNCH | FACADE, 17,
              "f4cdf20dc6d2d0699ee784aa410cc14b62590c683490b8667b6b629e6f7ac523"),
    "retry": (PUNCH | (FACADE - REJECTED), PUNCH | FACADE, 67,
              "0b4b99894bc94d1a2c57c7f3c530de6c46da96fafdcfe88a269f440f3cccfdda"),
    "facade_deque": (set(fd.ROOTS)-{fd.JOBS[1]}, set(fd.ROOTS), 167,
              "2f6ea0f1e7f9e1e46869005bce242ad706890b8ea37b5f36b52daa3f2c6a96b3"),
    "last_facade": ({fd.JOBS[1]}, {fd.JOBS[1]}, 25,
              "4503f3f3d360188a25e4d94e32c43634e5565b36b7bfb89ca4779a7667c85917"),
    "range": (set(rr.ROOTS)-set(rr.ITERATORS),set(rr.ROOTS),142,
              "a639dda860db53ed6f2a86dc158768b9a45cdf4763e912cc5ffd31cac42920c6"),
    "iterator_range": (set(rr.ITERATORS),set(rr.ITERATORS),45,
              "fafb4eee13929e17ff5455c32291f743e6e6691e2d181f45006abb40251a4e1e"),
    "pose_more": ({0xdeab08,0x11c92f0,0x11dd0f8},set(pm.ROOTS),5,
              "c47ae844336907ed504bd2d10e8661e70886cdee0bd86d68e9b0906f6c6a9245"),
    "pose_tile": (set(pt.ROOTS),set(pt.ROOTS),21,
              "0be5f161b100bf9ab3d3ffeeb1f465117ac78073fe8f17cff328d476011aa057"),
    "linear_fit": (set(lf.FIT),set(lf.FIT),2,
              "685bfeb191401fa4b8f452a19561c52011033d9d42f4f9786f4d667f9f75e41e"),
    "ui_query": (set(uq.ROOTS)-{uq.WORLD},set(uq.ROOTS),12,
              "a4a367afd9400637f6d16f80daf6565e8ef95777017cf8076c932dea71394889"),
    "display_object": (set(dr.ROOTS),set(dr.ROOTS),24,
              "47cff21eadc87856116a0148abdfc80ee9201e5fd873a3e0b4c244ddc88cd00f"),
    "world_count": (set(wc.ROOTS),set(wc.ROOTS),1,
              "646522943f4d86e0b6d4dae211871a40898428e66d90584013e243d2265d678b"),
    "remaining_query": (set(rq.GLOBAL),set(rq.ROOTS),19,
              "2bfd80e63e27aea0d141fa1b905393ad5a6062fb4ffc17b3be159ebe5a5ed08d"),
    "hud_object": (set(hr.ROOTS),set(hr.ROOTS),6,
              "8ff7d0ea7e4a3c4fd909c4e1d3922ecca7f9699935505378b9fb4cbbc7751298"),
}


def verify(data, text, symbols, batch, kind, prior_seen, prior_rejected):
    expected, considered, closure_count, digest = PINS[kind]
    report = json.loads((batch/"coverage.json").read_text())
    assert report["elf_sha256"] == lift.SHA
    new = kind in ("facade_deque","last_facade")
    is_range = kind in ("range","iterator_range")
    is_pose_more = kind=="pose_more"
    is_pose_tile = kind=="pose_tile"
    is_fit=kind=="linear_fit"
    is_ui=kind=="ui_query"
    is_display=kind=="display_object"
    is_world=kind=="world_count"
    is_remaining=kind=="remaining_query"
    is_hud=kind=="hud_object"
    if is_hud:
        assert report["source_catalog_artifact"]==hr.CATALOG and report["source_inspection_artifact"]==16443814116
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="f496e1afeb8e5723b6177e7edb95703fee4838035ceb65c0ea3c2294ae18aa25"
    elif is_remaining:
        assert report["source_catalog_artifact"]==rq.CATALOG and report["source_inspection_artifact"]==rq.INSPECTION
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="c6ba23c1cf1fa9328f6bcb2bedc6860dbf8eb2d91964e8eba0fbec976b6deb26"
    elif is_world:
        assert report["source_catalog_artifact"]==wc.CATALOG and report["source_inspection_artifact"]==16444606147
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="c8f5bd5e9c5aa13e9cc4ee310fb0fc9cec8f968282a22ece80b6864ac96f7341"
    elif is_ui or is_display:
        assert report["source_catalog_artifact"]==(uq.CATALOG if is_ui else dr.CATALOG)
        assert report["source_inspection_artifact"]==16444606147
        evidence_sha="4bf4d2d2d9abb023b0903b6bbc866ffe62e0259716ed26f79039db2aa837ff24" if is_ui else "7636d39ceccfee099919295586f5c72460152e8493a1f6754af83c80147bf8c3"
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()==evidence_sha
    elif is_fit:
        assert report["source_catalog_artifact"]==lf.CATALOG and report["source_rejection_artifact"]==16410486587
        assert report["inspection_only"]==len(lf.UI)==14
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="fab287b29f40cc700c6a66f9f45e11286953243cf00deda49e473e704f3aaf15"
    elif is_pose_tile:
        assert report["source_catalog_artifact"]==pt.CATALOG and report["source_inspection_artifact"]==16442700642 and report["source_rejection_artifact"]==16410486587
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="210028c4adc15f0fc3772ab63fd70ef7f5525a9d587ee48ed143a0b7d01d47cd"
    elif is_pose_more:
        assert report["source_catalog_artifact"]==pm.CATALOG and report["source_rejection_artifact"]==16410486587
        assert report["inspection_only"]==len(pm.TILE)==8
        assert json.loads((batch/"inspection-only-roots.json").read_text())==list(pm.TILE)
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()=="e669e6c2b637e9accafa43f0a9d5dc39a91a4ac75172b832865bd5d98dfe1bcf"
    elif is_range:
        assert report["source_catalog_artifact"]==rr.CATALOG
        assert report["source_rejection_artifact"]==16410486587
        assert report.get("source_latest_artifact")== (16440371301 if kind=="iterator_range" else None)
        evidence_sha="5c350250d30f72f631211744ad755796d2c9d5811ea6ac333af0b1884ca0c733" if kind=="iterator_range" else "ab32a682514ca5a3ec7d0f56615ca473b3592129446d2c1f5486cf09738cfc2a"
        assert hashlib.sha256((batch/"recovery-evidence.json").read_bytes()).hexdigest()==evidence_sha
    elif new:
        assert report["source_catalog_artifact"] == fd.CATALOG
        assert report["source_rejection_artifacts"] == [16432673233,16410486587]+([16434867307] if kind=="last_facade" else [])
    else:
        assert report["source_catalog_artifact"] == rt.CATALOG
        assert report["source_leaf_artifact"] == 16325867956
        assert report["source_calls_artifact"] == 16328670471
    assert report["considered"] == len(considered)
    assert report["lifted"] == len(expected)
    assert report["native_cases_passed"] == 2*len(expected)
    assert report["semantic_coverage_credit"] == 0
    assert report["closure_functions"] == closure_count
    assert (batch/"native-cpp-result.txt").read_text().strip() == f"{2*len(expected)} direct native/compiled C++ fixture cases passed"
    roots_list = json.loads((batch/"manifest.json").read_text())
    closure_list = json.loads((batch/"closure-manifest.json").read_text())
    roots = {r["va"]:r for r in roots_list}
    closure = {r["va"]:r for r in closure_list}
    assert len(roots_list) == len(roots) == len(expected) and set(roots) == expected
    assert len(closure_list) == len(closure) == closure_count
    assert all(closure[v] == r and r["kind"] == "text" for v,r in roots.items())
    with (batch/"rejected-candidates.tsv").open() as f:
        rejected = list(csv.DictReader(f, delimiter="\t"))
    rejected_vas = {int(r["elf_va"],16) for r in rejected}
    assert len(rejected) == len(rejected_vas) and rejected_vas == considered-expected
    assert considered <= prior_seen and considered <= prior_rejected
    oracle = json.loads((batch/"native-oracle-functions.json").read_text())
    assert len(oracle) == len(expected) and {r["va"]:r["native_cases_passed"] for r in oracle} == {v:2 for v in expected}
    evidence_list = json.loads((batch/"recovery-evidence.json").read_text())
    evidence = {r["va"]:r for r in evidence_list}
    assert len(evidence_list) == len(expected) and set(evidence) == expected
    assert set(closure) == {t for v in roots for t in calls.closure(v,closure)}
    starts = sorted(symbols)
    stubs,_ = calls.resolved_plt(data)
    local,guarded = {},{}
    old = calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET
    calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET = 8192,32,8192
    try:
        for r in sorted(closure_list,key=lambda r:r["depth"]):
            va,size,targets = r["va"],r["size"],r["targets"]
            assert targets == sorted(set(targets))
            assert all(t in local and closure[t]["depth"] < r["depth"] for t in targets)
            assert r["depth"] == (1+max(closure[t]["depth"] for t in targets) if targets else 0)
            assert 0 <= r["depth"] <= 32
            if r["kind"] == "text":
                assert va in symbols and {s for s,_ in symbols[va]} == {size}
                assert r["aliases"] == sorted({n for _,n in symbols[va]})
                i = bisect.bisect_right(starts,va)
                assert i == len(starts) or starts[i] >= va+size
                assert 4 <= size <= 8192 and size%4 == va%4 == 0
                assert text[3] <= va < va+size <= text[3]+text[5]
                off = text[4]+va-text[3]
                words = [int(w,16) for w in r["words"]]
                assert len(words)*4 == size
                assert data[off:off+size] == b"".join(w.to_bytes(4,"little") for w in words)
                decoded,why = calls.decode_extent(va,words)
                assert why is None
                ops,actual_targets = decoded
                assert [list(o) for o in ops] == r["ops"] and sorted(actual_targets) == targets
            else:
                assert r["kind"] == "plt" and va in stubs
                stub = stubs[va]
                assert all(r[k] == stub[k] for k in ("size","words","aliases","targets","got_slot","relocation_symbol_index","kind"))
                assert r["ops"] == [list(o) for o in stub["ops"]]
            guarded[va] = any(o[0].startswith("fp_") for o in r["ops"]) or any(guarded[t] for t in targets)
            local[va] = r["kind"] == "plt" or any(local[t] for t in targets)
            cyclic = lift.has_back_edge(r["ops"]) or any(closure[t]["contains_internal_loop"] for t in targets)
            bound = 8192 if cyclic else len(r["ops"])+sum(closure[o[3]]["expanded_instruction_bound"] for o in r["ops"] if o[0] in ("call","tail","plt_jump"))
            assert r["contains_fp"] == guarded[va] and r["contains_internal_loop"] == cyclic
            assert r["expanded_instruction_bound"] == bound <= 8192
    finally:
        calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET = old
    image = Image(data)
    function_slots = fd.function_slots(image,text,symbols) if new else {}
    if new:
        recorded = json.loads((batch/"function-slots.json").read_text())
        assert len(recorded)==len(function_slots)==3
        assert {r["slot_va"]:r for r in recorded}==function_slots
    global_roots=set()
    global_record=None
    if is_pose_tile or is_display or is_remaining:
        # Rebuild every global helper used by the original binding proof from
        # the authorized image, even if not all are used by this closure.
        helpers={}
        for va,words in glob.HELPERS.items():
            size=4*len(words)
            assert va in symbols and {n for n,_ in symbols[va]}=={size}
            raw=image.file_bytes(va,size)
            assert raw==b"".join(int(x,16).to_bytes(4,"little") for x in words)
            decoded,why=calls.decode_extent(va,[int(x,16) for x in words])
            assert why is None and not decoded[1]
            helpers[va]=dict(words=words,kind="text",targets=[],ops=decoded[0])
        global_record=glob.binding(image,helpers)
        assert global_record==json.loads((batch/"global-binding.json").read_text())
    display_records=dr.records(image) if is_display else {}
    object_names={}
    if is_display:
        assert display_records==json.loads((batch/"display-bindings.json").read_text())
        assert display_records["gui"]["symbol"]=="g_inventoryInfo" and display_records["gui"]["size"]==376
    hud_records=hr.records(image) if is_hud else {}
    if is_hud:
        assert hud_records==json.loads((batch/"hud-bindings.json").read_text())
        assert hud_records["pointer"]["symbol"]=="g_inventoryComponent" and hud_records["pointer"]["symbol_index"]==44284
        assert hud_records["gui"]["symbol"]=="g_inventoryInfo" and hud_records["gui"]["symbol_index"]==36548
    pointer_names = {}
    raw = (batch/"call-fixtures.txt").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == digest
    lines = raw.decode().splitlines()
    assert lines[0] == "gt403-call-immutable-fixtures-v1" and lines[-1] == f"end {2*len(expected):x} 0"
    assert len(lines) == 2*len(expected)+2
    observed = {v:{} for v in expected}
    for line in lines[1:-1]:
        parts = line.split()
        assert parts[0] == "case"
        w = [int(x,16) for x in parts[1:]]
        va,seed,_,root,flags = w[:5]
        assert va in roots and seed in (0,1) and seed not in observed[va]
        bias = root-va
        assert bias == lift.CODE_BIAS+(seed<<32)
        initial = w[5:39]
        i = 5+34+64+2+34+64
        n = w[i]; i+=1
        writes = dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2])); i+=2*n
        assert len(writes) == n and all(0<=b<=255 for b in writes.values())
        n = w[i]; i+=1
        got = dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2])); i+=2*n
        assert len(got) == n <= 2048
        ordered = sorted(got)
        assert all(a+8<=b for a,b in zip(ordered,ordered[1:]))
        n = w[i]; i+=1
        trace = w[i:i+n]; i+=n
        assert 0<len(trace)==n<=8192 and trace[0]==root
        n = w[i]; i+=1
        immutable = dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2])); i+=2*n
        assert len(immutable)==n<=65536
        n = w[i]; i+=1
        reads = set(w[i:i+n]); i+=n
        assert i==len(w) and len(reads)==n<=65536
        assert immutable.keys()<=reads and not immutable.keys()&writes.keys()
        r = roots[va]
        e = evidence[va]
        s = e["seeds"][seed]
        assert s["seed"]==seed and (s["read_bytes"],s["image_bytes"],s["trace_steps"])==(len(reads),len(immutable),len(trace))
        assert e["profile"]==r["bulk_fixture_profile"] and not e["fde_dependencies"]
        global_bound=(is_pose_tile and va in pt.TILE) or (is_display and va in dr.APP) or (is_remaining and va in rq.GLOBAL)
        assert r["conditional_global_binding"]==("g_pApp" if global_bound else "")
        deps = calls.closure(va,closure)
        ranges = [(bias+t,bias+t+closure[t]["size"]) for t in deps]
        assert all(pc%4==0 and any(lo<=pc<hi for lo,hi in ranges) for pc in trace)
        executed = {pc-bias for pc in trace}
        allowed = {bias+closure[t]["got_slot"]:bias+closure[t]["targets"][0] for t in deps if closure[t]["kind"]=="plt"}
        assert all(got[a]==v for a,v in allowed.items())
        copy = list(initial)
        if is_ui or is_display or is_world or is_remaining or is_hud:
            vectors=[lo|(hi<<64) for lo,hi in zip(w[39:103:2],w[40:103:2])]
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139],fpsr=w[104],
                       vectors=[lo|(hi<<64) for lo,hi in zip(w[139:203:2],w[140:203:2])])
            if is_hud:
                assert r["bulk_fixture_profile"]=="hud_object_fields" and not global_bound
                overlay=hr.overlay(copy,seed,va,hud_records)
                p=hud_records["pointer"]
                slot=bias+p["slot_va"];target=bias+p["target_va"]
                assert overlay[slot]==target and slot not in allowed and target not in allowed
                bound={slot,target}
                names=[p["symbol"]]
                if va==hr.ROOTS[1]:
                    g=hud_records["gui"]
                    gs=bias+g["slot_va"];gt=bias+g["target_va"]
                    assert overlay[gs]==gt
                    bound.update({gs,gt+16})
                    names.append(g["symbol"])
                assert not bound&allowed.keys()
                for a in bound:
                    allowed[a]=overlay.pop(a)
                object_names[va]=sorted(names)
                assert hr.validate(va,seed,(initial,flags,vectors,state,root),hud_records) is None
            elif is_remaining:
                assert r["bulk_fixture_profile"]=="remaining_query_fields" and global_bound and global_record is not None
                app,overlay=rq.payload(copy,seed,"app_zero")
                extra=rq.overlay(copy,seed,va)
                assert not set(overlay)&set(extra)
                overlay.update(extra)
                slot=bias+global_record["slot_va"];target=bias+global_record["target_va"]
                assert slot not in allowed and target not in allowed
                allowed.update({slot:target,target:app})
                assert set(range(slot,slot+8))|set(range(target,target+8))<=reads
                global_roots.add(va)
                assert rq.validate(va,seed,(initial,flags,vectors,state,root),image) is None
            elif is_world:
                assert r["bulk_fixture_profile"]=="world_count_predicate" and not global_bound and set(deps)=={va}
                overlay=wc.overlay(copy,seed,va)
                assert wc.validate(va,seed,(initial,flags,vectors,state,root)) is None
            elif is_ui:
                assert r["bulk_fixture_profile"]=="ui_correlated" and not global_bound
                overlay=uq.overlay(copy,seed,va)
                assert uq.validate(va,seed,(initial,flags,vectors,state,root)) is None
            else:
                assert r["bulk_fixture_profile"]=="display_object_fields" and e["object_fields"]==list(dr.FIELDS[va])
                overlay={}
                if global_bound:
                    assert global_record is not None
                    app,overlay=dr.payload(copy,seed,"app_zero")
                    slot=bias+global_record["slot_va"];target=bias+global_record["target_va"]
                    assert slot not in allowed and target not in allowed
                    allowed.update({slot:target,target:app})
                    assert set(range(slot,slot+8))|set(range(target,target+8))<=reads
                    global_roots.add(va)
                extra=dr.overlay(copy,seed,va,display_records)
                assert not set(overlay)&set(extra)
                fields=[(display_records["gui"],off,4) for off in dr.FIELDS[va]]
                used=[display_records["gui"]]
                for key,needed in (("x",dr.SCREEN_X),("y",dr.SCREEN_Y)):
                    if va in needed:
                        record=display_records[key]
                        fields.append((record,0,4));used.append(record)
                slots={bias+q["slot_va"]:bias+q["target_va"] for q in used}
                field_words=set()
                for q,off,size in fields:
                    at=q["target_va"]+off
                    assert off+size<=q["size"] and not image.overlaps_reloc(at,size)
                    field_words.add((bias+at)&~7)
                assert set(slots)|field_words<=extra.keys()
                assert all(extra[a]==value for a,value in slots.items())
                assert not (set(slots)|field_words)&allowed.keys()
                for a in set(slots)|field_words:
                    allowed[a]=extra.pop(a)
                overlay.update(extra)
                object_names[va]=sorted(q["symbol"] for q in used)
                assert dr.validate(va,seed,(initial,flags,vectors,state,root),display_records) is None
        elif is_fit:
            assert r["bulk_fixture_profile"]=="linear_fit_0" and e["order"]==0 and guarded[va] and not immutable and set(deps)=={va}
            overlay=lf.overlay(copy,seed,va,0)
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139],fpsr=w[104])
            assert lf.validate(va,seed,(initial,flags,None,state,root)) is None
        elif is_pose_tile:
            assert r["bulk_fixture_profile"]==("tile_world_chain" if global_bound else "pose_alternative")
            if global_bound:
                assert global_record is not None and pt.GET_GAME_LOGIC in deps and pt.GET_TILE_MAP in deps and not guarded[va]
                app,overlay=pt.payload(copy,seed,"app_zero")
                extra=pt.overlay(copy,seed,va,r)
                assert not set(overlay)&set(extra)
                overlay.update(extra)
                slot=bias+global_record["slot_va"];target=bias+global_record["target_va"]
                assert slot not in allowed and target not in allowed
                allowed.update({slot:target,target:app})
                assert set(range(slot,slot+8))|set(range(target,target+8))<=reads
                global_roots.add(va)
            else:
                overlay=pt.overlay(copy,seed,va,r)
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139],fpsr=w[104])
            assert pt.validate(va,seed,(initial,flags,None,state,root)) is None
        elif is_pose_more:
            assert r["bulk_fixture_profile"]=="pose_more" and guarded[va] and rt.ANGLE in deps
            overlay=pm.overlay(copy,seed,va,r)
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139],fpsr=w[104])
            assert pm.validate(va,seed,(initial,flags,None,state,root)) is None
        elif is_range:
            stride,proof=rr.increment_evidence(va,closure)
            assert stride is not None and stride==e["stride"]
            assert [list(p) for p in proof]==e["increment_evidence"]
            assert not guarded[va] and not immutable
            profile="correlated_erase" if va in rr.ERASE else "correlated_fill" if va in rr.FILL else "correlated_destroy"
            assert r["bulk_fixture_profile"]==profile
            overlay=rr.overlay(copy,seed,va,stride)
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139],fpsr=w[104])
            assert rr.validate(va,seed,stride,(initial,flags,None,state,root)) is None
        elif new:
            deque = va in fd.DEQUE_ASSIGN+fd.DEQUE_VALUE
            spec = fd.deque_spec(va,closure) if deque else None
            assert (list(spec) if spec else None)==e["deque_spec"]
            assert (not deque or spec is not None) and r["bulk_fixture_profile"] == ("deque_subtract" if deque else "facade_chain")
            bindings = s["bindings"]
            assert bool(bindings)==(va in fd.JOBS)
            assert len(bindings)==len({q["slot_va"] for q in bindings})
            for q in bindings:
                assert q==function_slots[q["slot_va"]]
                slot=bias+q["slot_va"]
                assert slot not in allowed
                allowed[slot]=bias+q["target_va"]
                pointer_names.setdefault(va,set()).add(q["symbol"])
            assert not immutable
            overlay = fd.overlay(copy,seed,va,r["bulk_fixture_profile"],spec)
            state=dict(trace=trace,got=list(got.items()),image_bytes=list(immutable.items()),reads=reads,
                       writes=list(writes.items()),registers=w[105:139])
            assert fd.validate(va,seed,(initial,flags,None,state,root),bindings,spec) is None
        elif va in LIST:
            assert r["bulk_fixture_profile"]=="list_0" and w[105]==2*seed
            overlay = rt.linked(copy,seed,va,0)
        elif va in PUNCH:
            assert r["bulk_fixture_profile"]=="punch_angles" and rt.ANGLE in executed
            overlay = rt.punch(copy,seed,va,r)
        else:
            assert r["bulk_fixture_profile"]=="facade_chain" and executed.intersection(rt.HELPERS)
            overlay = rt.facade(copy,seed,va,"facade_chain")
        # Initial empty distance fixtures collapse X0 onto the sentinel;
        # the fixture constructor is idempotent for both cases.
        assert copy==initial
        assert not set(overlay)&set(allowed)
        assert got=={**overlay,**allowed}
        bound_bytes = {a+j for a in allowed for j in range(8)}
        seeded = {a+j for a in got for j in range(8)}
        for a,v in got.items():
            if any(a-bias<p[2] and a+8-bias>p[0] for p in image.loads):
                assert allowed[a]==v
        assert not bound_bytes&immutable.keys()
        for a,b in immutable.items():
            original = image.immutable(a-bias,1)
            assert original is not None and original[0]==b
        sp = initial[32]
        for a in reads:
            assert a in seeded or a in immutable or sp-0x10000<=a<sp+0x10000
            if any(p[0]<=a-bias<p[2] for p in image.loads):
                assert a in bound_bytes or a in immutable
        assert not any(p[0]<=a-bias<p[2] for a in writes for p in image.loads)
        observed[va][seed] = len(immutable),len(reads)
    assert all(set(seeds)=={0,1} for seeds in observed.values())
    return dict(roots=roots,closure=set(closure),local=local,guarded=guarded,
                readonly={v:sum(x[0] for x in seeds.values()) for v,seeds in observed.items() if all(x[0] for x in seeds.values())},
                read_counts={v:sum(x[1] for x in seeds.values()) for v,seeds in observed.items()},
                pointer_names={v:sorted(names) for v,names in pointer_names.items()},global_roots=global_roots,object_names=object_names)
