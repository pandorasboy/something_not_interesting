"""Catalog promotion for the two pinned targeted-recovery batches.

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
}


def verify(data, text, symbols, batch, kind, prior_seen, prior_rejected):
    expected, considered, closure_count, digest = PINS[kind]
    report = json.loads((batch/"coverage.json").read_text())
    assert report["elf_sha256"] == lift.SHA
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
        assert not r["conditional_global_binding"]
        deps = calls.closure(va,closure)
        ranges = [(bias+t,bias+t+closure[t]["size"]) for t in deps]
        assert all(pc%4==0 and any(lo<=pc<hi for lo,hi in ranges) for pc in trace)
        executed = {pc-bias for pc in trace}
        allowed = {bias+closure[t]["got_slot"]:bias+closure[t]["targets"][0] for t in deps if closure[t]["kind"]=="plt"}
        assert all(got[a]==v for a,v in allowed.items())
        copy = list(initial)
        if va in LIST:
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
                read_counts={v:sum(x[1] for x in seeds.values()) for v,seeds in observed.items()})
