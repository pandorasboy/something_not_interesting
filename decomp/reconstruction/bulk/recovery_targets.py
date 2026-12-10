#!/usr/bin/env python3
"""Targeted recovery of pending facade, guarded punch and linked-list roots.

These are explicit synthetic fixture hypotheses, not native object layouts.
Original bytes, FDE extents, PLT relocations, immutable data, guarded FP,
trace, full register state and read/write comparisons use the existing
strict harness. A successful fixture is still pending catalog integration.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import struct

import fde_batch as fde
import provenance_batch as prov
import extra_fp
import extra_integer_simd
import global_batch as glob
import local_fp as local
from local_fp import calls, lift
from elf_image import Image

FACADE = (0x1489784, 0x14899f4, 0x1489a70, 0x1489a98, 0x14a9454,
          0x14a9484, 0x14a953c, 0x14d5f30, 0x14ebee0, 0x14ebf0c, 0x14ec9e4)
PUNCH = (0x1086a4c, 0x1095044, 0x10a5b14, 0x1200c04, 0x12071cc,
         0xde78b4, 0xdeabc0, 0xded624, 0xdf422c, 0xdf5938, 0xe088c4, 0xde950c, 0xdeacc0)
LIST = (0x151aef0, 0x156737c, 0x15bde98)
HELPERS = (0x15218b0, 0x15261b4)
ANGLE = 0xa55e6c
CATALOG = 16430028979
ORIGINAL_OVERLAY = prov.overlay
ORIGINAL_GETSOURCE = inspect.getsource


def linked(initial, seed, va, offset):
    """Two independent address biases; empty and two-element routes."""
    base = initial[0]
    mid = 0x39000000 + (seed << 32)
    first = mid + 0x1000
    words = {}
    if va == LIST[0]:
        sentinel = base + offset
        for off in range(0, 40, 8):
            words[base + off] = 0
        words[sentinel] = first if seed else sentinel
        words[sentinel + 8] = mid if seed else sentinel
    else:
        sentinel = initial[1]
        first = initial[0]
        if not seed:
            initial[0] = sentinel
        words[sentinel] = sentinel
        words[sentinel + 8] = sentinel
    if seed:
        words[first] = mid
        words[first + 8] = sentinel
        words[mid] = sentinel
        words[mid + 8] = first
    return words


def facade(initial, seed, va, profile):
    """Bounded smart-pointer chain; wrapper/Job layouts remain hypotheses."""
    if va in (0x1489a98, 0x14a9454):
        initial[1] = seed
        if va == 0x1489a98:
            initial[2] = seed
    words = {}
    base = initial[0]
    internal = 0x3a000000 + (seed << 32)
    manager = internal + 0x10000
    session = internal + 0x20000
    facade_object = internal + 0x30000
    for node in (base, internal, manager, session, facade_object):
        for off in range(0, 0x308, 8):
            words[node + off] = 0
    # Exact getManager uses +192, the SmartPtr helper reads +120,
    # and ConfigurationClient::isReady loads its manager at +24.
    # Root +0, +8 and +152 remain explicit wrapper/job hypotheses.
    words[base] = internal if profile == "facade_chain" else facade_object
    words[base+8] = internal
    words[base+24] = manager
    words[base+152] = internal
    words[base+192] = manager
    words[facade_object] = internal
    words[facade_object+8] = internal
    words[facade_object+24] = manager
    words[facade_object+192] = manager
    words[internal] = internal
    words[internal+192] = manager
    words[manager+120] = session
    if va == 0x14a953c:
        for off in range(0, 64, 8):
            words[initial[8]+off] = 0
    return words


def punch(initial, seed, va, row):
    """Exact callers share 7600/7604 angle and 7704 step fields.

    Render-object methods take the avatar in X1; avatar methods in X0.
    Explicit finite lanes and adjacent control bytes precede execution.
    """
    if va in PUNCH[:5]:
        initial[2] = seed
        initial[3] = seed + 1
        base = initial[1]
        words = {initial[0]+24: 0}
    else:
        base = initial[0]
        words = {base+9464:0}
        for off in (10400,10408,10416,10424):
            words[base+off] = 0
    for off in range(7480, 7712, 8):
        words[base+off] = 0
    words[base+7704] = 0x3d800000 if seed == 0 else 0x3e000000
    words[base+7600] = 0x41a0000041200000 if seed == 0 else 0xc1a00000c1200000
    words[base+7560] = 0x3f000000 if seed == 0 else 0x3f800000
    words[base+7584] = 0x3f80000041200000 if seed == 0 else 0x40000000c1200000
    words[base+7592] = 0x3f80000041a00000 if seed == 0 else 0x40000000c1a00000
    return words


def instrumented_source(fn):
    source = ORIGINAL_GETSOURCE(fn)
    if fn is not calls.native_case:
        return source
    def inject(old, new):
        nonlocal source
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    inject("            diagnostic.update(reason=reason,**details)\n",
           "            diagnostic.update(reason=reason,**details)\n"
           "            diagnostic['x0_x8']=[u.reg_read(r) for r in ids[:9]]\n"
           "            diagnostic['q0_q4']=[hex(u.reg_read(r)) for r in vids[:5]]\n"
           "            diagnostic['trace_tail']=trace[-24:]\n")
    inject('                expected=sorted(expected),links=list(links))\n',
           '                expected=sorted(expected),links=list(links),\n'
           '                x0_x8=[u.reg_read(r) for r in ids[:9]],\n'
           '                q0_q4=[hex(u.reg_read(r)) for r in vids[:5]],trace_tail=trace[-24:])\n')
    return source


def check_fixture(va, seed, fixture):
    initial, _, _, state, _ = fixture
    bias = lift.CODE_BIAS + (seed << 32)
    executed = {pc - bias for pc in state["trace"]}
    if va in FACADE and not executed.intersection(HELPERS):
        return "shared_helper_not_executed"
    if va in PUNCH and ANGLE not in executed:
        return "angle_helper_not_executed"
    if va in LIST and state["registers"][0] != 2 * seed:
        return "linked_list_count_mismatch"
    # Do not accept a new fixture that relies on random background object
    # memory. Stack scratch, explicit overlays/bindings and exact image
    # bytes are distinct, and every observed read is retained for C++.
    seeded = {a+j for a, _ in state["got"] for j in range(8)}
    immutable = {a for a, _ in state["image_bytes"]}
    sp = initial[32]
    missing = sorted(a for a in state["reads"] if a not in seeded and a not in immutable
                     and not sp-0x10000 <= a < sp+0x10000)
    if missing:
        return "read_outside_explicit_fixture:" + ",".join(hex(a) for a in missing[:32])
    return None


def generate(a):
    data = a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest() == lift.SHA
    image = Image(data)
    summary = json.loads((a.catalog / "catalog-summary.json").read_text())
    assert summary["elf_sha256"] == lift.SHA
    assert summary["unique_modeled_dynamic_starts"] == 17077
    native = {int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    available, _, uses_global, graph = fde.collect(data, a.leaf, a.previous)
    global_record = glob.binding(image, available)
    a.out.mkdir()
    roots = FACADE + PUNCH if a.retry_only else FACADE + PUNCH + LIST
    assert len(set(roots)) == len(roots)
    evidence, rejected, accepted = [], [], []
    inspection = {}
    # Failure PCs are interior instructions; preserve actual enclosing starts.
    helper_starts = (0x15218a4, 0x15261a8)
    helper_words = ['d10043ff','f90007e0','f94007e0','f9400000','910043ff','d65f03c0']
    assert all(available[h]['words'] == helper_words for h in helper_starts)
    graph_members = {t for va in roots if va in available for t in calls.closure(va, available)}
    for va in sorted(graph_members | set(roots) | set(helper_starts) | {ANGLE}):
        row = available.get(va)
        if row:
            raw = b"".join(struct.pack("<I", int(w,16)) for w in row["words"])
            inspection[f"{va:08x}"] = dict(size=row["size"], kind=row["kind"],
                body_sha256=hashlib.sha256(raw).hexdigest(), words=row["words"],
                ops=row["ops"], targets=row["targets"], fde_evidence=row.get("fde_evidence"))
        else:
            inspection[f"{va:08x}"] = {"reason":"not_in_exact_closed_graph"}
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    inspect.getsource = instrumented_source
    try:
        with (a.out/"call-fixtures.txt").open("w") as out:
            out.write("gt403-call-immutable-fixtures-v1\n")
            for va in roots:
                n = native[va]
                assert n["defined_symbol"] == "1" and not n["machine_lift"] and not n["semantic_model"]
                failures = {}
                if va not in available:
                    rejected.append(dict(elf_va=f"{va:08x}",name=n["name"],
                        reasons=json.dumps({"closure":{"reason":"not_in_exact_closed_graph"}})))
                    continue
                row = available[va]
                record = global_record if uses_global[va] else None
                if va in FACADE:
                    profiles = ("facade_chain", "facade_terminal")
                elif va in PUNCH:
                    profiles = ("punch_angles",)
                else:
                    profiles = ("list_0","list_8","list_16") if va == LIST[0] else ("list_0",)
                for profile in profiles:
                    def overlay(initial, seed, active):
                        assert active == profile
                        prov.aligned.initial_values(initial, seed, "aligned_plain")
                        if active.startswith("list_"):
                            words = linked(initial, seed, va, int(active.split("_")[1]))
                        elif active.startswith("facade_"):
                            words = facade(initial, seed, va, active)
                        else:
                            words = punch(initial, seed, va, row)
                        assert len(words) <= 2048
                        return words
                    prov.overlay = overlay
                    fixtures = []
                    for seed in (0,1):
                        fixture, reason, diag, restarts = prov.discover(image, record, profile, va, available, seed)
                        if not reason:
                            reason = check_fixture(va, seed, fixture)
                        if reason:
                            failures[f"{profile}:{seed}"] = dict(reason=reason,diagnostic=diag,discovery_restarts=restarts)
                            break
                        fixtures.append(fixture)
                    if len(fixtures) != 2:
                        continue
                    row["bulk_fixture_profile"] = profile
                    row["conditional_global_binding"] = "g_pApp" if record else ""
                    for seed, fixture in enumerate(fixtures):
                        calls.write_fixture(out, va, seed, fixture)
                    accepted.append(va)
                    evidence.append(dict(va=va,profile=profile,prior_failures=failures,
                        fde_dependencies=sorted(t for t in calls.closure(va,available) if available[t]["kind"]=="eh_frame"),
                        seeds=[dict(seed=i,read_bytes=len(f[3]["reads"]),image_bytes=len(f[3]["image_bytes"]),
                            trace_steps=len(f[3]["trace"])) for i,f in enumerate(fixtures)]))
                    break
                else:
                    rejected.append(dict(elf_va=f"{va:08x}",name=n["name"],reasons=json.dumps(failures,sort_keys=True)))
            out.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay = ORIGINAL_OVERLAY
        inspect.getsource = ORIGINAL_GETSOURCE
    assert len(accepted)+len(rejected)==len(roots)
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        w.writeheader()
        w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(global_record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,considered=len(roots),lifted=len(accepted),
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,graph=graph,
        classification="pending_catalog_exact_native_and_compiled_replay")
    if accepted:
        accepted.sort()
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[va] for va in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=va,native_cases_passed=2) for va in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)
    print("accepted:", " ".join(hex(x) for x in accepted),flush=True)
    for r in rejected:
        reasons=json.loads(r["reasons"])
        print("rejected",r["elf_va"],{k:v["reason"] for k,v in reasons.items()},flush=True)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retry-only",action="store_true",help="exclude the three verified linked-list roots")
    for arg in ("elf","catalog","leaf","previous","out"):
        parser.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(parser.parse_args())
