#!/usr/bin/env python3
"""Catalog validation of exact-object/tree and forward primary-vtable batches."""
import bisect
import hashlib
import collections
import csv
import json
import pathlib
import re
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import fde_batch as fde
import object_batch as obj
import virtual_batch as virt
import lift_calls as calls
from elf_image import Image
from lift_virtual import primary_tables,owner_for

SHA=calls.lift.SHA
EXPECTED={
    "objects":dict(considered=170,lifted=152,closure_functions=179,actual_readonly_roots=26,
        conditional_global_roots=0,conditional_object_roots=37,synthetic_scalar_roots=24,
        distinct_fde_dependencies=3,profile_counts={"avatar_inline":34,"wide_zero":2,"tree_iterator":115,"aligned_fields":1},
        classification="exact_object_and_tree_candidate_until_compiled_full_state_trace_read_write_replay"),
    "immutable_retry":dict(considered=26,lifted=22,closure_functions=25,actual_readonly_roots=4,
        conditional_global_roots=0,conditional_object_roots=4,synthetic_scalar_roots=0,
        distinct_fde_dependencies=1,profile_counts={"tree_iterator":18,"aligned_fields":1,"avatar_inline":3},
        classification="exact_immutable_object_and_identical_tree_helper_candidate_until_compiled_replay"),
    "virtual":dict(considered=12,lifted=11,closure_functions=29,actual_readonly_roots=4,
        conditional_global_roots=4,distinct_fde_dependencies=0,virtual_sites=11,profile_counts={"aligned_plain":11},
        classification="conditional_primary_vtable_forward_cfg_candidate_until_compiled_full_state_trace_read_write_replay"),
}

def verify(data,text,symbols,batch,kind,global_binding,names,prior_seen,prior_rejected):
    image=Image(data)
    report=json.loads((batch/"coverage.json").read_text())
    expected=EXPECTED[kind]
    assert all(report[k]==v for k,v in expected.items())
    accepted=expected["lifted"];considered=expected["considered"]
    assert report["elf_sha256"]==SHA and report["source_catalog_artifact"]==(16413902490 if kind=="immutable_retry" else 16410979521)
    assert report["source_leaf_artifact"]==16325867956 and report["source_calls_artifact"]==16328670471
    assert report["eligible"]==considered and report["native_cases_passed"]==2*accepted and report["semantic_coverage_credit"]==0
    assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(8192,32,8192)
    assert (batch/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
    assert json.loads((batch/"global-binding.json").read_text())==global_binding
    if kind=="objects":
        assert report["source_rejection_artifacts"]==[16410486587,16411540172] and report["tree_candidates"]==116
        objects=obj.objects(image)
        obj_records=json.loads((batch/"object-slots.json").read_text())
        assert len(obj_records)==len(objects) and {r["slot_va"]:r for r in obj_records}==objects
        evidence_file="object-evidence.json"
    elif kind=="immutable_retry":
        import immutable_retry as retry
        assert report["source_rejection_artifacts"]==[16410486587,16411540172,16412659186]
        assert report["tree_candidates"]==21 and report["new_immutable_slots"]==113
        objects,new_slots=retry.immutable_slots(image)
        assert len(new_slots)==113
        obj_records=json.loads((batch/"object-slots.json").read_text())
        assert len(obj_records)==8 and len({r["slot_va"] for r in obj_records})==8
        assert all(objects[r["slot_va"]]==r for r in obj_records)
        aliases_list=json.loads((batch/"tree-aliases.json").read_text())
        aliases={r["va"]:r for r in aliases_list}
        assert len(aliases_list)==len(aliases)==2
        evidence_file="object-evidence.json"
    else:
        objects={}
        tables,table_report=primary_tables(image,set(symbols))
        assert table_report==report["table_report"]
        evidence_file="virtual-evidence.json"
    roots=json.loads((batch/"manifest.json").read_text())
    root_by_va={r["va"]:r for r in roots}
    closure_records=json.loads((batch/"closure-manifest.json").read_text())
    closure={r["va"]:r for r in closure_records}
    assert len(roots)==len(root_by_va)==accepted and len(closure_records)==len(closure)==expected["closure_functions"]
    assert all(closure[va]==r and r["kind"]=="text" for va,r in root_by_va.items())
    assert set(closure)==set().union(*(set(calls.closure(va,closure)) for va in root_by_va))
    with (batch/"rejected-candidates.tsv").open() as f:
        rejected=list(csv.DictReader(f,delimiter="\t"))
    rejected_vas={int(r["elf_va"],16) for r in rejected}
    assert len(rejected)==len(rejected_vas)==considered-accepted and not rejected_vas&root_by_va.keys()
    considered_vas=set(root_by_va)|rejected_vas
    assert len(considered_vas)==considered
    if kind=="objects":
        assert len(prior_rejected)==404 and considered_vas<=prior_rejected and considered_vas<=prior_seen
    elif kind=="immutable_retry":
        assert len(prior_rejected)==253 and considered_vas<=prior_rejected and considered_vas<=prior_seen
    else:assert not considered_vas&prior_seen
    oracle=json.loads((batch/"native-oracle-functions.json").read_text())
    assert len(oracle)==accepted and {r["va"]:r["native_cases_passed"] for r in oracle}=={va:2 for va in root_by_va}
    evidence_list=json.loads((batch/evidence_file).read_text())
    evidence={r["va"]:r for r in evidence_list}
    assert len(evidence_list)==len(evidence)==accepted and evidence.keys()==root_by_va.keys()
    assert dict(collections.Counter(r["bulk_fixture_profile"] for r in roots))==expected["profile_counts"]
    fde_extents,_=fde.fde_extents(data,text,symbols)
    used_fde={r["va"] for r in closure_records if r["kind"]=="eh_frame"}
    assert len(used_fde)==expected["distinct_fde_dependencies"]
    stubs,_=calls.resolved_plt(data)
    starts=sorted(symbols)
    guarded={};local={};validated={}
    old=(calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET)
    calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET=8192,32,8192
    try:
        if kind=="virtual":
            decode_virtual=virt.cfg_decoder()
            virt.self_test(decode_virtual)
        for r in sorted(closure_records,key=lambda r:r["depth"]):
            va=r["va"];size=r["size"];targets=r["targets"]
            assert targets==sorted(set(targets)) and all(t in validated and closure[t]["depth"]<r["depth"] for t in targets)
            assert r["depth"]==(1+max(closure[t]["depth"] for t in targets) if targets else 0)
            assert 0<=r["depth"]<=32
            if r["kind"] in ("text","eh_frame"):
                if r["kind"]=="text":
                    assert va in symbols and {s for s,_ in symbols[va]}=={size}
                    assert r["aliases"]==sorted({n for _,n in symbols[va]})
                    i=bisect.bisect_right(starts,va)
                    assert i==len(starts) or starts[i]>=va+size
                else:assert not r["aliases"] and r["fde_evidence"]==fde_extents[va]
                assert 4<=size<=8192 and size%4==va%4==0
                assert text[3]<=va<va+size<=text[3]+text[5]
                off=text[4]+va-text[3]
                words=[int(w,16) for w in r["words"]]
                assert len(words)*4==size and data[off:off+size]==b"".join(w.to_bytes(4,"little") for w in words)
                if "virtual_binding" in r:
                    assert kind=="virtual" and va in root_by_va
                    table=owner_for(names[va],tables)
                    assert table is not None
                    decoded,why=decode_virtual(va,words,table,validated)
                    assert why is None
                    assert decoded["virtual_binding"]==r["virtual_binding"] and decoded["virtual_sites"]==r["virtual_sites"]
                    ops,actual_targets=decoded["ops"],decoded["targets"]
                else:
                    decoded,why=calls.decode_extent(va,words)
                    assert why is None
                    ops,actual_targets=decoded
                assert [list(o) for o in ops]==r["ops"] and sorted(actual_targets)==targets
            else:
                assert r["kind"]=="plt" and va in stubs
                stub=stubs[va]
                assert all(r[k]==stub[k] for k in ("size","words","aliases","targets","got_slot","relocation_symbol_index","kind"))
                assert r["ops"]==[list(o) for o in stub["ops"]]
            guarded[va]=any(o[0].startswith("fp_") for o in r["ops"]) or any(guarded[t] for t in targets)
            local[va]=r["kind"]=="plt" or "virtual_binding" in r or any(local[t] for t in targets)
            cyclic=calls.lift.has_back_edge(r["ops"]) or any(closure[t]["contains_internal_loop"] for t in targets)
            bound=8192 if cyclic else len(r["ops"])+sum(closure[o[3]]["expanded_instruction_bound"] for o in r["ops"]
                if o[0] in ("call","tail","plt_jump","virtual_call","virtual_tail"))
            assert r["contains_fp"]==guarded[va] and r["contains_internal_loop"]==cyclic
            assert r["expanded_instruction_bound"]==bound<=8192
            validated[va]=r
    finally:calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET=old
    if kind=="objects" and any(r["bulk_fixture_profile"].startswith("tree_") for r in roots):
        obj.check_helpers(closure)
    if kind=="immutable_retry":
        import hashlib
        for va,r in aliases.items():
            canonical=r["canonical_va"];n=r["size"]
            assert canonical in obj.TREE_HELPERS and va in fde_extents and canonical in fde_extents
            assert fde_extents[va]["size"]==fde_extents[canonical]["size"]==n
            off=text[4]+va-text[3];other=text[4]+canonical-text[3]
            raw=data[off:off+n]
            assert raw==data[other:other+n] and hashlib.sha256(raw).hexdigest()==r["sha256"]
        assert used_fde<=aliases.keys()
        used_objects=set()
    # Independently parse fixture state, exact relocation overlay, trace,
    # complete read/write sets and original immutable bytes.
    header=(batch/"leaf.hpp").read_text()
    gp=int(re.search(r"std::array<std::uint64_t,(\d+)> x\{\}",header).group(1))
    vectors=int(re.search(r"std::array<V128,(\d+)> v\{\}",header).group(1))
    assert (gp,vectors)==(34,32)
    lines=(batch/"call-fixtures.txt").read_text().splitlines()
    assert lines[0]=="gt403-call-immutable-fixtures-v1" and lines[-1]==f"end {2*accepted:x} 0"
    assert len(lines)==2*accepted+2
    observed=collections.defaultdict(dict)
    object_names=collections.defaultdict(set);scalar_roots=set();global_roots=set()
    fde_counts={};virtual_rows={}
    for line in lines[1:-1]:
        parts=line.split();assert parts[0]=="case"
        w=[int(x,16) for x in parts[1:]]
        va,seed,_,root,flags=w[:5]
        assert va in root_by_va and seed in (0,1) and seed not in observed[va]
        bias=root-va
        assert bias==calls.lift.CODE_BIAS+(seed<<32)
        initial=w[5:5+gp]
        i=5+gp+2*vectors+2+gp+2*vectors
        n=w[i];i+=1
        writes=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(writes)==n and all(0<=b<=255 for b in writes.values())
        n=w[i];i+=1
        got=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(got)==n<=2048
        ordered=sorted(got)
        assert all(a+8<=b for a,b in zip(ordered,ordered[1:]))
        n=w[i];i+=1
        trace=w[i:i+n];i+=n
        assert 0<len(trace)==n<=8192 and trace[0]==root
        n=w[i];i+=1
        immutable=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(immutable)==n<=65536
        n=w[i];i+=1
        reads=set(w[i:i+n]);i+=n
        assert i==len(w) and len(reads)==n<=65536
        assert immutable.keys()<=reads and not immutable.keys()&writes.keys()
        e=evidence[va];s=e["seeds"][seed];r=root_by_va[va]
        assert s["seed"]==seed and 0<=s["discovery_restarts"]<=64
        assert (len(immutable),len(reads))==(s["image_bytes"],s["read_bytes"])
        assert e["profile"]==r["bulk_fixture_profile"]
        deps=calls.closure(va,closure)
        ranges=[(bias+t,bias+t+closure[t]["size"]) for t in deps]
        assert all(pc%4==0 and any(lo<=pc<hi for lo,hi in ranges) for pc in trace)
        exact_fde=sorted(t for t in deps if closure[t]["kind"]=="eh_frame")
        assert e["fde_dependencies"]==exact_fde
        if exact_fde:fde_counts[va]=len(exact_fde)
        allowed={}
        for t in deps:
            dep=closure[t]
            if dep["kind"]=="plt":allowed[bias+dep["got_slot"]]=bias+dep["targets"][0]
        uses=bool(set(deps)&set(global_binding["helper_vas"]))
        assert uses==e["global_binding"]==bool(r["conditional_global_binding"])
        if uses:
            global_roots.add(va)
            slot=global_binding["slot_va"];target=global_binding["target_va"]
            app=0x33001000+(seed<<32);game=0x33020000+(seed<<32)
            allowed[bias+slot]=bias+target;allowed[bias+target]=app
            assert got[app+2568]==game
            assert any(bias+h+4 in trace and bias+h+8 in trace for h in set(deps)&set(global_binding["helper_vas"]))
        scalar_words={};scalar_bytes=set()
        if kind in ("objects","immutable_retry"):
            bindings=s["object_bindings"]
            assert len(bindings)<=16 and len({b["slot_va"] for b in bindings})==len(bindings)
            for b in bindings:
                assert objects[b["slot_va"]]==b
                slot=bias+b["slot_va"];target=bias+b["target_va"]
                assert slot not in allowed
                allowed[slot]=target
                assert set(range(slot,slot+8))<=reads
                object_names[va].add(b["symbol"])
                if kind=="immutable_retry":
                    used_objects.add(b["slot_va"])
                    if b["slot_va"] in new_slots:
                        assert any(target<=at<target+b["size"] for at in immutable)
                if b["mode"]=="synthetic_scalar":
                    scalar_roots.add(va)
                    span=set(range(target,target+b["size"]));word=target&~7
                    assert not span&scalar_bytes
                    scalar_bytes.update(span)
                    scalar_words[word]=scalar_words.get(word,0)|(b["seed_values"][seed]<<((target-word)*8))
            assert not scalar_words.keys()&allowed.keys()
            if e["profile"].startswith("tree_"):
                copy=list(initial)
                expected_tree=obj.tree_overlay(copy,seed,e["profile"])
                assert copy==initial and all(got[a]==v for a,v in expected_tree.items())
                helpers=set(deps)&(set(aliases) if kind=="immutable_retry" else set(obj.TREE_HELPERS))
                if kind=="immutable_retry":assert sorted(helpers)==e["tree_aliases"]
                assert helpers and any(bias+h<=pc<bias+h+closure[h]["size"] for pc in trace for h in helpers)
            else:
                assert bindings
                if kind=="immutable_retry":assert any(b["slot_va"] in new_slots for b in bindings)
        else:
            binding=r["virtual_binding"]
            assert e["virtual_binding"]==binding and e["virtual_sites"]==r["virtual_sites"]
            vptr=initial[0]
            assert got[vptr]==bias+binding["address_point"] and set(range(vptr,vptr+8))<=reads
            assert vptr%16==0
            for b in binding["slots"]:
                slot=bias+b["slot_va"];target=bias+b["target_va"]
                assert slot not in allowed
                allowed[slot]=target
                assert set(range(slot,slot+8))<=reads
            sites={bias+va+4*j:bias+o[3] for j,o in enumerate(r["ops"]) if o[0] in ("virtual_call","virtual_tail")}
            assert any(pc in sites for pc in trace)
            assert all(j+1<len(trace) and trace[j+1]==sites[pc] for j,pc in enumerate(trace) if pc in sites)
            virtual_rows[va]=dict(owner=binding["owner"],address_point=binding["address_point"],sites=r["virtual_sites"])
        bound_bytes={a+j for a in allowed for j in range(8)}|scalar_bytes
        allowed.update(scalar_words)
        assert all(got[a]==v for a,v in allowed.items())
        for a,v in got.items():
            if any(a-bias<p[2] and a+8-bias>p[0] for p in image.loads):assert allowed[a]==v
        assert not bound_bytes&immutable.keys()
        for a,b in immutable.items():
            raw=image.immutable(a-bias,1)
            assert raw is not None and raw[0]==b
        for a in reads:
            if any(p[0]<=a-bias<p[2] for p in image.loads):assert a in bound_bytes or a in immutable
        assert not any(p[0]<=a-bias<p[2] for a in writes for p in image.loads)
        observed[va][seed]=(len(immutable),len(reads))
    assert observed.keys()==root_by_va.keys() and all(set(seeds)=={0,1} for seeds in observed.values())
    readonly={va:sum(n[0] for n in seeds.values()) for va,seeds in observed.items() if all(n[0] for n in seeds.values())}
    reads={va:sum(n[1] for n in seeds.values()) for va,seeds in observed.items()}
    assert len(readonly)==expected["actual_readonly_roots"] and len(global_roots)==expected["conditional_global_roots"]
    if kind=="immutable_retry":assert used_objects=={r["slot_va"] for r in obj_records}
    if kind in ("objects","immutable_retry"):
        assert len(object_names)==expected["conditional_object_roots"] and len(scalar_roots)==expected["synthetic_scalar_roots"]
    else:assert len(virtual_rows)==accepted and sum(r["sites"] for r in virtual_rows.values())==expected["virtual_sites"]
    return dict(roots=root_by_va,closure=set(closure),considered=considered_vas,rejected=rejected_vas,
        local={va:local[va] or va in global_roots or va in object_names for va in root_by_va},
        guarded={va:guarded[va] for va in root_by_va},readonly=readonly,read_counts=reads,
        fde_counts=fde_counts,fde_dependencies=used_fde,global_roots=global_roots,
        object_names={va:sorted(names) for va,names in object_names.items()},scalar_roots=scalar_roots,
        virtual_rows=virtual_rows)


def verify_switch(data,text,symbols,batch,prior_seen,scheduled=False,memory=False):
    """Re-decode each exact table and independently check every selector replay."""
    import switch_batch as switch
    image=Image(data)
    report=json.loads((batch/"coverage.json").read_text())
    if memory:
        assert not scheduled
        from memory_selector_switch import decode_factory
        decode=decode_factory()
        accepted,total,source=1,60,16500551893
        expected_vas={0xd5fadc}
        pins={
            "manifest.json":"b6ac459258d892df0b82fe3cf28ade22f3cc3aa464eda22e867dfc87478ec5f5",
            "closure-manifest.json":"b6ac459258d892df0b82fe3cf28ade22f3cc3aa464eda22e867dfc87478ec5f5",
            "coverage.json":"bf9b556b895e03c606d0014d4ffcd7e4598948cc6cd8d60721e8309e6a63e7d3",
            "switch-evidence.json":"bedb8a332a926495f48ca8e700185119347f2dc1151749964ac2c32689281403",
            "native-cpp-result.txt":"bcf671f92c22d92c4382fb9b8d4fbe9a07e54be7218b183820485ddd09195e40",
            "call-fixtures.txt":"4d3a68e245af26f27bdf216e3a93ec46bee8777e9bb9a0f912b45fc4a531348c",
            "native-oracle-functions.json":"f0e7ecf7fab773c606de59dee41ba435fe788fb3180f5af4bf65a412f5d7abb2",
            "structural-diagnostics.json":"566604748db74277dfdfa22a604bfcd559359b9e4cc5326c48da7eedd5d75ca6",
        }
        for filename,digest in pins.items():
            assert hashlib.sha256((batch/filename).read_bytes()).hexdigest()==digest
        assert sum(report["structural_rejections"].values())==380
    elif scheduled:
        from scheduled_switch import decode_factory
        decode=decode_factory()
        accepted,total,source=6,1074,16415383362
        expected_vas={0xa04898,0xa04f5c,0xa559dc,0xb559fc,0xb55a30,0xbae618}
    else:
        decode=switch.decode_switch
        accepted,total,source=7,120,16413902490
        expected_vas={0xa018a8,0xa02104,0xa0297c,0xa0322c,0xa03a34,0xa04160,0x16c86e4}
    assert report["elf_sha256"]==SHA and report["source_catalog_artifact"]==source
    assert report["source_leaf_artifact"]==16325867956 and report["source_calls_artifact"]==16328670471
    assert (report["eligible"],report["considered"],report["lifted"],report["closure_functions"],report["native_cases_passed"])==(accepted,accepted,accepted,accepted,total)
    assert report["semantic_coverage_credit"]==0 and report["profile_counts"]=={"aligned_normal":accepted}
    assert (report["max_extent"],report["depth_limit"],report["execution_budget"])==(1024,32,8192)
    assert report["classification"]==("exact_memory_selector_switch_table_exhaustive_index_replay_candidate" if memory else "exact_scheduled_switch_table_exhaustive_index_replay_candidate" if scheduled else "exact_compact_switch_table_exhaustive_index_replay_candidate")
    assert (batch/"native-cpp-result.txt").read_text().strip()==f"{total} direct native/compiled C++ fixture cases passed"
    roots=json.loads((batch/"manifest.json").read_text())
    rows={r["va"]:r for r in roots}
    assert len(roots)==len(rows)==accepted and not rows.keys()&prior_seen
    assert set(rows)==expected_vas
    assert json.loads((batch/"closure-manifest.json").read_text())==roots
    assert not list(csv.DictReader((batch/"rejected-candidates.tsv").open(),delimiter="\t"))
    evidence_list=json.loads((batch/"switch-evidence.json").read_text())
    evidence={r["va"]:r for r in evidence_list}
    assert len(evidence_list)==len(evidence)==accepted and evidence.keys()==rows.keys()
    counts={};guarded={};starts=sorted(symbols)
    for va,r in rows.items():
        size=r["size"]
        assert r["kind"]=="text" and va in symbols and {s for s,_ in symbols[va]}=={size}
        assert r["aliases"]==sorted({n for _,n in symbols[va]})
        assert 4<=size<=1024 and va%4==size%4==0 and text[3]<=va<va+size<=text[3]+text[5]
        i=bisect.bisect_right(starts,va)
        assert i==len(starts) or starts[i]>=va+size
        words=[int(w,16) for w in r["words"]];off=text[4]+va-text[3]
        assert len(words)*4==size and data[off:off+size]==b"".join(w.to_bytes(4,"little") for w in words)
        decoded,why=decode(va,words,image)
        if scheduled or memory:assert switch.decode_switch(va,words,image)[1] is not None
        if memory:
            from scheduled_switch import decode_factory as scheduled_decode
            assert scheduled_decode()(va,words,image)[1] is not None
        assert why is None and decoded["switch_evidence"]==r["switch_evidence"]==evidence[va]["switch"]
        assert json.loads(json.dumps(decoded["ops"]))==r["ops"] and decoded["targets"]==r["targets"]==[]
        assert r["depth"]==0 and r["contains_internal_loop"]==calls.lift.has_back_edge(r["ops"])
        assert r["expanded_instruction_bound"]==(8192 if r["contains_internal_loop"] else len(words))
        guarded[va]=any(o[0].startswith("fp_") for o in r["ops"])
        assert r["contains_fp"]==guarded[va]
        counts[va]=2*(r["switch_evidence"]["limit"]+2)
        assert len(evidence[va]["cases"])==counts[va] and evidence[va]["profile"]==r["bulk_fixture_profile"]=="aligned_normal"
    oracle=json.loads((batch/"native-oracle-functions.json").read_text())
    assert len(oracle)==accepted and {r["va"]:r["native_cases_passed"] for r in oracle}==counts and sum(counts.values())==total
    lines=(batch/"call-fixtures.txt").read_text().splitlines()
    assert len(lines)==total+2 and lines[0]=="gt403-call-immutable-fixtures-v1" and lines[-1]==f"end {total:x} 0"
    observed=collections.defaultdict(set);readonly=collections.Counter();read_counts=collections.Counter()
    for line in lines[1:-1]:
        parts=line.split();assert parts[0]=="case"
        w=[int(x,16) for x in parts[1:]]
        va,k,exhausted,root,flags=w[:5];assert not exhausted
        r=rows[va];e=r["switch_evidence"]
        assert 0<=k<counts[va] and k not in observed[va]
        index,seed=divmod(k,2);bias=root-va
        assert bias==calls.lift.CODE_BIAS+(seed<<32)
        initial=w[5:39]
        if not memory:assert initial[e["entry_index_register"]]==(index-e["selector_delta"])&0xffffffff
        i=5+34+64+2+34+64
        n=w[i];i+=1;writes=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(writes)==n and all(0<=b<=255 for b in writes.values())
        n=w[i];i+=1;got=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(got)==n<=2048
        n=w[i];i+=1;trace=w[i:i+n];i+=n
        assert 0<len(trace)==n<=r["expanded_instruction_bound"] and trace[0]==root
        assert all(root<=pc<root+r["size"] and pc%4==0 for pc in trace)
        n=w[i];i+=1;immutable=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
        assert len(immutable)==n<=65536
        n=w[i];i+=1;reads=set(w[i:i+n]);i+=n
        assert i==len(w) and len(reads)==n<=65536
        assert immutable.keys()<=reads and not immutable.keys()&writes.keys()
        assert all(image.immutable(at-bias,1)==bytes([b]) for at,b in immutable.items())
        assert not any(at-bias<s[2] and at+8-bias>s[0] for at in got for s in image.loads)
        assert all(at in immutable for at in reads if any(s[0]<=at-bias<s[2] for s in image.loads))
        assert not any(s[0]<=at-bias<s[2] for at in writes for s in image.loads)
        pc=root+4*e["instruction_index"]
        if index<=e["limit"]:
            assert pc in trace and trace[trace.index(pc)+1]==bias+e["destinations"][index]
            at=bias+e["table_va"]+index*e["element_bytes"]
            assert set(range(at,at+e["element_bytes"]))<=immutable.keys()
        else:assert pc not in trace and bias+e["default_va"] in trace
        s=evidence[va]["cases"][k]
        if memory:
            field=initial[e["entry_index_register"]]+e["selector_memory_offset"]
            nbytes=e["selector_memory_bits"]//8
            assert nbytes==4 and field%8+nbytes<=8 and (field&~7) in got
            selector=(got[field&~7]>>(8*(field%8)))&((1<<(8*nbytes))-1)
            assert selector==(index-e["selector_delta"])&0xffffffff
            assert set(range(field,field+nbytes))<=reads
            assert root+4*e["selector_load_index"] in trace
            assert s["selector_address"]==field and s["selector_value"]==selector
        assert (s["index"],s["seed"],s["image_bytes"],s["read_bytes"])==(index,seed,len(immutable),len(reads))
        assert 0<=s["discovery_restarts"]<=64
        observed[va].add(k);readonly[va]+=len(immutable);read_counts[va]+=len(reads)
    assert all(observed[va]==set(range(n)) for va,n in counts.items()) and all(readonly.values())
    return dict(roots=rows,counts=counts,guarded=guarded,readonly=dict(readonly),read_counts=dict(read_counts))
