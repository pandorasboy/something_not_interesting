#!/usr/bin/env python3
"""Replay only closed roots requiring new integer SIMD operations."""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import local_fp as local
import extended_batch as ext
import extra_fp as prior_fp
import extra_integer_simd as extra
from local_fp import calls,lift

def micro(out):
    out.mkdir()
    available={}
    original=calls.seed_vectors
    try:
        # Exercise ordinary positive/negative values, equal values and signed
        # zero; compare every destination bit, flags and full native trace.
        for i,(word,expected) in enumerate(extra.TESTS.items()):
            for variant in (0,1,2):
                w=word if variant==0 else word&~31 | ((word>>(5 if variant==1 else 16))&31)
                va=0x100000+i*32+variant*8
                decoded,reason=calls.decode_extent(va,(w,0xd65f03c0))
                assert reason is None and decoded[0][0][0] in extra.KINDS,(hex(w),decoded,reason)
                ops,targets=decoded
                assert not targets
                available[va]=dict(va=va,size=8,words=[f"{w:08x}","d65f03c0"],aliases=["synthetic_decoder_test"],
                    ops=ops,targets=[],kind="text",contains_fp=False,depth=0,contains_internal_loop=False,expanded_instruction_bound=2)
        with (out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-fixtures-v4\n")
            for va,row in sorted(available.items()):
                for seed in (0,1):
                    def vectors(s):
                        result=original(s)
                        if s:
                            bits=row["ops"][0][5]
                            mask=(1<<bits)-1
                            count=128//bits
                            values=[1<<(bits-1),mask,0,1,mask>>1]
                            shifts=[-bits,-bits+1,-1,0,1,bits-1,bits,127,-128]
                            result[1]=sum(values[i%len(values)]<<(i*bits) for i in range(count))
                            result[2]=sum((shifts[(i+va//8)%len(shifts)]&mask)<<(i*bits) for i in range(count))
                        return result
                    calls.seed_vectors=vectors
                    fixture,reason=calls.native_case(va,available,seed)
                    assert reason is None,(hex(va),reason)
                    calls.write_fixture(f,va,seed,fixture)
            f.write(f"end {2*len(available):x} 0\n")
        calls.write_cpp(out,available,sorted(available))
        print(f"{2*len(available)} synthetic decoder cases generated; zero coverage credit",flush=True)
    finally:calls.seed_vectors=original

def generate(elf,catalog,leaf,previous,out,limit):
    assert 1<=limit<=1000
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16102
    native={int(r["elf_va"],16):r for r in local.read_tsv(catalog/"native-functions.tsv")}
    available,_,report=calls.collect(data,leaf,previous)
    # Process the DAG once in increasing depth. Roots must contain a newly
    # decoded instruction somewhere in the exact closed dependency graph.
    changed={}
    for va,row in sorted(available.items(),key=lambda p:p[1]["depth"]):
        changed[va]=any(op[0] in extra.KINDS for op in row["ops"]) or any(changed[t] for t in row["targets"])
    eligible=[va for va,row in available.items() if changed[va] and row["kind"]=="text" and va in native
        and native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]]
    preferred={"Tile","TileExtra","WorldTileMap","WorldRenderer","GameLogicComponent","BaseApp","AudioManagerAndroid","Variant","CL_Vec2","CL_Mat3","CL_Mat4"}
    eligible.sort(key=lambda a:(native[a]["scope"] not in preferred,available[a]["size"],a))
    selected=eligible[:limit]
    out.mkdir()
    accepted=[];rejected=[]
    replay={p:ext.make_replay(p) for p in ext.PROFILES}
    with (out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in selected:
            failures={}
            for profile,run in replay.items():
                fixtures=[]
                for seed in (0,1):
                    diag={}
                    fixture,reason=run(va,available,seed,diagnostic=diag)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag};break
                    fixtures.append(fixture)
                if len(fixtures)!=2:continue
                available[va]["bulk_fixture_profile"]=profile
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        writer.writeheader();writer.writerows(rejected)
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=16405998156,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,eligible=len(eligible),considered=len(selected),lifted=len(accepted),
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        profile_counts=dict(collections.Counter(available[a]["bulk_fixture_profile"] for a in accepted)),
        new_ops=sorted(extra.KINDS),classification="candidate_until_compiled_native_trace_and_state_replay_pass")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=calls.write_cpp(out,available,accepted)
        (out/"manifest.json").write_text(json.dumps([available[a] for a in accepted],indent=2)+"\n")
        (out/"native-oracle-functions.json").write_text(json.dumps([dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    (out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out","micro"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=1000)
    a=p.parse_args()
    extra.self_test();prior_fp.install();extra.install()
    micro(a.micro)
    generate(a.elf,a.catalog,a.leaf,a.previous,a.out,a.limit)
