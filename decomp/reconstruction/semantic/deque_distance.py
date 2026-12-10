#!/usr/bin/env python3
"""Replay five exact std::distance deque wrappers through their full closures.

Fixtures use synthetic, structurally valid deque iterator fields.  The exact
machine bodies and every local helper/PLT dependency come from the pinned call
closure artifact; no native container ABI is claimed.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"calls"))
import lift_calls as calls
import lift

TARGETS={
    0x015bedc0:16,
    0x0160d29c:16,
    0x0167d828:40,
    0x01687e6c:32,
    0x0168e0d0:32,
}
# Negative within-block indices name offsets from the block's final element.
GRID=((2,2,0),(2,5,0),(5,2,0),(0,-1,0),
      (-2,1,1),(2,4,2),(4,2,-2),(0,0,1))
MODEL="DequeDistanceModel::distance"

def digest_words(words):
    return hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in words)).hexdigest()

def buffer_size(root,closure):
    sizes=set()
    for address in calls.closure(root,closure):
        row=closure[address]
        if any("_S_buffer_sizeEv" in name for name in row["aliases"]):
            sizes.update(op[3] for op in row["ops"] if op[0]=="const" and op[1]==0)
    if len(sizes)!=1:return None
    element_bytes=sizes.pop()
    return element_bytes,(512//element_bytes if element_bytes<512 else 1)

def fixture_case(root,seed,element_bytes,block_elems,start_index,end_index,node_delta):
    base=0x80000000+seed*0x100000
    node_base=base+0x4000
    buffer_base=base+0x8000
    first_node=1
    last_node=first_node+node_delta
    def fields(node,index):
        block=buffer_base+node*block_elems*element_bytes
        return (block+index*element_bytes,block,block+block_elems*element_bytes,node_base+node*8)
    return dict(root=root,seed=seed,element_bytes=element_bytes,block_elems=block_elems,
                first=fields(first_node,start_index),last=fields(last_node,end_index),
                expected=None)

def model_distance(first,last,element_bytes,block_elems):
    node_delta=(last[3]-first[3])//8
    return (block_elems*(node_delta-1)+(last[0]-last[1])//element_bytes
            +(first[2]-first[0])//element_bytes)

def instrument_native_case(available):
    source=inspect.getsource(calls.native_case)
    anchor="    for reg,value in zip(ids,initial):\n"
    if source.count(anchor)!=1:raise ValueError("native harness injection anchor changed")
    injected='''    case=fixture_inputs["case"]
    base=0x80000000+seed*0x100000
    u.mem_map(base,0x10000)
    first_address=base+0x1000
    last_address=base+0x2000
    def put_iterator(address,fields):
        u.mem_write(address,b"".join(value.to_bytes(8,"little") for value in fields))
    put_iterator(first_address,case["first"])
    put_iterator(last_address,case["last"])
    initial[0]=first_address
    initial[1]=last_address
'''+anchor
    scope=dict(vars(calls),fixture_inputs={"case":None})
    exec(compile(source.replace(anchor,injected),"<deque distance full-closure harness>","exec"),scope)
    def run(case):
        scope["fixture_inputs"]["case"]=case
        result,reason=scope["native_case"](case["root"],available,case["seed"])
        if reason:raise AssertionError(f"native closure rejected {case['root']:x}/{case['seed']}: {reason}")
        return result
    return run

def generate(calls_dir,catalog,semantic,out,verify_promoted=False):
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    report=json.loads((calls_dir/"coverage.json").read_text())
    if report["elf_sha256"]!=summary["elf_sha256"] or report["elf_sha256"]!=lift.SHA:
        raise ValueError("ELF provenance mismatch")
    roots={row["va"]:row for row in json.loads((calls_dir/"manifest.json").read_text())}
    closure_records=json.loads((calls_dir/"closure-manifest.json").read_text())
    closure={row["va"]:row for row in closure_records}
    if len(closure)!=len(closure_records) or len(closure)!=report["closure_functions"]:
        raise ValueError("call closure manifest mismatch")
    with (catalog/"native-functions.tsv").open() as f:
        native={int(row["elf_va"],16):row for row in csv.DictReader(f,delimiter="\t")}
    with semantic.open() as f:
        existing={int(row["elf_va"],16):row["model"] for row in csv.DictReader(f,delimiter="\t")}
    oracle={row["va"]:row["native_cases_passed"] for row in json.loads((calls_dir/"native-oracle-functions.json").read_text())}
    if (calls_dir/"native-cpp-result.txt").read_text().strip()!=f"{2*len(roots)} direct native/compiled C++ fixture cases passed":
        raise ValueError("call artifact lacks compiled native closure replay")
    for address,row in closure.items():
        if any(target not in closure for target in row["targets"]):
            raise ValueError(f"incomplete helper closure at {address:x}")
        for target in row["targets"]:
            if closure[target]["depth"]>=row["depth"]:
                raise ValueError(f"invalid closure depth edge {address:x}->{target:x}")
    if verify_promoted and {va:existing.get(va) for va in TARGETS}!={va:MODEL for va in TARGETS}:
        raise ValueError("committed deque distance semantic manifest mismatch")
    for va,element_bytes in TARGETS.items():
        if va not in roots or oracle.get(va)!=2 or roots[va]!=closure.get(va):
            raise ValueError(f"missing exact two-case closure root {va:x}")
        if roots[va]["kind"]!="text" or roots[va]["size"] not in (84,108):
            raise ValueError(f"unexpected exact root shape {va:x}")
        if buffer_size(va,closure)!=(element_bytes,512//element_bytes):
            raise ValueError(f"deque element/block-size evidence mismatch {va:x}")
        if "std::distance" not in native[va]["name"] or "_Deque_iterator" not in native[va]["name"]:
            raise ValueError(f"wrong root symbol {va:x}")
    if out.exists():raise FileExistsError(out)
    out.mkdir(parents=True)
    accepted=[];fixtures=[]
    run_native=instrument_native_case(closure)
    closure_out=[]
    for root in TARGETS:
        root_closure=calls.closure(root,closure)
        spec=buffer_size(root,closure);element_bytes,block_elems=spec
        for address in root_closure:
            row=closure[address]
            closure_out.append(dict(root_va=f"{root:08x}",helper_va=f"{address:08x}",kind=row["kind"],
                sha256=digest_words(row["words"]),targets=",".join(f"{x:08x}" for x in row["targets"]),
                aliases=" | ".join(row["aliases"])))
        for seed in (0,1):
            for scenario,(start_index,end_index,node_delta) in enumerate(GRID):
                start_index=block_elems+start_index if start_index<0 else start_index
                end_index=block_elems+end_index if end_index<0 else end_index
                if not (0<=start_index<block_elems and 0<=end_index<block_elems):
                    raise ValueError("fixture grid exceeds deque block bounds")
                case=fixture_case(root,seed,element_bytes,block_elems,start_index,end_index,node_delta)
                case["scenario"]=scenario
                expected=model_distance(case["first"],case["last"],element_bytes,block_elems)
                case["expected"]=expected
                native_result=run_native(case)
                result=native_result[3]["registers"][0]
                signed=result-(1<<64) if result&(1<<63) else result
                if signed!=expected:raise AssertionError(f"model/native distance mismatch {root:x}/{seed}: {signed} != {expected}")
                fixtures.append(case)
        model=MODEL
        if root in existing and existing[root]!=model:
            raise ValueError(f"semantic manifest model conflict {root:x}: {existing[root]}")
        accepted.append(dict(elf_va=f"{root:08x}",model=model,native_symbol=native[root]["name"],
            element_bytes=element_bytes,block_elements=block_elems,closure_functions=len(root_closure),
            closure_addresses=",".join(f"{a:08x}" for a in root_closure),
            machine_cases=oracle[root],native_cases=2*len(GRID),classification="exact_deque_distance_full_closure"))
    with (out/"deque-distance-fixtures.txt").open("w") as f:
        f.write("gt403-deque-distance-v1\n")
        for case in fixtures:
            words=[case["root"],case["seed"],case["scenario"],case["element_bytes"],case["block_elems"],
                   *case["first"],*case["last"],case["expected"]&((1<<64)-1)]
            f.write("case "+" ".join(f"{x:x}" for x in words)+"\n")
        f.write(f"end {len(fixtures):x}\n")
    with (out/"deque-closure-evidence.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(closure_out[0]),delimiter="\t");w.writeheader();w.writerows(closure_out)
    with (out/"semantic-addresses-candidate.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=("elf_va","model"),delimiter="\t");w.writeheader()
        for row in accepted:w.writerow({"elf_va":row["elf_va"],"model":row["model"]})
    with (out/"deque-distance-evidence.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(accepted[0]),delimiter="\t");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,source_calls_artifact=16328670471,source_catalog_artifact=16421755083,
        candidate_functions=len(accepted),machine_closure_cases=2*len(accepted),native_semantic_cases=len(fixtures),
        scenario_grid=list(GRID),element_bytes={f"{va:08x}":TARGETS[va] for va in TARGETS},
        block_elements={f"{va:08x}":buffer_size(va,closure)[1] for va in TARGETS},
        closure_functions={f"{va:08x}":len(calls.closure(va,closure)) for va in TARGETS},
        native_result_mismatches=0,classification="candidate_until_compiled_cpp_and_catalog_validation")
    (out/"deque-distance-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("calls","catalog","semantic","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.calls,a.catalog,a.semantic,a.out,a.verify_promoted)
