#!/usr/bin/env python3
"""Independent bounded deque subtraction semantics from the exact ELF.

The native graph is the verified facade/deque batch, not a guessed ABI.
Nine non-contiguous synthetic blocks, signed offsets and both return
conventions are tested; no actual container allocator/layout is claimed.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"catalog")]
import facade_deque_recovery as fd
import object_batch as obj
import provenance_batch as prov
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
from elf_image import Image
from verify_recovery import verify

TARGETS=fd.DEQUE_ASSIGN+fd.DEQUE_VALUE
SOURCE=16434867307
CATALOG=16438816555
MASK=(1<<64)-1


def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17125
    with (a.catalog/"native-functions.tsv").open() as f:
        native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    assert all(native[v]["machine_lift"] and not native[v]["semantic_model"] and native[v]["defined_symbol"]=="1" for v in TARGETS)
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    calls.MAX_EXTENT=calls.BUDGET=8192
    calls.DEPTH=32
    text,symbols=lift.read_elf(data)
    v=verify(data,text,symbols,a.machine,"facade_deque",set(fd.ROOTS),set(fd.ROOTS))
    closure={r["va"]:r for r in json.loads((a.machine/"closure-manifest.json").read_text())}
    assert set(TARGETS)<=set(v["roots"])
    image=Image(data)
    a.out.mkdir()
    original=prov.overlay
    evidence=[]
    case_count=0
    try:
        with (a.out/"deque-subtract-fixtures.txt").open("w") as out:
            out.write("gt403-deque-subtract-v1\n")
            for va in TARGETS:
                size,count=fd.deque_spec(va,closure)
                assert (size,count) in ((40,12),(48,10),(104,4))
                assign=va in fd.DEQUE_ASSIGN
                assert any(("mIEl" if assign else "miEl") in n for n in closure[va]["aliases"])
                deps=calls.closure(va,closure)
                assert not any(closure[t]["contains_fp"] or closure[t]["kind"] not in ("text","plt") for t in deps)
                traces=[]
                for seed in (0,1):
                    base=0x39000000+(seed<<32)
                    nodes=base+0x1000
                    # Deliberately permute blocks: node ordering is unrelated to pointer ordering.
                    blocks=[base+0x2000+i*0x2000 for i in ((4,1,7,0,8,2,6,3,5) if seed==0 else (3,8,1,6,0,5,2,7,4))]
                    for index in (0,count//2,count-1):
                        for delta in (-2*count-1,-count,-1,0,1,count,2*count+1):
                            def overlay(initial,s,profile):
                                assert s==seed and profile=="deque_semantic"
                                prov.aligned.initial_values(initial,s,"aligned_plain")
                                initial[1]=delta&MASK
                                words={nodes+8*i:p for i,p in enumerate(blocks)}
                                first=blocks[4]
                                fields=(first+index*size,first,first+count*size,nodes+32)
                                for i,p in enumerate(fields):
                                    words[initial[0]+8*i]=p
                                    if not assign:
                                        words[initial[8]+8*i]=0xdeadbeefdeadbeef
                                return words
                            prov.overlay=overlay
                            result,reason,diag,restarts,bindings=obj.discover(image,None,"deque_semantic",va,closure,seed,{})
                            assert reason is None,(hex(va),seed,index,delta,reason,diag)
                            assert not bindings and restarts==0
                            initial,_,_,state,root=result
                            assert not state["image_bytes"] and state["fpsr"]==0
                            got=dict(state["got"]);writes=dict(state["writes"])
                            seeded={p+j for p in got for j in range(8)}
                            sp=initial[32]
                            stack=lambda p:sp-0x10000<=p<sp
                            assert all(p in seeded or stack(p) for p in state["reads"])
                            output=initial[0] if assign else initial[8]
                            span=set(range(output,output+32))
                            assert all(p in span or stack(p) for p in writes)
                            if not assign:
                                assert span<=writes.keys()
                                assert not set(range(initial[0],initial[0]+32))&writes.keys()
                            before={p+j:(val>>(8*j))&255 for p,val in got.items() for j in range(8)}
                            def field(p):
                                return int.from_bytes(bytes(writes.get(p+j,before.get(p+j,0)) for j in range(8)),"little")
                            actual=[field(output+8*i) for i in range(4)]
                            assert state["registers"][0]==output
                            # Native outputs, not Python reference answers, populate the fixture.
                            fields=[got[initial[0]+8*i] for i in range(4)]
                            out.write(" ".join(map(str,[va,seed,int(assign),size,count,delta,nodes,*blocks,*fields,*actual]))+"\n")
                            traces.append(len(state["trace"]))
                            case_count+=1
                evidence.append(dict(va=va,model="DequeSubtractModel::subtract_assign" if assign else "DequeSubtractModel::subtract",
                    element_bytes=size,block_elements=count,cases=len(traces),max_trace=max(traces),
                    closure=[dict(va=t,size=closure[t]["size"],body_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in closure[t]["words"])).hexdigest()) for t in sorted(deps)]))
    finally:
        prov.overlay=original
    assert case_count==882
    (a.out/"deque-subtract-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_machine_artifact=SOURCE,
        source_catalog_artifact=CATALOG,native_cases=case_count,models=evidence),indent=2)+"\n")
    print(f"{case_count} exact native deque subtraction cases generated")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","machine","catalog","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
