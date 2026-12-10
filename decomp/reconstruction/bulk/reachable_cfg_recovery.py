#!/usr/bin/env python3
"""Recover fully decoded bodies with non-final terminal instructions.

The prior decoder rejected any body not ending in RET/tail, even where a
closed reachable CFG returns before an unreachable suffix or branches back
to an earlier return. Preserve every original word, decode every operation,
and require every reachable edge stays inside the exact extent or exits by
a verified direct tail/return. Never replace unknown instructions with NOPs.
"""
import argparse,collections,hashlib,json,pathlib
import expanded_graph_recovery as ex
from local_fp import calls,lift
ORIGINAL=calls.decode_extent

def decode(va,words):
    result,why=ORIGINAL(va,words)
    if why!="no_final_return_or_tail":return result,why
    ops=[];targets=set()
    for i,w in enumerate(words):
        pc=va+i*4
        if w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+len(words)*4
            if w&0xfc000000==0x94000000 or not inside:
                if inside:return None,"internal_bl"
                op=("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64)
                targets.add(target)
            else:op=lift.decode(w)
        else:op=lift.decode(w)
        if op is None:op=calls.fp.decode(w)
        if op is None:return None,"unsupported_word"
        if op[0] in lift.BRANCHES and not 0<=i+op[3]<len(words):return None,"external_internal_branch"
        ops.append(op)
    if not ops:return None,why
    edges={};reverse=collections.defaultdict(set);exits=set()
    for i,op in enumerate(ops):
        if op[0] in ("return","tail"):edges[i]=set();exits.add(i)
        elif op[0]=="branch":edges[i]={i+op[3]}
        elif op[0] in lift.BRANCHES:edges[i]={i+1,i+op[3]}
        else:edges[i]={i+1}
        for dst in edges[i]:reverse[dst].add(i)
    def reach(starts,graph):
        seen=set(starts);todo=list(starts)
        while todo:
            for dst in graph.get(todo.pop(),()):
                if dst not in seen:seen.add(dst);todo.append(dst)
        return seen
    reachable=reach({0},edges)
    if not reachable<=set(range(len(ops))) or not reachable<=reach(exits,reverse):
        return None,"unclosed_reachable_cfg"
    return (ops,targets),None

def self_test():
    assert decode(0x1000,[0xd65f03c0,0xd503201f])[1] is None
    assert decode(0x1000,[0xd503201f])[1] is not None
    assert decode(0x1000,[0xb4000040,0xd65f03c0,0xd503201f])[1] is not None
    assert decode(0x1000,[0xd65f03c0,0xffffffff])[1] is not None
    assert decode(0x1000,[0x14000002,0xd65f03c0,0x17ffffff])[1] is None

def generate(a):
    self_test()
    # Reuse the already validated broader fixture/compiled harness while
    # changing only structural decoding after the original baseline graph.
    original_collect=ex.fde.collect
    count=0
    def collect(data,leaf,previous):
        nonlocal count
        count+=1
        calls.decode_extent=ORIGINAL if count==1 else decode
        return original_collect(data,leaf,previous)
    ex.fde.collect=collect
    ex.OLD=ex.NEW=(8192,32,8192)
    # The compiled parser in the existing broad batch expects 8192 and
    # increases only its limit; keep native 8192 and exact trace comparison.
    try:ex.generate(a)
    finally:ex.fde.collect=original_collect;calls.decode_extent=ORIGINAL
    report=json.loads((a.out/"coverage.json").read_text())
    report["structural_extension"]="complete_reachable_cfg_nonfinal_terminal"
    report["source_original_catalog"]=ex.CATALOG
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--limit",type=int,default=400)
    generate(p.parse_args())
