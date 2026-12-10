#!/usr/bin/env python3
"""Reachability-proven native CFG recovery with unreachable-byte traps.

Prior complete decoder requires every word to decode even in dead islands.
This extension retains all exact original bytes and decodes only proven
reachable instruction sites. Unsupported reachable words still reject.
Unreachable bytes are explicit traps, never translated as NOPs; native and
compiled replay fail before any such word executes. No indirect target,
external call, internal BL, or guessed function extent is admitted.
"""
import argparse,collections,inspect,json,pathlib
import expanded_graph_recovery as ex
import reachable_cfg_recovery as cfg
from local_fp import calls,lift

ORIGINAL=cfg.ORIGINAL
TRAP=("unreachable_trap",0,0,0,64)

def decode(va,words):
    result,why=cfg.decode(va,words)
    if why is None:return result,None
    if not words:return None,"empty_extent"
    reached={};targets=set();edges={};exits=set()
    work=[0]
    while work:
        i=work.pop()
        if i in reached:continue
        if not 0<=i<len(words):return None,"reachable_fallthrough"
        w=words[i];pc=va+i*4
        if w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+len(words)*4
            if inside and w&0xfc000000==0x94000000:return None,"reachable_internal_bl"
            if inside:op=lift.decode(w)
            else:
                op=("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64)
                targets.add(target)
        else:
            op=lift.decode(w)
            if op is None:op=calls.fp.decode(w)
        if op is None:return None,"unsupported_reachable_word"
        kind=op[0]
        if kind in ("return","tail"):
            dst=set();exits.add(i)
        elif kind=="branch":dst={i+op[3]}
        elif kind in lift.BRANCHES:dst={i+1,i+op[3]}
        else:dst={i+1}
        if not all(0<=j<len(words) for j in dst):return None,"reachable_edge_outside_extent"
        reached[i]=op;edges[i]=dst;work.extend(dst-reached.keys())
    if len(reached)==len(words):return None,"no_unreachable_bytes"
    reverse=collections.defaultdict(set)
    for i,dst in edges.items():
        for j in dst:reverse[j].add(i)
    can_exit=set(exits);todo=list(exits)
    while todo:
        for i in reverse[todo.pop()]-can_exit:
            can_exit.add(i);todo.append(i)
    if can_exit!=set(reached):return None,"reachable_node_without_exit_route"
    return ([reached.get(i,TRAP) for i in range(len(words))],targets),None

def self_test():
    r,why=decode(0x1000,[0xd65f03c0,0xffffffff])
    assert why is None and r[0][1]==TRAP
    r,why=decode(0x1000,[0x14000002,0xffffffff,0xd65f03c0])
    assert why is None and r[0][1]==TRAP
    assert decode(0x1000,[0xffffffff,0xd65f03c0])[1] is not None
    assert decode(0x1000,[0xb4000040,0xffffffff,0xd65f03c0])[1] is not None
    assert decode(0x1000,[0xb4000040,0xd65f03c0])[1] is not None
    # An external direct B is a structural tail; exact target closure is checked later.
    r,why=decode(0x1000,[0x14000002,0xffffffff])
    assert why is None and r[1]=={0x1008}

def generate(a):
    self_test()
    original_collect=ex.fde.collect
    original_source=inspect.getsource
    original_emit=lift.emit_op
    count=0
    def collect(data,leaf,previous):
        nonlocal count
        count+=1
        calls.decode_extent=cfg.decode if count==1 else decode
        return original_collect(data,leaf,previous)
    def source(fn):
        s=original_source(fn)
        if fn is calls.native_case:
            anchor="        kind=op[0]\n"
            assert s.count(anchor)==1
            s=s.replace(anchor,anchor+"        if kind=='unreachable_trap':\n            block('executed_unreachable_trap',pc=addr);uc.emu_stop();return\n")
        return s
    def emit(op,i):
        if op[0]=="unreachable_trap":
            return 'throw std::runtime_error("executed unreachable native bytes");'
        return original_emit(op,i)
    ex.fde.collect=collect
    inspect.getsource=source
    lift.emit_op=emit
    ex.OLD=ex.NEW=(8192,32,8192)
    try:ex.generate(a)
    finally:
        ex.fde.collect=original_collect;calls.decode_extent=ORIGINAL
        inspect.getsource=original_source;lift.emit_op=original_emit
    path=a.out/"coverage.json";report=json.loads(path.read_text())
    report["structural_extension"]="reachable_original_words_with_explicit_unreachable_traps"
    report["source_original_catalog"]=ex.CATALOG
    report["source_reachable_artifact"]=16450355935
    if report["lifted"]:
        rows=json.loads((a.out/"closure-manifest.json").read_text())
        traps={r["va"]: [i for i,o in enumerate(r["ops"]) if o[0]=="unreachable_trap"] for r in rows}
        traps={v:i for v,i in traps.items() if i}
        assert traps
        report["unreachable_trap_bodies"]=len(traps)
        report["unreachable_trap_words"]=sum(map(len,traps.values()))
        (a.out/"unreachable-traps.json").write_text(json.dumps(traps,indent=2)+"\n")
    path.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--limit",type=int,default=400)
    generate(p.parse_args())
