#!/usr/bin/env python3
"""Bounded exact recursive dependency-component reconstruction.

Resolve only direct calls/tails and exact locally defined PLT targets. A
candidate SCC is admitted only after every external dependency is closed
and at least one original return or outgoing terminal exists. Condensation
depth is not a recursion-depth or termination proof; native and compiled
execution must return completely under explicit instruction/nesting bounds.
"""
import argparse,collections,hashlib,json,pathlib,struct,inspect
import expanded_graph_recovery as ex
import reachable_cfg_recovery as cfg
import fde_batch as fde
import provenance_batch as prov
import global_batch as glob
from local_fp import calls,lift
MAX_NESTING=96
ORIGINAL=cfg.ORIGINAL

def components(graph):
    reverse=collections.defaultdict(set)
    for va,targets in graph.items():
        for t in targets:reverse[t].add(va)
    finished=[];seen=set()
    for v in sorted(graph):
        if v in seen:continue
        seen.add(v);stack=[(v,iter(sorted(graph[v])))]
        while stack:
            a,it=stack[-1]
            try:b=next(it)
            except StopIteration:
                finished.append(a);stack.pop();continue
            if b not in seen:
                seen.add(b);stack.append((b,iter(sorted(graph[b]))))
    groups=[];assigned=set()
    for v in reversed(finished):
        if v in assigned:continue
        members={v};assigned.add(v);todo=[v]
        while todo:
            for t in reverse[todo.pop()]-assigned:
                assigned.add(t);members.add(t);todo.append(t)
        groups.append(tuple(sorted(members)))
    assert assigned==set(graph)
    return groups

def extend(data,base):
    text,symbols=lift.read_elf(data)
    fdes,fde_report=fde.fde_extents(data,text,symbols)
    pending={};rejected=collections.Counter()
    starts=sorted(symbols)
    for i,va in enumerate(starts):
        if va in base:continue
        sizes={s for s,_ in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if not (4<=size<=fde.MAX_EXTENT and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
        if i+1<len(starts) and starts[i+1]<va+size:continue
        row,why=fde.decode_body(data,text,va,size,"text",sorted({n for _,n in symbols[va]}))
        if why:rejected["dynamic_"+why]+=1;continue
        pending[va]=row
    for va,e in fdes.items():
        if va in base:continue
        assert va not in pending
        row,why=fde.decode_body(data,text,va,e["size"],"eh_frame",[])
        if why:rejected["fde_"+why]+=1;continue
        row["fde_evidence"]=e;pending[va]=row
    stubs,_=calls.resolved_plt(data)
    for va,row in stubs.items():
        if va not in base:
            assert va not in pending
            pending[va]=row
    decoded=len(pending)
    reverse=collections.defaultdict(set)
    for va,row in pending.items():
        for t in row["targets"]:reverse[t].add(va)
    # Iterative pruning propagates every missing external target. Cycles
    # survive only when their complete original target set remains present.
    missing=collections.deque(sorted(v for v,r in pending.items() if not set(r["targets"])<=base.keys()|pending.keys()))
    removed=set()
    while missing:
        va=missing.popleft()
        if va in removed:continue
        removed.add(va)
        missing.extend(reverse[va]-removed)
    for va in removed:del pending[va]
    graph={va:set(r["targets"])&pending.keys() for va,r in pending.items()}
    groups=components(graph)
    group_id={v:i for i,m in enumerate(groups) for v in m}
    outgoing={i:{group_id[t] for v in m for t in graph[v] if group_id[t]!=i} for i,m in enumerate(groups)}
    callers=collections.defaultdict(set)
    for i,targets in outgoing.items():
        for t in targets:callers[t].add(i)
    ready=collections.deque(sorted(i for i,t in outgoing.items() if not t))
    available=dict(base)
    recursive={va:False for va in base}
    closed_components=0;recursive_components=0;closed_recursive_members=0
    while ready:
        i=ready.popleft();members=groups[i];member_set=set(members)
        external={t for v in members for t in pending[v]["targets"] if t not in member_set}
        if not external<=available.keys():continue
        cyclic=len(members)>1 or any(v in graph[v] for v in members)
        has_exit=any(o[0]=="return" or o[0] in ("tail","plt_jump") and o[3] not in member_set
                    for v in members for o in pending[v]["ops"])
        if cyclic and not has_exit:
            rejected["recursive_component_no_terminal_route"]+=len(members);continue
        contains_recursion=cyclic or any(recursive[t] for t in external)
        guarded=any(o[0].startswith("fp_") for v in members for o in pending[v]["ops"]) or any(available[t]["contains_fp"] for t in external)
        loops=contains_recursion or any(lift.has_back_edge(pending[v]["ops"]) for v in members) or any(available[t]["contains_internal_loop"] for t in external)
        depth=1+max(available[t]["depth"] for t in external) if external else 0
        if loops:bound=fde.BUDGET
        else:
            assert len(members)==1
            row=pending[members[0]]
            bound=len(row["ops"])+sum(available[o[3]]["expanded_instruction_bound"] for o in row["ops"] if o[0] in ("call","tail","plt_jump"))
        if depth>fde.DEPTH or bound>fde.BUDGET:
            rejected["component_depth_or_instruction_budget"]+=len(members);continue
        # Any acyclic new components must depend on a recursive component;
        # the ordinary prior DAG collector already admitted every other one.
        assert contains_recursion,members
        for va in members:
            row=pending[va]
            row.update(depth=depth,expanded_instruction_bound=bound,contains_internal_loop=loops,contains_fp=guarded,
                recursive_component=list(members),recursive_component_cyclic=cyclic,contains_recursive_dependency=contains_recursion,
                condensed_depth=depth,max_compiled_nesting=MAX_NESTING)
            available[va]=row;recursive[va]=contains_recursion
        closed_components+=1
        if cyclic:recursive_components+=1;closed_recursive_members+=len(members)
        for caller in callers[i]:
            outgoing[caller].remove(i)
            if not outgoing[caller]:ready.append(caller)
    new=set(available)-base.keys()
    assert all(recursive[v] for v in new) and all(available[v]==r for v,r in base.items())
    # Global-use propagation on the complete graph, including SCCs.
    # The component order cannot be used to compute a boolean within a cycle.
    reverse_all=collections.defaultdict(set)
    for va,row in available.items():
        for t in row["targets"]:reverse_all[t].add(va)
    global_roots=set(glob.HELPERS)&available.keys();todo=list(global_roots)
    while todo:
        for v in reverse_all[todo.pop()]-global_roots:
            global_roots.add(v);todo.append(v)
    uses_global={va:va in global_roots for va in available}
    report=dict(fde_extent_report=fde_report,decoded_pending=decoded,pruned_open_dependencies=len(removed),
        closed_candidate_components=len(groups),accepted_components=closed_components,recursive_components=recursive_components,
        recursive_component_members=closed_recursive_members,new_closed_dynamic_bodies=sum(available[v]["kind"]=="text" for v in new),
        new_closed_fde_bodies=sum(available[v]["kind"]=="eh_frame" for v in new),
        new_closed_plt_bodies=sum(available[v]["kind"]=="plt" for v in new),new_closed_total=len(new),rejected=dict(rejected))
    return available,new,uses_global,report

def nesting(va,available,case):
    root=case[4];bias=root-va
    ops={bias+t+4*i:o for t in calls.closure(va,available) for i,o in enumerate(available[t]["ops"])}
    frames=[0];depth=1;high=1;executed_recursion=False
    active=[va]
    for pc in case[3]["trace"]:
        o=ops[pc];kind=o[0]
        if kind in ("call","tail","plt_jump"):
            target=o[3]
            if target in active:executed_recursion=True
            active.append(target);depth+=1
            if kind=="call":frames.append(0)
            else:frames[-1]+=1
            high=max(high,depth)
        elif kind=="return":
            n=1+frames.pop();depth-=n
            del active[-n:]
        assert depth==len(active) and depth>=0
    assert not frames and not active and depth==0
    return high,executed_recursion

def self_test():
    g={1:{2},2:{1,3},3:set(),4:{4}}
    assert {frozenset(c) for c in components(g)}=={frozenset((1,2)),frozenset((3,)),frozenset((4,))}

def generate(a):
    self_test()
    old_collect=fde.collect;old_discover=prov.discover;old_source=inspect.getsource
    saved=None;metrics={}
    def collect(data,leaf,previous):
        nonlocal saved
        calls.decode_extent=cfg.decode
        if saved is None:
            saved=old_collect(data,leaf,previous);return saved
        return extend(data,saved[0])
    def discover(image,record,profile,va,available,seed):
        case,why,diag,restarts=old_discover(image,record,profile,va,available,seed)
        if why is None:
            high,recursed=nesting(va,available,case)
            if high>MAX_NESTING:return None,"compiled_nesting_budget",dict(nesting=high),restarts
            # Require an actual re-entry in at least one of the two seeds
            # before reporting recursion exercised. Roots without re-entry
            # remain bounded closure models and are labeled accordingly.
            metrics[(va,seed,profile)]=(high,recursed)
        return case,why,diag,restarts
    def source(fn):
        s=old_source(fn)
        if fn is calls.native_case:
            anchor="            links.append(addr+4)\n"
            assert s.count(anchor)==1
            s=s.replace(anchor,"            if len(links)>=96:\n                block('native_call_nesting_budget',pc=addr);uc.emu_stop();return\n"+anchor)
        return s
    old_writer=prov.write_cpp
    def writer(out,available,accepted):
        count=old_writer(out,available,accepted)
        path=out/"leaf.hpp";s=path.read_text()
        # Track generated C++ nesting including tail wrappers. The native
        # trace-derived limit above guarantees admitted cases respect it.
        marker="std::uint64_t code_base{};"
        assert s.count(marker)==1
        s=s.replace(marker,marker+" unsigned compiled_nesting{};")
        path.write_text(s)
        for path in out.glob("calls_*.cpp"):
            s=path.read_text()
            marker="    const auto entry_return=r.x[30];"
            assert marker in s
            s=s.replace(marker,"    if(r.compiled_nesting>=96)throw std::runtime_error(\"compiled nesting limit\");\n    struct Frame {unsigned& n; explicit Frame(unsigned& v):n(v){++n;} ~Frame(){--n;}} frame(r.compiled_nesting);\n"+marker)
            path.write_text(s)
        return count
    fde.collect=collect;prov.discover=discover;inspect.getsource=source;prov.write_cpp=writer
    ex.OLD=ex.NEW=(8192,32,8192)
    try:ex.generate(a)
    finally:
        fde.collect=old_collect;prov.discover=old_discover;inspect.getsource=old_source;prov.write_cpp=old_writer;calls.decode_extent=ORIGINAL
    path=a.out/"coverage.json";report=json.loads(path.read_text())
    report["structural_extension"]="closed_recursive_components_bounded_nesting"
    report["max_compiled_nesting"]=MAX_NESTING
    evidence=json.loads((a.out/"expanded-evidence.json").read_text())
    for row in evidence:
        row["nesting"]=[dict(seed=seed,compiled_max=metrics[(row["va"],seed,row["profile"])][0],actual_recursive_reentry=metrics[(row["va"],seed,row["profile"])][1]) for seed in (0,1)]
    (a.out/"expanded-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report["roots_with_observed_recursive_reentry"]=sum(any(s["actual_recursive_reentry"] for s in r["nesting"]) for r in evidence)
    path.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--limit",type=int,default=400)
    generate(p.parse_args())
