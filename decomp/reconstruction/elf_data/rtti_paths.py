#!/usr/bin/env python3
"""Associate exact recovered nonvirtual RTTI paths with secondary headers.

Inputs are the already hash-verified type-layout evidence artifact. Each edge
carries the source typeinfo record and relocation. The Itanium single-
inheritance record implies the public nonvirtual base at zero offset;
virtual-base offset entries are never summed as object offsets. Missing
records and external bases stop traversal, not guessed class definitions.
Same-offset paths and same-offset slot observations are retained separately.
No claim of a complete polymorphic target set or virtual method signature.
"""
import argparse,collections,hashlib,json,pathlib
SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"

def direct_edges(record):
    for i,base in enumerate(record["bases"]):
        pointer=base["typeinfo"]
        if record["kind"]=="single":
            assert i==0 and base["inheritance"]=="single_base_typeinfo_pointer"
            yield dict(derived=record["symbol"],base=pointer["symbol"],ordinal=i,
                       offset=0,offset_evidence="itanium_single_inheritance_zero_offset",
                       virtual=False,public=True,pointer=pointer)
        elif record["kind"]=="multiple":
            word=int(base["offset_flags_word"],16)
            signed=word-(1<<64) if word>>63 else word
            assert signed>>8==base["encoded_offset"] and word&255==base["flags"]
            assert base["virtual"]==bool(word&1) and base["public"]==bool(word&2)
            yield dict(derived=record["symbol"],base=pointer["symbol"],ordinal=i,
                       offset=base["encoded_offset"],offset_evidence=base["offset_kind"],
                       virtual=base["virtual"],public=base["public"],pointer=pointer)
        else:raise ValueError("base record on non-inheritance typeinfo")

def walk(root,edges):
    result=[];unresolved=[]
    todo=[(root,0,(),(root,))]
    while todo:
        node,offset,path,seen=todo.pop()
        if path:
            result.append(dict(derived=root,base=node,offset=offset,
                path=[dict(derived=e["derived"],base=e["base"],ordinal=e["ordinal"],
                           offset=e["offset"],offset_evidence=e["offset_evidence"],
                           relocation_slot_va=e["pointer"]["slot_va"],public=e["public"]) for e in path]))
        if node not in edges:
            unresolved.append(dict(derived=root,at=node,reason="unavailable_typeinfo",path=list(seen)))
            continue
        for e in reversed(edges[node]):
            if e["virtual"]:
                unresolved.append(dict(derived=root,at=node,base=e["base"],
                    reason="virtual_base_requires_vtable_offset_load",path=list(seen)))
                continue
            if e["base"] in seen:raise ValueError("cyclic RTTI inheritance")
            if e["offset"]<0:raise ValueError("negative nonvirtual object offset")
            todo.append((e["base"],offset+e["offset"],path+(e,),seen+(e["base"],)))
        if len(result)+len(todo)+len(unresolved)>100000:raise ValueError("RTTI path budget exceeded")
    return result,unresolved

def generate(layout,out):
    report=json.loads((layout/"type-layout-summary.json").read_text())
    types=json.loads((layout/"typeinfo-records.json").read_text())
    secondary=json.loads((layout/"secondary-address-points.json").read_text())
    assert report["elf_sha256"]==SHA
    assert len(types)==report["verified_typeinfo_records"] and len(secondary)==report["secondary_header_candidates"]
    assert sum(len(t["bases"]) for t in types)==report["explicit_typeinfo_base_records"]
    assert sum(len(t["slots"]) for t in secondary)==report["secondary_function_slots"]
    by_name={r["symbol"]:r for r in types}
    assert len(by_name)==len(types)
    assert len({(r["vtable_symbol"],r["address_point"]) for r in secondary})==len(secondary)
    edges={name:list(direct_edges(record)) for name,record in by_name.items()}
    paths=[];unresolved=[];index={}
    for name in sorted(by_name):
        p,u=walk(name,edges)
        index[name]=p;paths.extend(p);unresolved.extend(u)
    associations=[];slots=collections.defaultdict(list);missing=[]
    for row in secondary:
        derived="_ZTI"+row["vtable_symbol"][4:]
        offset=-row["offset_to_top"]
        if row["rtti"] is None or row["rtti"]["symbol"]!=derived or derived not in by_name:
            missing.append(dict(address_point=row["address_point"],derived=derived,reason="missing_matching_typeinfo"))
            continue
        matches=[p for p in index[derived] if p["offset"]==offset]
        if not matches:
            missing.append(dict(address_point=row["address_point"],derived=derived,reason="no_observed_nonvirtual_path_at_offset"))
            continue
        for p in matches:
            association=dict(derived=derived,base=p["base"],subobject_offset=offset,
                vtable_symbol=row["vtable_symbol"],address_point=row["address_point"],header_va=row["header_va"],
                header_classification=row["classification"],matching_path_count=len(matches),path=p["path"],
                unresolved_graph_path_count=sum(u["derived"]==derived for u in unresolved))
            associations.append(association)
            for s in row["slots"]:
                if s["target_va"] is None:continue
                slots[(p["base"],s["slot_offset"])].append(dict(derived=derived,address_point=row["address_point"],
                    slot_va=s["slot_va"],target_va=s["target_va"],binding=s["binding"],
                    relocation_type=s["relocation_type"],relocation_symbol_index=s["relocation_symbol_index"],
                    header_classification=row["classification"],path=p["path"]))
    groups=[dict(base=base,slot_offset=offset,observations=observations,
                 observed_distinct_targets=sorted({r["target_va"] for r in observations}),
                 classification="same_offset_secondary_slot_observations_not_complete_dispatch_set")
            for (base,offset),observations in sorted(slots.items())]
    assert len({(r["address_point"],r["derived"],tuple((p["derived"],p["ordinal"]) for p in r["path"])) for r in associations})==len(associations)
    out.mkdir(parents=True,exist_ok=False)
    for name,value in (("nonvirtual-base-paths.json",paths),("unresolved-inheritance-paths.json",unresolved),
                       ("secondary-base-associations.json",associations),("unassociated-secondary-points.json",missing),
                       ("secondary-slot-observations.json",groups)):
        (out/name).write_text(json.dumps(value,indent=2)+"\n")
    summary=dict(elf_sha256=SHA,input_file_sha256={n:hashlib.sha256((layout/n).read_bytes()).hexdigest() for n in
        ("type-layout-summary.json","typeinfo-records.json","secondary-address-points.json")},
        input_typeinfo_records=len(types),direct_base_edges=sum(len(e) for e in edges.values()),nonvirtual_paths=len(paths),
        unresolved_paths=len(unresolved),unresolved_kinds=dict(collections.Counter(u["reason"] for u in unresolved)),
        secondary_associated_points=len({r["address_point"] for r in associations}),secondary_path_associations=len(associations),
        secondary_unassociated_points=len(missing),secondary_slot_groups=len(groups),
        secondary_slot_observations=sum(len(g["observations"]) for g in groups),
        secondary_multi_target_groups=sum(len(g["observed_distinct_targets"])>1 for g in groups),
        classification="static_original_rtti_and_slot_evidence_only")
    assert summary["secondary_associated_points"]+len(missing)==len(secondary)
    (out/"rtti-path-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))

def self_test():
    def e(d,b,o,v=False):return dict(derived=d,base=b,ordinal=0,offset=o,offset_evidence="synthetic",virtual=v,public=True,pointer={"slot_va":0})
    p,u=walk("A",{"A":[e("A","B",0)],"B":[e("B","C",24),e("B","D",-16,True)],"C":[]})
    assert [(x["base"],x["offset"]) for x in p]==[("B",0),("C",24)]
    assert len(u)==1 and u[0]["reason"]=="virtual_base_requires_vtable_offset_load"

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    p.add_argument("--layout",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.layout,a.out)
