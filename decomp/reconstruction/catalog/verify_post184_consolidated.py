#!/usr/bin/env python3
"""Catalog185 promotion of exactly the three verified incremental ledgers.
Re-run every newly integrated root with original ELF and fresh compiled C++.
Previous full catalog verifiers remain unchanged. Validate the cumulative
ledger against independently reconstructed metadata and final exact inventory.
"""
import argparse,csv,hashlib,io,json,pathlib,tempfile
import verify_incremental184 as a
import verify_frontier184 as b
import verify_frontier184c as c
import frontier184 as first
import frontier184b as second
from ordered_tree_single_erase import lift,pinned
BASE=0x100000
LEDGER=16752433993
LEDGER_SHA="6db9c229f97dd68556a207604fe58943e4be532249063a17d9596d15ec15ecda"
SUMMARY_SHA="45bd5345663e4cb1fd9493d9cdec26252a4ebc3e79def3c0a834be8ba8233555"
def rows(path,sha=None):
    raw=pinned(path,sha) if sha else path.read_bytes()
    parsed=list(csv.DictReader(io.StringIO(raw.decode()),delimiter="\t"))
    result={int(r["elf_va"],16):r for r in parsed};assert len(result)==len(parsed)
    return result
def defined(current):return {v for v,r in current.items() if r["defined_symbol"]=="1"}
def modeled(current):return {v for v in defined(current) if current[v]["machine_lift"] or current[v]["semantic_model"]}
def ledger(inputs):
    p=inputs/"incremental184c"
    summary=json.loads(pinned(p/"verified-delta-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["parent_catalog_artifact"]==first.CATALOG
    assert summary["parent_inventory_sha256"]==first.INVENTORY_SHA
    assert summary["parent_delta_artifact"]==second.DELTA and summary["parent_delta_sha256"]==second.DELTA_SHA
    assert summary["full_historical_replay"] is False and summary["defined_dynamic_starts"]==48120
    assert summary["parent_modeled"]==29644 and summary["prior_verified_union_count"]==29869
    assert summary["new_roots_this_run"]==78 and summary["new_native_compiled_cases_this_run"]==2496
    assert summary["verified_new_roots"]==303 and summary["verified_new_native_compiled_cases"]==7952
    assert summary["lost_prior_roots"]==summary["duplicate_roots"]==0 and summary["verified_union_count"]==29947
    assert summary["remaining"]==18173 and summary["delta_sha256"]==LEDGER_SHA
    out=rows(p/"verified-delta.tsv",LEDGER_SHA)
    prev=rows(inputs/"incremental184b"/"verified-delta.tsv",second.DELTA_SHA)
    assert len(out)==303 and len(prev)==225 and all(out[v]==x for v,x in prev.items())
    assert sum(int(x["native_compiled_cases"]) for x in out.values())==7952
    return out
def baseline(inputs):
    s=json.loads(pinned(inputs/"post-184-baseline"/"catalog-summary.json",first.SUMMARY_SHA))
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==29644 and s["defined_dynamic_starts"]==48120
    prior=rows(inputs/"post-184-baseline"/"native-functions.tsv",first.INVENTORY_SHA)
    assert len(defined(prior))==48120 and len(modeled(prior))==29644
    return prior
def stage(dest,inputs,delta,old_delta,lanes,prefix):
    # The original archive files remain untouched. Link only the explicitly
    # pinned input directories into an isolated verifier namespace.
    aliases={"libgrowtopia.so":"libgrowtopia.so","catalog":"post-184-baseline",
             "delta":delta,"rank":"scale-family-rank184"}
    if old_delta:aliases["old-delta"]=old_delta
    aliases.update({lane:prefix+lane for lane in lanes})
    dest.mkdir()
    for name,target in aliases.items():
        p=(inputs/target).resolve(strict=True)
        (dest/name).symlink_to(p,target_is_directory=p.is_dir())
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==lift.SHA and base==BASE
    prior=baseline(inputs);want=ledger(inputs);old=modeled(prior)
    assert set(want)<=defined(prior)-old
    out={}
    def append(result,count,cases):
        assert len(result)==count and sum(x["native_cases"] for x in result.values())==cases
        assert not set(result)&set(out)
        out.update(result)
    append(a.verify(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out}),169,3664)
    with tempfile.TemporaryDirectory(prefix="gt403-catalog185-") as tmp:
        tmp=pathlib.Path(tmp)
        stage(tmp/"b",inputs,"incremental184",None,("front","pop","scale","glow","tree-assign"),"frontier184b-")
        append(b.verify(data,text,symbols,tmp/"b",names,base,machine_rows,{**existing,**out}),56,1792)
        stage(tmp/"c",inputs,"incremental184b","incremental184",("delete","cache","destroy","push","end-always","end-nonnull","factory"),"frontier184c-")
        append(c.verify(data,text,symbols,tmp/"c",names,base,machine_rows,{**existing,**out}),78,2496)
    assert len(out)==303 and sum(x["native_cases"] for x in out.values())==7952
    assert {v-base for v in out}==set(want)
    for addr,d in out.items():
        row=want[addr-base]
        assert row["model"]==d["model"] and int(row["native_compiled_cases"])==d["native_cases"]
        assert json.loads(row["conditional_objects"])==d["conditional_objects"] and json.loads(row["callbacks"])==d["callbacks"]
        d["conditional_incremental_frontier"]=True
    print("post184 exact pre-promotion union: 303 roots / 7952 native/compiled comparisons",flush=True)
    return out
def check_result(inputs,result):
    prior=baseline(inputs);want=ledger(inputs);new=rows(result/"native-functions.tsv")
    summary=json.loads((result/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["defined_dynamic_starts"]==48120
    assert defined(new)==defined(prior) and modeled(new)==modeled(prior)|set(want)
    assert not modeled(prior)&set(want) and len(modeled(new))==29947
    assert summary["unique_modeled_dynamic_starts"]==29947
    for v,row in want.items():
        assert new[v]["semantic_model"]==row["model"] and not new[v]["machine_lift"]
    audit=dict(elf_sha256=lift.SHA,parent_catalog_artifact=first.CATALOG,ledger_artifact=LEDGER,ledger_sha256=LEDGER_SHA,
               defined_starts=48120,prior_modeled=29644,new_modeled=29947,exact_delta=303,
               new_native_compiled_cases=7952,lost_prior_roots=0,duplicate_roots=0,
               result_inventory_sha256=hashlib.sha256((result/"native-functions.tsv").read_bytes()).hexdigest())
    (result/"catalog185-transition.json").write_text(json.dumps(audit,indent=2)+"\n")
    print(json.dumps(audit,indent=2),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path)
    p.add_argument("--result",type=pathlib.Path)
    a=p.parse_args()
    if a.result is not None:check_result(a.inputs,a.result);return
    prior=baseline(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();text,symbols=lift.read_elf(data)
    rank=json.loads(pinned(a.inputs/"scale-family-inspection"/"scale-family-evidence.json",a_rank_sha()))
    names={v+BASE:r["name"] for v,r in prior.items()};machine={v+BASE for v,r in prior.items() if r["machine_lift"]};existing={v+BASE:r for v,r in prior.items() if r["semantic_model"]}
    verify(data,text,symbols,a.inputs,rank,names,BASE,machine,existing)
def a_rank_sha():
    from destructor_dispatch import RANK_SHA
    return RANK_SHA
if __name__=="__main__":main()
