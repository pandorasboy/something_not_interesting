"""Cumulative verified frontier 184b. Preserve every prior ledger row."""
import csv,json
import frontier184 as prior
from ordered_tree_single_erase import pinned
DELTA=16751499912
DELTA_SHA="5240643aae40b2d09082aafb842614293fda8a391df3db4103a682e9f6419cc6"
SUMMARY_SHA="9474007f7dbabd8cd5b6bc6ca036e8aafdce586dc7329513435cd00640ab35b1"
CATALOG=prior.CATALOG
RANK=prior.RANK
def load(catalog,old_delta,delta,inspection):
    current,rank=prior.load(catalog,old_delta,inspection)
    s=json.loads(pinned(delta/"verified-delta-summary.json",SUMMARY_SHA))
    assert s["elf_sha256"]==prior.lift.SHA and s["parent_catalog_artifact"]==CATALOG
    assert s["parent_delta_artifact"]==prior.DELTA and s["parent_delta_sha256"]==prior.DELTA_SHA
    assert s["verified_union_count"]==29869 and s["verified_new_roots"]==225 and s["verified_new_native_compiled_cases"]==5456
    assert s["lost_prior_roots"]==s["duplicate_roots"]==0 and s["delta_sha256"]==DELTA_SHA
    def read(p,h):
        rows=list(csv.DictReader(pinned(p,h).decode().splitlines(),delimiter="\t"))
        out={int(r["elf_va"],16):r for r in rows};assert len(out)==len(rows)
        return out
    old=read(old_delta/"verified-delta.tsv",prior.DELTA_SHA)
    new=read(delta/"verified-delta.tsv",DELTA_SHA)
    assert len(old)==169 and len(new)==225 and all(new[v]==x for v,x in old.items())
    assert sum(int(x["native_compiled_cases"]) for x in new.values())==5456
    for v in new.keys()-old.keys():
        assert current[v]["defined_symbol"]=="1" and not current[v]["machine_lift"] and not current[v]["semantic_model"]
        current[v]["semantic_model"]=new[v]["model"]
    return current,rank
