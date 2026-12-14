"""Pinned full catalog + verified delta + current candidate ranking.
Prior modeled starts remain excluded from new-root selection.
"""
import csv,json,hashlib
from pathlib import Path
from ordered_tree_single_erase import lift,pinned
from destructor_dispatch import CATALOG,SUMMARY_SHA,INVENTORY_SHA
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
DELTA=16749727666
DELTA_SUMMARY_SHA="84fe4c5459d5db4d66e1e23124b26d6aca7ec2c4a71b13470dd6f83e2c77dd06"
DELTA_SHA="0739cfe2efd9545d1a3d5478f4d1d0fac0388a6e0db6a9f3f60f26222af67e30"
def load(catalog,delta,inspection):
    s=json.loads(pinned(catalog/"catalog-summary.json",SUMMARY_SHA))
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==29644 and s["defined_dynamic_starts"]==48120
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(old)==29644
    ds=json.loads(pinned(delta/"verified-delta-summary.json",DELTA_SUMMARY_SHA))
    assert ds["elf_sha256"]==lift.SHA and ds["parent_catalog_artifact"]==CATALOG and ds["parent_inventory_sha256"]==INVENTORY_SHA and ds["delta_sha256"]==DELTA_SHA
    assert ds["verified_new_roots"]==169 and ds["verified_new_native_compiled_cases"]==3664 and ds["verified_union_count"]==29813
    assert ds["lost_prior_roots"]==ds["duplicate_roots"]==0
    rows=list(csv.DictReader(pinned(delta/"verified-delta.tsv",DELTA_SHA).decode().splitlines(),delimiter="\t"))
    starts={int(x["elf_va"],16) for x in rows}
    assert len(starts)==len(rows)==169 and starts<=defined-old and sum(int(x["native_compiled_cases"]) for x in rows)==3664
    for row in rows:current[int(row["elf_va"],16)]["semantic_model"]=row["model"]
    rank=json.loads(pinned(inspection,RANK_SHA))
    assert rank["elf_sha256"]==lift.SHA and rank["source_catalog_artifact"]==CATALOG and rank["source_delta_artifact"]==DELTA and rank["coverage_credit"]==0 and rank["remaining"]==18307
    return current,rank
