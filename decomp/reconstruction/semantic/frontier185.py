"""Pinned successful catalog185 and historical candidate rank184.
Rank is inspection-only; every candidate is filtered against catalog185.
"""
import csv,json
from ordered_tree_single_erase import lift,pinned
CATALOG=16760067238
SUMMARY_SHA="801ff29dfaccf59bf941f67b9c0965cc32022093922739a1aaf12fd22ee9666c"
INVENTORY_SHA="a49de8ed4aead4911e4a6a1d5f0822eade84b1cd2c0990d7615d0554d08e2235"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
def load(catalog,inspection):
    s=json.loads(pinned(catalog/"catalog-summary.json",SUMMARY_SHA))
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==29947 and s["defined_dynamic_starts"]==48120
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    assert len(defined)==48120 and sum(bool(current[v]["machine_lift"] or current[v]["semantic_model"]) for v in defined)==29947
    rank=json.loads(pinned(inspection,RANK_SHA))
    assert rank["elf_sha256"]==lift.SHA and rank["source_catalog_artifact"]==16748304170 and rank["source_delta_artifact"]==16749727666 and rank["coverage_credit"]==0
    return current,rank
