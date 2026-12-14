"""Pinned catalog185 and cumulative independently verified incremental185c."""
import csv,json
import frontier185b as old
from ordered_tree_single_erase import pinned,lift
DELTA=16764906689
LEDGER_SHA="c8fd64a699fc93501194c534b06eb53c2a607fe89efca149a7a0bd93072b3540"
SUMMARY_SHA="177fc0a5e5e1c4506be37dc8bbf2d819ab9533c1bd251fd586d532f35c5fceb6"
eligible=old.eligible
def load(a):
    current,rank,prior,game=old.load(a.catalog,a.rank,a.delta,a.game)
    rows=list(csv.DictReader(pinned(a.prior/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.prior/"verified-delta-summary.json",SUMMARY_SHA))
    roots={int(r["elf_va"],16) for r in rows}
    assert len(rows)==len(roots)==89 and prior<roots and summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30036
    assert sum(int(r["native_compiled_cases"]) for r in rows)==2848 and all(eligible(current,set(),v) for v in roots)
    return current,rank,roots,game
