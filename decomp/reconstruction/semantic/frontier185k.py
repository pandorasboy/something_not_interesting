"""Pinned catalog185 and 149 independently verified incremental roots."""
import csv,json
import frontier185j as old
from ordered_tree_single_erase import pinned,lift
DELTA=16786350978
LEDGER_SHA="60651f28dacf8be63714c48d009295e6641939478217ac6db92f5f1402132b24"
SUMMARY_SHA="3f439cf4d424d878180064e5b0927f1838a4db1355bcbab05b3ed60b98a17c3e"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.vulkan/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.vulkan/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==149 and set(ledger)-prior==set(range(0x16e9984,0x16e9ccc+1,60))
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30096 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4864 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
