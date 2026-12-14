"""Pinned catalog185 and 178 independently verified incremental roots."""
import csv,json
import frontier185n as old
from ordered_tree_single_erase import pinned
DELTA=16790011190
LEDGER_SHA="064e368e1ba77eccc31536092b807873cff88f9c45f35d0f2d9779f6e5e9833a"
SUMMARY_SHA="cf3dfc048160fc13a01573b51c01198fac9c2a8fa58c1db3fd1accd62062e7eb"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.final_deque/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.final_deque/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==178 and set(ledger)-prior=={0x16728d0,0x16595a8,0x1672758,0x16870f8}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30125 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==5792 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
