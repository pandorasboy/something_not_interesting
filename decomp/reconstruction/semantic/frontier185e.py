"""Pinned catalog185, rank184 and all 95 independently verified incremental roots."""
import csv,json
import frontier185d as old
from ordered_tree_single_erase import pinned,lift
DELTA=16768857936
LEDGER_SHA="abbf84c5f87313003e13cf23f0d1ee47c58e5745c8979b49afffd8114f5fb4a2"
SUMMARY_SHA="33d49f7cfa384ac5ff67218f22255e75e206e64aca4fc07fc762e2154f42d2b5"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.latest/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.latest/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==95 and set(ledger)-prior=={0x15bf188,0x15bf25c,0x16109d0,0x1610adc}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30042 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==3136 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
