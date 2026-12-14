"""Pinned catalog185 and 230 independently verified incremental roots."""
import csv,json
import frontier185o as old
from ordered_tree_single_erase import pinned
DELTA=16791308466
LEDGER_SHA="61a933cfe39ecc9f710de0c9d277b6f6f04d224e5e21401dc3746b304d355037"
SUMMARY_SHA="e66974055ee2fcb778affb9c24053a800a34a06d3555e40e866e20c53fbe99d2"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.layouts/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.layouts/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==230 and prior<set(ledger) and len(set(ledger)-prior)==52
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30177 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==7456 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
