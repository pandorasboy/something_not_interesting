"""Pinned catalog185 and all 124 independently verified incremental roots."""
import csv,json
import frontier185f as old
from ordered_tree_single_erase import pinned,lift
DELTA=16774878900
LEDGER_SHA="ea71c33f410aa07aa69d2b843dcea2c46d96caebfd322b2500c268e547259265"
SUMMARY_SHA="b3cbb3ab6d0ce5296ca3fc4ce255ab857494c62ce8d91c1a2251ac58b58fc8a6"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.assignment/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.assignment/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==124 and set(ledger)-prior=={0x168d078}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30071 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4064 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
