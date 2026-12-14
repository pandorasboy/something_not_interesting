"""Pinned catalog185, rank184 and all 123 independently verified incremental roots."""
import csv,json
import frontier185e as old
from ordered_tree_single_erase import pinned,lift
DELTA=16775232725
LEDGER_SHA="238421217c15dd7f6f5e4c5470dadeaf25a4f2174819f69af21d9f4b91f87164"
SUMMARY_SHA="81b0ad56f5e761e23231b561eaa1304edb73aef3504a04287ffced60da4c1072"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.newest/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.newest/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==123 and prior<set(ledger) and len(set(ledger)-prior)==28
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30070 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4032 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
