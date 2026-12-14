"""Pinned catalog185 and 157 independently verified incremental roots."""
import csv,json
import frontier185k as old
from ordered_tree_single_erase import pinned,lift
DELTA=16788873654
LEDGER_SHA="94803a783aae62023380c1de26ae0edfaf108ebc8b8558bff30e958065aa3de2"
SUMMARY_SHA="8cb55f88464ed6a9465d3c815c896311c2122ddc00098a9c714feffd1cf5a230"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.two_string/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.two_string/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==157 and set(ledger)-prior=={0x16999d0,0x1699a38,0x169b63c,0x169b6a4,0x169c6dc,0x169c744,0x104550c,0x1050184}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30104 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==5120 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
