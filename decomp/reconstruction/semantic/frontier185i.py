"""Pinned catalog185 and all 130 independently verified incremental roots."""
import csv,json
import frontier185h as old
from ordered_tree_single_erase import pinned,lift
DELTA=16784537508
LEDGER_SHA="ad6ede215335d7593692de5a5412814b77ea554dbde62930116c6f60b559511d"
SUMMARY_SHA="f6440f205b44fdc46e3183dc37aa472dd5b41ca0ba13f12feecad43246b84e24"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.notification/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.notification/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==130 and set(ledger)-prior=={0x16991c4,0x1699214}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30077 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4256 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
