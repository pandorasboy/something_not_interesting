"""Pinned catalog185 and all 128 independently verified incremental roots."""
import csv,json
import frontier185g as old
from ordered_tree_single_erase import pinned,lift
DELTA=16775353970
LEDGER_SHA="dcc76c6be636394d16c9664a16773b5e0d3cadee04e1a94e6d077d49cd421984"
SUMMARY_SHA="13a1c5e3c8e89498211cb98d5f40b105500b6bb0d0a6ea8ec69d74961517a4c4"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.baseline/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.baseline/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==128 and set(ledger)-prior=={0x1663fcc,0x160655c,0x1663e54,0x167e350}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30075 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4192 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
