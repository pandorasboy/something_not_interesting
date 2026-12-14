"""Pinned catalog185 and 169 independently verified incremental roots."""
import csv,json
import frontier185l as old
from ordered_tree_single_erase import pinned,lift
DELTA=16788983372
LEDGER_SHA="dd093fbf66ba5b8df2811226e2c31fd03de986edcced3ba82ba74f133498765a"
SUMMARY_SHA="b27cff0a5d305336ccec731c7501911cedacaeb170e38c7c206d64ae4587bd43"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.two_deque/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.two_deque/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==169 and set(ledger)-prior=={0x1648aac,0x1658644,0x165e438,0x1663a18,0x166b780,0x1672eb4,0x16638a0,0x166b608,0x1672d3c,0x167e0a0,0x1682b4c,0x16873f0}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30116 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==5504 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
