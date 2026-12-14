"""Pinned catalog185 and all 134 independently verified incremental roots."""
import csv,json
import frontier185i as old
from ordered_tree_single_erase import pinned,lift
DELTA=16785985681
LEDGER_SHA="1182a1d2ae5b1a85fafb5431efb09a794d42b816e255995571f0ffe5854c06f8"
SUMMARY_SHA="181fbad9f04ae89623a61ea9cc8270e903e14e79b8cc5503d4cf22e3a4197fcd"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.deque/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.deque/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==134 and set(ledger)-prior=={0x166459c,0x1644440,0x1664424,0x167e5c4}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30081 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==4384 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
