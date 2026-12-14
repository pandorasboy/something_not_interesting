"""Pinned catalog185 and independently verified 91-root cumulative ledger."""
import csv,json
import frontier185c as old
from ordered_tree_single_erase import pinned,lift
DELTA=16768507545
LEDGER_SHA="6f81d28edc4c7597c975b9f4d3b887c2c9b513c2276cedb1534f5e075a8d8382"
SUMMARY_SHA="719dead5271680f25609d447b2cf0d94dc27f97635ecb7872428bf7cf8612de2"
eligible=old.eligible
def load(a):
    current,rank,prior,game=old.load(a)
    rows=list(csv.DictReader(pinned(a.next_prior/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.next_prior/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    previous=list(csv.DictReader(pinned(a.prior/"verified-delta.tsv",old.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    assert len(rows)==len(ledger)==91 and set(ledger)-prior=={0xfcfb94,0x15689b8}
    assert all(ledger[int(r["elf_va"],16)]==r for r in previous)
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30038 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==3008 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
