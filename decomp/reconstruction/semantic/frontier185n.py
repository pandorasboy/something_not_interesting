"""Pinned catalog185 and 174 independently verified incremental roots."""
import csv,json
import frontier185m as old
from ordered_tree_single_erase import pinned,lift
DELTA=16789855750
LEDGER_SHA="1876a7844d36a546ddbf89ac7532ed53b961eb25a8327615be8870e3633458e6"
SUMMARY_SHA="bd62f145d727b73206bb54b8ae973bc1bdbf4fa34d4f9b353129640ca7f028e2"
eligible=old.eligible
def load(a):
    current,rank,prior,game,previous=old.load(a)
    rows=list(csv.DictReader(pinned(a.custom/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(a.custom/"verified-delta-summary.json",SUMMARY_SHA))
    ledger={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(ledger)==174 and set(ledger)-prior=={0x169be60,0x169bf18,0x152d594,0x152dd18,0x153090c}
    assert all(ledger[v]==r for v,r in previous.items())
    assert summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30121 and summary["prior_delta_artifact"]==old.DELTA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==5664 and all(eligible(current,set(),v) for v in ledger)
    return current,rank,set(ledger),game,ledger
