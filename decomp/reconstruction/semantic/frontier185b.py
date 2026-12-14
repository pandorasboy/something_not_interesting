"""Pinned catalog185, rank184, and independently verified incremental185 ledger."""
import csv,json
import frontier185 as frontier
from ordered_tree_single_erase import pinned,lift

DELTA=16760986288
LEDGER_SHA="08fce226bfd1609753cd9ad29d5b0141e4dc5fdf98b120f7efb4877e5f26b752"
DELTA_SHA="327ae92c2e2edb190885c8164eb8a060d116b7bed0e978af28d72f7295d54c19"
GAME=16660023881
GAME_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"

def load(catalog,rank,delta,game):
    current,ranking=frontier.load(catalog,rank)
    ledger=list(csv.DictReader(pinned(delta/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    summary=json.loads(pinned(delta/"verified-delta-summary.json",DELTA_SHA))
    assert len(ledger)==60 and summary
    roots={int(r["elf_va"],16) for r in ledger}
    assert len(roots)==60 and sum(int(r["native_compiled_cases"]) for r in ledger)==1920
    assert all(current[v]["defined_symbol"]=="1" and not current[v]["machine_lift"] and not current[v]["semantic_model"] for v in roots)
    inspection=json.loads(pinned(game,GAME_SHA))
    assert inspection["elf_sha256"]==lift.SHA and inspection["coverage_credit"]==0
    return current,ranking,roots,inspection

def eligible(current,prior,va):
    return va not in prior and current[va]["defined_symbol"]=="1" and not current[va]["machine_lift"] and not current[va]["semantic_model"]
