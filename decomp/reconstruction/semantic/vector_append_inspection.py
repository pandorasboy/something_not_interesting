#!/usr/bin/env python3
"""Exact bounded inspection of unmodeled 120-byte vector append entries.
Inspection only, no promotion or native execution."""
import argparse,csv,json,pathlib
import tracked_job_avatar_inspection as scan
from deque_map_capacity import CATALOG,SUMMARY_SHA,INVENTORY_SHA,RANK_SHA,pinned,lift

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29235
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    scan.ROOTS=tuple(v for v,r in native.items() if r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"] and r["symbol_extent_bytes"]=="120" and r["name"].startswith("std::vector<") and ">::push_back(" in r["name"])
    assert len(scan.ROOTS)==106
    scan.CATALOG=CATALOG
    scan.MAX_DEPTH=1
    scan.MAX_BODIES=500
    scan.EXISTING_SHARED=set()
    report=scan.scan(data,rank,native)
    a.out.mkdir()
    (a.out/"vector-append-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(roots=len(report["roots"]),bodies=len(report["bodies"]),excluded=len(report["excluded"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
