#!/usr/bin/env python3
"""Measure actual planned vs exported addresses, never symbol counts as completion."""
import json
import pathlib
import sys

root=pathlib.Path(sys.argv[1])
functions=root/"functions"
plan=functions/"planned-addresses.txt"
planned=set(plan.read_text().splitlines()) if plan.is_file() else set()
def read(kind):
    rows={}
    for p in (functions/kind).rglob("*.jsonl"):
        r=json.loads(p.read_text())
        assert r["status"] == kind
        assert r["address"] not in rows
        if kind == "ok":
            assert r["pseudocode"]
        rows[r["address"]]=r
    return set(rows)
ok=read("ok")
failed=read("failed")-ok
missing=planned-ok-failed
extra=(ok|failed)-planned
result={"planned":len(planned),"successful":len(ok),"failed":len(failed),
        "not_attempted":len(missing),"unexpected":len(extra),
        "complete":bool(planned) and ok==planned and not failed}
(root/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
(root/"missing-addresses.txt").write_text("\n".join(sorted(missing))+"\n")
print("## Ghidra export coverage\n")
print("| Metric | Count |\n|---|---:|")
for key,val in result.items():
    print(f"| {key} | {val} |")
