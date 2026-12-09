#!/usr/bin/env python3
"""Independent retention gate for expanding the exact leaf symbol extent.

Compare prior and current complete instruction/operation records and
native oracle rows, and require compiled native results for both artifacts.
Never infer complete runtime coverage from bounded fixtures.
"""
import argparse,json,pathlib
from lift import SHA
def load(path):
    report=json.loads((path/"coverage.json").read_text())
    rows=json.loads((path/"manifest.json").read_text())
    oracle=json.loads((path/"native-oracle-functions.json").read_text())
    r={x["va"]:x for x in rows};o={x["va"]:x for x in oracle}
    assert report["elf_sha256"]==SHA
    assert len(rows)==len(r)==len(o)==len(oracle)==report["lifted"] and set(r)==set(o)
    cases=sum(x["native_cases_passed"] for x in o.values())
    assert (path/"native-cpp-result.txt").read_text().strip()==f"{cases} direct native/compiled C++ fixture cases passed"
    return r,o
def verify(previous,current):
    before,old=load(previous);after,new=load(current)
    assert set(before)<=set(after)
    for va,row in before.items():
        assert row==after[va],f"prior exact leaf record changed: {va:x}"
        assert old[va]==new[va],f"prior independent native outcome changed: {va:x}"
    added=sorted(set(after)-set(before))
    assert added
    extended=[a for a in added if 256<after[a]["size"]<=1024]
    tpidr=[a for a in added if any(op[0]=="sysread" for op in after[a]["ops"])]
    acquire=[a for a in added if any(op[0]=="acquireload" for op in after[a]["ops"])]
    assert all(256<after[a]["size"]<=1024 or a in tpidr or a in acquire for a in added)
    counts={str(n):sum(new[a]["native_cases_passed"]==n for a in added) for n in (0,1,2)}
    extended_counts={str(n):sum(new[a]["native_cases_passed"]==n for a in extended) for n in (0,1,2)}
    tpidr_counts={str(n):sum(new[a]["native_cases_passed"]==n for a in tpidr) for n in (0,1,2)}
    acquire_counts={str(n):sum(new[a]["native_cases_passed"]==n for a in acquire) for n in (0,1,2)}
    result=dict(elf_sha256=SHA,retained=len(before),new_roots=len(added),new_roots_by_native_cases=counts,
        new_extended_roots=len(extended),new_extended_by_native_cases=extended_counts,
        new_tpidr_roots=len(tpidr),new_tpidr_by_native_cases=tpidr_counts,
        new_acquireload_roots=len(acquire),new_acquireload_by_native_cases=acquire_counts,
        new_acquireload_native_cases=sum(new[a]["native_cases_passed"] for a in acquire),
        new_acquireload_prefix_cases=sum(new[a].get("native_budget_prefix_cases",0) for a in acquire),
        added_native_cases=sum(new[a]["native_cases_passed"] for a in added),
        added_prefix_cases=sum(new[a].get("native_budget_prefix_cases",0) for a in added),
        new_addresses=[dict(va=a,size=after[a]["size"],native_cases=new[a]["native_cases_passed"],
            thread_pointer_reads=any(op[0]=="sysread" for op in after[a]["ops"]),
            acquire_loads=sum(op[0]=="acquireload" for op in after[a]["ops"])) for a in added])
    (current/"extent-retention.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="new_addresses"},indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--previous",required=True,type=pathlib.Path)
    p.add_argument("--current",required=True,type=pathlib.Path)
    a=p.parse_args();verify(a.previous,a.current)
