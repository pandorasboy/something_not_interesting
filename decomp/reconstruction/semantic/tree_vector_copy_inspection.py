#!/usr/bin/env python3
"""Bounded inspection for next tree copy/assignment and vector initialization.
Zero model credit; reuse the existing exact extent/relocation scanner."""
import argparse,json,pathlib
import tracked_job_avatar_inspection as scan
import job_destructor_forwarding as jd
import trivial_copy_forwarders as tc
import tree_copy_bulk as cp
def generate(a):
    native=jd.latest(a.catalog)
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    done={r["va"] for g in rank["groups"] if g["skeleton_sha256"]==cp.GROUP for r in g["members"]}
    def candidate(v,r):
        if r["defined_symbol"]!="1" or r["machine_lift"] or r["semantic_model"] or v in done:return False
        return any(s in r["name"] for s in (">::_Rb_tree(std::_Rb_tree<","::_M_copy(","::_M_fill_initialize(","::_M_range_initialize",">::vector(unsigned long"))
    scan.ROOTS=tuple(v for v,r in native.items() if candidate(v,r))
    assert len(scan.ROOTS)==41
    scan.CATALOG=jd.CATALOG
    scan.MAX_DEPTH=4
    scan.EXISTING_SHARED={v for v,r in native.items() if r["machine_lift"] or r["semantic_model"]}|done
    report=scan.scan(a.elf.read_bytes(),rank,native)
    a.out.mkdir()
    (a.out/"tree-vector-copy-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(roots=len(report["roots"]),bodies=len(report["bodies"]),excluded=len(report["excluded"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
