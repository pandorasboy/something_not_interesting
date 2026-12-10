#!/usr/bin/env python3
"""Exact linear-fit closure fixtures and inspection of remaining UI roots.

Positive sample counts, non-collinear finite samples, explicit stride and
bounded output storage are pre-execution fixture assumptions. No observed
memory fault is repaired during replay. Inspection alone earns no credit.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import fde_batch as fde
import provenance_batch as prov
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16444460165
FIT=(0x176fc50,0x176fcd8)
UI=(0xa38b78,0xa38cd4,0xaf80f8,0xaf8d38,0xaf8d74,0xb1f748,0xb2cea4,0xb87964,
    0xbf313c,0xc13208,0xd0be64,0xd25d48,0xd270f8,0xd2b2f4)
def samples(va,seed):
    if va==FIT[0]:
        return [(0.,1.),(1.,3.),(2.,5.),(3.,7.)] if seed==0 else [(-2.,5.),(-1.,3.),(1.,-1.),(2.,-3.)]
    return [(0.,0.,1.),(1.,0.,3.),(0.,1.,4.),(1.,1.,6.)] if seed==0 else [(-1.,-1.,-6.),(1.,-1.,-2.),(-1.,1.,0.),(1.,1.,4.)]

def overlay(initial,seed,va,order):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    initial[2]=16 if order==0 else 4
    initial[3]=4 if order==0 else 16
    rows=samples(va,seed)
    # Exact native scalar stride/count order must match the observed accesses.
    data=bytearray()
    for row in rows:
        data.extend(struct.pack("<"+"f"*len(row),*row))
        data.extend(bytes(16-4*len(row)))
    words={initial[1]+i:int.from_bytes(data[i:i+8],"little") for i in range(0,len(data),8)}
    words[initial[0]]=0xfeedfacefeedface
    if va==FIT[1]:words[initial[0]+8]=0xfeedfacefeedface
    return words

def validate(va,seed,case):
    initial,_,_,state,root=case
    sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    got=dict(state["got"])
    seeded={a+j for a in got for j in range(8)}
    immutable={a for a,_ in state["image_bytes"]}
    if any(p not in seeded and p not in immutable and not stack(p) for p in state["reads"]):return "unseeded_read"
    out=initial[0]
    n=8 if va==FIT[0] else 12
    writes=dict(state["writes"])
    if {p for p in writes if not stack(p)}!=set(range(out,out+n)):return "fit_output_write_set_mismatch"
    expected=((2.,1.) if seed==0 else (-2.,1.)) if va==FIT[0] else ((2.,3.,1.) if seed==0 else (2.,3.,-1.))
    if bytes(writes[p] for p in range(out,out+n))!=struct.pack("<"+"f"*len(expected),*expected):return "linear_fit_coefficients_mismatch"
    if state["fpsr"] not in (0,16):return "unexpected_fpsr"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17152
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    prior={int(r["elf_va"],16):r for r in local.read_tsv(a.provenance/"rejected-candidates.tsv")}
    assert set(FIT+UI)<=prior.keys()
    assert all(native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"] for v in FIT+UI)
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    image=Image(data)
    a.out.mkdir()
    inspection={}
    for va in FIT+UI:
        if va not in available:
            inspection[f"{va:08x}"]={"reason":"not_in_exact_closed_graph"}
            continue
        for t in calls.closure(va,available):
            row=available[t]
            inspection[f"{t:08x}"]={k:row[k] for k in ("size","kind","aliases","words","ops","targets")}
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    accepted=[];rejected=[];evidence=[]
    old=prov.overlay
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in FIT:
                if va not in available or uses_global[va] or any(available[t]["kind"] not in ("text","plt") for t in calls.closure(va,available)):
                    rejected.append(dict(elf_va=f"{va:08x}",reason="not_exact_local_graph",diagnostic="{}"));continue
                # Test the two plausible register conventions separately and
                # require all reads, writes and known affine coefficients.
                failures={}
                for order in (0,1):
                    def fixture_overlay(initial,seed,p):
                        assert p==f"linear_fit_{order}"
                        return overlay(initial,seed,va,order)
                    prov.overlay=fixture_overlay
                    cases=[];seeds=[]
                    for seed in (0,1):
                        case,why,diag,restarts=prov.discover(image,None,f"linear_fit_{order}",va,available,seed)
                        if why is None:why=validate(va,seed,case)
                        if why:
                            failures[str(order)]=dict(seed=seed,reason=why,diagnostic=diag);break
                        cases.append(case)
                        seeds.append(dict(seed=seed,trace_steps=len(case[3]["trace"]),read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"])))
                    if len(cases)!=2:continue
                    row=available[va];row["bulk_fixture_profile"]=f"linear_fit_{order}";row["conditional_global_binding"]=""
                    for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                    accepted.append(va)
                    evidence.append(dict(va=va,profile=row["bulk_fixture_profile"],seeds=seeds,fde_dependencies=[],order=order))
                    break
                else:rejected.append(dict(elf_va=f"{va:08x}",reason="fit_fixture_rejected",diagnostic=json.dumps(failures)))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:prov.overlay=old
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","reason","diagnostic"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_rejection_artifact=16410486587,
        considered=len(FIT),inspection_only=len(UI),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0)
    if accepted:
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in sorted(accepted)],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in sorted(accepted)])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
    print("accepted:"," ".join(hex(v) for v in accepted),flush=True)
    for r in rejected:print("rejected",r["elf_va"],r["reason"],r["diagnostic"],flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","provenance","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
