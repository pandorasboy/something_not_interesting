#!/usr/bin/env python3
"""Prove the two nonexported allocator header helpers using original FDEs,
and finish bounded direct dependencies for the existing-key accounting path.
No models or coverage credit. Record every retained exact extent/edge."""
import argparse,hashlib,json,pathlib,struct,sys
import allocator_closure_evidence as al
from allocator_closure_evidence import sc,df,Image,lift
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import fde_batch as fde
INPUT=16611937084
INPUT_SHA="189fcbbd827af3412ae02580ba8081ae4c011e062b6bca6d940c9d2d5996c68c"
HELPERS={0x1400f94,0x1400fb0}
STARTS=HELPERS|{0x1402990,0x1402978,0x1403084,0x14030b0}
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(data,prior):
    assert digest(data)==lift.SHA and prior["elf_sha256"]==lift.SHA and prior["inspection_artifact"]==al.INSPECTION and prior["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    fdes,stats=fde.fde_extents(data,text,symbols)
    previous={r["va"]:r for r in prior["bodies"]};pending=set(STARTS);records={};excluded={}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    assert HELPERS<=fdes.keys() and not HELPERS&symbols.keys()
    for depth in range(5):
        following=set()
        for va in sorted(pending):
            if va in records or va in previous or va in excluded:continue
            if va in fdes:
                e=fdes[va];size=e["size"];kind="eh_frame"
            else:
                sizes={n for n,_ in symbols.get(va,[])}
                if len(sizes)!=1:excluded[va]="missing_exact_extent";continue
                size,=sizes;e=None;kind="defined_text"
            if not(4<=size<=1024 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)):
                excluded[va]="outside_exact_bounded_extent";continue
            raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
            edges=[];indirect=[]
            for i,w in enumerate(words):
                pc=va+4*i
                if w&0x7c000000==0x14000000:
                    target=pc+4*lift.sign_value(w&0x3ffffff,26)
                    if va<=target<va+size:continue
                    rec=stubs.get(target)
                    edges.append(dict(site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=rec,aliases=sorted(n for _,n in symbols.get(target,[]))))
                    if not rec or rec["kind"]=="defined_plt" and rec["symbol"]!="_Unwind_Resume":following.add(rec["target_va"] if rec else target)
                if w&0xfffffc1f in (0xd61f0000,0xd63f0000):
                    indirect.append(dict(site=pc,reg=(w>>5)&31,kind="call" if w&0x00200000 else "tail"))
            records[va]=dict(va=va,size=size,extent_kind=kind,fde_evidence=e,body_sha256=digest(raw),words=[f"{w:08x}" for w in words],aliases=sorted(n for _,n in symbols.get(va,[])),edges=edges,indirect=indirect,
                asm=[dict(va=i.address,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,va)])
        pending=following-records.keys()-previous.keys()-excluded.keys()
    for va in pending:excluded[va]="beyond_depth_budget"
    assert STARTS<=records.keys() and all(not records[v]["edges"] and not records[v]["indirect"] for v in HELPERS)
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=sc.CATALOG,previous_artifact=INPUT,coverage_credit=0,roots=sorted(STARTS),
        bodies=[records[v] for v in sorted(records)],excluded=[dict(va=v,reason=excluded[v]) for v in sorted(excluded)],fde_report=stats)
def generate(a):
    p=a.inspection/"allocator-closure-evidence.json";raw=p.read_bytes();assert digest(raw)==INPUT_SHA
    report=derive(a.elf.read_bytes(),json.loads(raw));a.out.mkdir()
    (a.out/"allocator-fde-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
