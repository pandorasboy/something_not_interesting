#!/usr/bin/env python3
"""Extract exact bounded allocator-core closure for the 601 wrappers.
Evidence only; no credit for null paths, unresolved locks or allocation.
Record exact direct edges, candidate relocated loads and local addresses,
including non-symbol starts when a prior direct branch identifies them.
Do not equate candidate address pairs with register-flow proof."""
import argparse,collections,hashlib,json,pathlib,struct
import scale_family_evidence as sc
from scale_family_evidence import df,Image,relocation,lift
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
INSPECTION=16609809024
INSPECT_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
ROOTS={0x1401a8c,0x151b228,0x1401c80}
ALLOC="6067479975943d2fc35caad0742d67ac7fd1c85578cd9d6fa78a2e621f5d61fb"
FREE="4d95d4d9c2debeb0a69e266f4ce0075b92d1b8af5ed2362dee1cb492ab0c5497"
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,inspection):
    assert digest(data)==lift.SHA and inspection["elf_sha256"]==lift.SHA and inspection["source_catalog_artifact"]==sc.CATALOG
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]));groups={g["skeleton_sha256"]:g for g in inspection["groups"]}
    assert groups[ALLOC]["count"]==398 and groups[FREE]["count"]==203
    deps={r["va"]:r for r in inspection["bounded_direct_dependencies"]}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);records={};excluded={}
    def extract(va):
        sizes={n for n,_ in symbols.get(va,[])}
        if len(sizes)!=1:
            excluded[va]="missing_or_conflicting_defined_symbol_extent";return None
        size,=sizes
        if not(4<=size<=4096 and size%4==va%4==0 and va+size<=next_start.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]):
            excluded[va]="outside_exact_bounded_extent";return None
        raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[];indirect=[];refs=[];addresses=[]
        for i,w in enumerate(words):
            pc=va+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if not va<=target<va+size:
                    edges.append(dict(site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=stubs.get(target),aliases=sorted(n for _,n in symbols.get(target,[]))))
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):
                indirect.append(dict(site=pc,reg=(w>>5)&31,kind="call" if w&0x00200000 else "tail"))
            if w&0x9f000000==0x90000000:
                reg=w&31;imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);page=(pc&~4095)+(imm<<12)
                for j in range(i+1,min(i+7,len(words))):
                    v=words[j]
                    if (v>>5)&31!=reg:continue
                    if v&0xffc00000==0xf9400000:
                        slot=page+8*((v>>10)&4095);r=relocation(image,slot)
                        if r:
                            sym=image.symbols[r.symbol]
                            refs.append(dict(adrp=pc,load=va+4*j,slot=slot,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,symbol=sym["name"],symbol_va=sym["va"],symbol_section=sym["section"]))
                    elif v&0xffc00000==0x91000000:
                        address=page+((v>>10)&4095);seg=image.segment(address,1)
                        if seg is not None:addresses.append(dict(adrp=pc,add=va+4*j,address=address,segment=list(seg)))
        asm=[dict(va=i.address,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,va)]
        r=dict(va=va,size=size,body_sha256=digest(raw),words=[f"{w:08x}" for w in words],aliases=sorted(n for _,n in symbols[va]),edges=edges,indirect=indirect,candidate_relocated_adrp_ldr_references=refs,candidate_local_addresses=addresses,asm=asm)
        if va in deps:assert deps[va]["body_sha256"]==r["body_sha256"] and deps[va]["size"]==size
        return r
    pending=set(ROOTS);imports={}
    # Avoid tracing the unwind subsystem; its presence remains explicit.
    for depth in range(5):
        following=set()
        for va in sorted(pending):
            if va in records or va in excluded:continue
            r=extract(va)
            if r is None:continue
            r["depth"]=depth;records[va]=r
            for e in r["edges"]:
                b=e["binding"]
                if b and b["kind"]=="import_plt":imports[b["branch_va"]]=b;continue
                if b and b["symbol"]=="_Unwind_Resume":
                    excluded[b["target_va"]]="unwind_path_outside_domain";continue
                following.add(b["target_va"] if b else e["target"])
        pending=following-records.keys()-excluded.keys()
    for va in pending:excluded[va]="beyond_depth_budget"
    assert ROOTS<=records.keys()
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=sc.CATALOG,inspection_artifact=INSPECTION,coverage_credit=0,roots=sorted(ROOTS),candidate_wrappers=601,bodies=[records[v] for v in sorted(records)],excluded=[dict(va=v,reason=excluded[v]) for v in sorted(excluded)],imports=[imports[v] for v in sorted(imports)],caveat="Original exact bodies and candidate relocation/address pairs only. Non-symbol extents and actual active paths require separate proof.")
def generate(a):
    p=a.inspection/"scale-family-evidence.json";raw=p.read_bytes();assert digest(raw)==INSPECT_SHA
    report=scan(a.elf.read_bytes(),json.loads(raw));a.out.mkdir()
    (a.out/"allocator-closure-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("bodies","excluded","imports")}))
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),imports=len(report["imports"]))))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
