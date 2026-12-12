#!/usr/bin/env python3
"""Inspection only: exact bounded shared Job, background, avatar and
EntityComponent dependencies. No reconstruction credit, no raw Ghidra export,
no general call-graph or address-pair dataflow claims."""
import argparse,collections,hashlib,json,pathlib,struct
import trivial_copy_forwarders as tc
import scale_family_evidence as sc
from scale_family_evidence import df,Image,relocation,lift
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS={
    0x143d554:"ubiservices::AsyncResultBase::AsyncResultBase(char const*)",
    0x143e3e0:"ubiservices::AsyncResultBase::InternalPrivate::InternalPrivate(char const*)",
    0xe4a8f8:"Background::Background()",
    0xfcf454:"AvatarRenderObject::AvatarRenderObject()",
    0xa1d5f8:"EntityComponent::~EntityComponent()",
    0xa1d940:"EntityComponent::OnRemove()",
}
LIMIT=4096
MAX_DEPTH=3
MAX_BODIES=256
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,rank,native):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    rows={};excluded={};imports={};pending=collections.deque((v,0) for v in ROOTS)
    def reject(v,reason,depth):
        excluded.setdefault(v,dict(va=v,reason=reason,depth=depth,name=native.get(v,{}).get("name","")))
    def extract(v,depth):
        sizes={s for s,_ in symbols.get(v,[])}
        if len(sizes)!=1:reject(v,"missing_or_conflicting_defined_symbol_extent",depth);return
        size,=sizes
        if not(4<=size<=LIMIT and size%4==v%4==0 and v+size<=nxt.get(v,v+size) and text[3]<=v<v+size<=text[3]+text[5]):
            reject(v,"outside_exact_bounded_extent",depth);return
        raw=image.file_bytes(v,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
        if v in ROOTS:assert name==ROOTS[v]
        if v in deps:assert deps[v]["body_sha256"]==digest(raw) and deps[v]["size"]==size and deps[v]["aliases"]==aliases
        edges=[];indirect=[];refs=[];addresses=[]
        for i,w in enumerate(words):
            pc=v+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if not v<=target<v+size:
                    rec=stubs.get(target)
                    edges.append(dict(offset=i*4,site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=rec,aliases=sorted(a for _,a in symbols.get(target,[]))))
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):
                indirect.append(dict(offset=i*4,reg=(w>>5)&31,kind="call" if w&0x00200000 else "tail"))
            if w&0x9f000000==0x90000000:
                reg=w&31;imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);page=(pc&~4095)+(imm<<12)
                for j in range(i+1,min(i+7,len(words))):
                    z=words[j]
                    if (z>>5)&31!=reg:continue
                    if z&0xffc00000==0xf9400000:
                        slot=page+8*((z>>10)&4095);r=relocation(image,slot)
                        if r:
                            sym=image.symbols[r.symbol]
                            refs.append(dict(adrp_offset=4*i,load_offset=4*j,slot=slot,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,symbol=sym["name"],symbol_va=sym["va"],symbol_section=sym["section"]))
                    elif z&0xffc00000==0x91000000:
                        address=page+((z>>10)&4095)
                        if image.segment(address,1) is not None:addresses.append(dict(adrp_offset=4*i,add_offset=4*j,address=address))
        asm=[dict(offset=i.address-v,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,v)]
        if len(asm)*4!=size:reject(v,"incomplete_instruction_disassembly",depth);return
        return dict(va=v,name=name,size=size,depth=depth,aliases=aliases,body_sha256=digest(raw),words=[f"{w:08x}" for w in words],asm=asm,edges=edges,indirect=indirect,candidate_relocated_adrp_ldr_references=refs,candidate_local_addresses=addresses,machine_lift=native[v]["machine_lift"],semantic_model=native[v]["semantic_model"])
    while pending:
        v,depth=pending.popleft()
        if v in rows or v in excluded:continue
        if depth>MAX_DEPTH:reject(v,"beyond_depth_budget",depth);continue
        if len(rows)>=MAX_BODIES:reject(v,"beyond_body_budget",depth);continue
        r=extract(v,depth)
        if r is None:continue
        rows[v]=r
        for e in r["edges"]:
            rec=e["binding"]
            if rec and rec["kind"]=="import_plt":imports[rec["branch_va"]]=rec;continue
            target=rec["target_va"] if rec and rec["kind"]=="defined_plt" else e["target"]
            if rec and rec["symbol"].startswith(("_Unwind","__cxa")):
                reject(target,"exception_subsystem_outside_domain",depth+1);continue
            pending.append((target,depth+1))
    assert set(ROOTS)<=rows.keys()
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,roots=sorted(ROOTS),max_depth=MAX_DEPTH,max_bodies=MAX_BODIES,max_extent=LIMIT,bodies=[rows[v] for v in sorted(rows)],excluded=[excluded[v] for v in sorted(excluded)],imports=[imports[v] for v in sorted(imports)],caveat="Exact bounded extents and candidate relocation/address pairs only; no inferred active path, register flow, object lifetime or model credit.")
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    report=scan(data,rank,tc.current_catalog(a.catalog));a.out.mkdir()
    (a.out/"job-game-dependency-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),imports=len(report["imports"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
