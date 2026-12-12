#!/usr/bin/env python3
"""Exact bounded FDE-only helpers in the custom COW string closure.
Inspection only; retain unresolved non-exported ranges, never substitute a
Ghidra extent, and never count FDE helpers as defined dynamic starts."""
import argparse,collections,hashlib,json,pathlib,struct
import allocator_families as af
from allocator_families import lift,df,Image,relocation,fde
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS=(0x140676c,0x14067bc)
PREVIOUS_SHA="1303d4e0a74ea6c0851fee03a273cac9756c39906331c032f85445a27606b75f"
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,previous):
    assert digest(data)==lift.SHA and previous["elf_sha256"]==lift.SHA and previous["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);fdes,_=fde.fde_extents(data,text,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    old={r["va"]:r for r in previous["bodies"]}
    for v in ROOTS:
        assert any(e["target"]==v and e["binding"] is None for r in old.values() for e in r["edges"])
    pending=collections.deque((v,0) for v in ROOTS);rows={};excluded={}
    def reject(v,depth,reason):excluded[v]=dict(va=v,depth=depth,reason=reason)
    while pending:
        v,depth=pending.popleft()
        if v in rows or v in excluded:continue
        if depth>3:reject(v,depth,"beyond_depth_budget");continue
        if len(rows)>=32:reject(v,depth,"beyond_body_budget");continue
        if v in symbols:
            sizes={s for s,_ in symbols[v]};aliases=sorted(a for _,a in symbols[v])
            if len(sizes)!=1:reject(v,depth,"ambiguous_symbol_extent");continue
            size,=sizes
            if v+size>nxt.get(v,v+size):reject(v,depth,"overlap_next_symbol");continue
            extent=None
        elif v in fdes:
            extent=fdes[v];size=extent["size"];aliases=[]
        else:reject(v,depth,"no_exact_nonoverlapping_FDE_or_symbol");continue
        if not (4<=size<=512 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5]):
            reject(v,depth,"outside_bounded_extent");continue
        raw=image.file_bytes(v,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        ins=[dict(offset=i.address-v,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,v)]
        if len(ins)*4!=size:reject(v,depth,"incomplete_decode");continue
        edges=[];refs=[];indirect=[]
        for i,w in enumerate(words):
            pc=v+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if not v<=target<v+size:
                    rec=stubs.get(target)
                    edges.append(dict(offset=i*4,site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=rec))
                    if rec and rec["kind"]=="import_plt":continue
                    pending.append((rec["target_va"] if rec else target,depth+1))
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):indirect.append(dict(offset=i*4,reg=(w>>5)&31))
            if w&0x9f000000==0x90000000:
                reg=w&31;imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);page=(pc&~4095)+(imm<<12)
                for j in range(i+1,min(i+7,len(words))):
                    z=words[j]
                    if (z>>5)&31!=reg or z&0xffc00000!=0xf9400000:continue
                    slot=page+8*((z>>10)&4095);r=relocation(image,slot)
                    if r:
                        sym=image.symbols[r.symbol]
                        refs.append(dict(adrp_offset=4*i,load_offset=4*j,slot=slot,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,symbol=sym["name"],symbol_va=sym["va"],symbol_section=sym["section"]))
        row=dict(va=v,size=size,depth=depth,aliases=aliases,body_sha256=digest(raw),words=[f"{w:08x}" for w in words],asm=ins,edges=edges,indirect=indirect,candidate_relocated_adrp_ldr_references=refs,fde_evidence=extent)
        if v in old:assert old[v]["body_sha256"]==row["body_sha256"] and old[v]["words"]==row["words"]
        rows[v]=row
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=16630392296,previous_artifact=16633439468,coverage_credit=0,roots=list(ROOTS),bodies=[rows[v] for v in sorted(rows)],excluded=[excluded[v] for v in sorted(excluded)])
def generate(a):
    prev=af.load_json(a.previous/"string-surface-dependency-inspection.json",PREVIOUS_SHA)
    report=scan(a.elf.read_bytes(),prev);a.out.mkdir()
    (a.out/"string-cow-atomic-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
