#!/usr/bin/env python3
"""Bounded exact evidence for the 33 longer disposal rejects.
No coverage credit; preserve the historical rejection partition. Exact
relocation-backed primary slots, instruction words, direct dependencies and
candidate ADRP/LDR references. Candidate GOT references are not dataflow proof."""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"semantic"),str(ROOT/"elf_data"),str(ROOT/"virtual")]
import embedded_dispose as ed
import direct_forwarding as df
from type_layout import relocation
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16600597869
PREVIOUS=16597883914
REJECT_SHA="6c2be7410e768153c260afe68f7dccfbb30f5295dc5e8f84a6e638d9d1d3e000"
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    prior=(a.previous/"structural-rejections.json").read_bytes();assert hashlib.sha256(prior).hexdigest()==REJECT_SHA
    remaining=[r for r in json.loads(prior) if r["reason"] in ("no_exact_short_extent","no_exact_target_extent")]
    assert len(remaining)==33 and sum(r["reason"]=="no_exact_target_extent" for r in remaining)==19
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    tables,stats=ed.virt.primary_tables(image,set(symbols))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    a.out.mkdir();records={};excluded=[]
    def extract(va,limit=512):
        if va in records:return records[va]
        sizes={n for n,_ in symbols.get(va,[])}
        if len(sizes)!=1:return None
        size,=sizes
        if not(4<=size<=limit and size%4==va%4==0 and va+size<=next_start.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]):return None
        raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[];indirect=[];refs=[]
        for i,w in enumerate(words):
            pc=va+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if not va<=target<va+size:
                    edges.append(dict(site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=stubs.get(target),aliases=sorted(n for _,n in symbols.get(target,[]))))
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):
                indirect.append(dict(site=pc,reg=(w>>5)&31,kind="call" if w&0x00200000 else "tail"))
            if w&0x9f000000==0x90000000:
                reg=w&31;imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
                page=(pc&~4095)+(imm<<12)
                for j in range(i+1,min(i+7,len(words))):
                    v=words[j]
                    if v&0xffc00000!=0xf9400000 or (v>>5)&31!=reg:continue
                    slot=page+8*((v>>10)&4095);r=relocation(image,slot)
                    if r is None:continue
                    sym=image.symbols[r.symbol]
                    refs.append(dict(adrp=pc,load=va+4*j,slot=slot,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,symbol=sym["name"],symbol_va=sym["va"],symbol_section=sym["section"]))
        ins=list(dis.disasm(raw,va));assert sum(i.size for i in ins)==size
        (a.out/f"{va:08x}.asm").write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
        row=native.get(va,{})
        r=dict(va=va,name=row.get("name",""),size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges,indirect=indirect,
            candidate_relocated_adrp_ldr_references=refs,aliases=sorted(n for _,n in symbols[va]),previous_machine=row.get("machine_lift",""),previous_semantic=row.get("semantic_model",""))
        records[va]=r;return r
    bindings=[];roots=set();targets=set()
    for r in remaining:
        va=r["va"];n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
        body=extract(va);assert body is not None
        roots.add(va);owner=ed.embedded_owner(r["name"]);assert owner
        ctrl=tables.get(r["name"][:-len(ed.SUFFIX)]);t=tables.get(owner)
        b=dict(root=va,owner=owner,prior_reason=r["reason"])
        if ctrl:
            b["control_table"]=ctrl["vtable_symbol"];b["control_slots"]=[s for s in ctrl["slots"].values() if s["target_va"]==va]
        if t and 0 in t["slots"]:
            slot=t["slots"][0];assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==slot["target_va"]
            b.update(vtable=t["vtable_symbol"],address_point=t["address_point"],destructor_slot=slot)
        if r["reason"]=="no_exact_target_extent":
            assert body["words"]==["f8410c08","f9400101","d61f0020"]
            assert ctrl and b["control_slots"] and t and b["destructor_slot"]["target_va"]==r["target"]
            target=r["target"];targets.add(target);assert extract(target) is not None
        elif t and 0 in t["slots"]:
            target=t["slots"][0]["target_va"];targets.add(target)
            if extract(target) is None:excluded.append(dict(va=target,reason="no_exact_bounded_target_extent"))
        bindings.append(b)
    # Preserve bounded direct dependency closures up to two levels, without
    # claiming that a recorded edge is executed on any particular path.
    for level in range(2):
        nexts={e["binding"]["target_va"] if e["binding"] and e["binding"]["kind"]=="defined_plt" else e["target"] for r in list(records.values()) for e in r["edges"] if not e["binding"] or e["binding"]["kind"]=="defined_plt"}
        for va in sorted(nexts-set(records)):
            if extract(va) is None and not any(x["va"]==va for x in excluded):
                excluded.append(dict(va=va,reason="no_exact_bounded_dependency_extent"))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,previous_artifact=PREVIOUS,coverage_credit=0,
        prior_rejections=remaining,roots=[records[v] for v in sorted(roots)],bindings=bindings,
        destructor_targets=[records[v] for v in sorted(targets&records.keys()-roots)],
        bounded_dependencies=[records[v] for v in sorted(set(records)-roots-targets)],excluded=excluded,table_report=stats)
    (a.out/"long-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(roots=len(roots),targets=len(report["destructor_targets"]),dependencies=len(report["bounded_dependencies"]),excluded=len(excluded),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
