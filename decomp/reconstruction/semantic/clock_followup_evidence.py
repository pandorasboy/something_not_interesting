#!/usr/bin/env python3
"""Bounded original symbol evidence for short named clock-dependent game functions.

No interpretation or coverage credit. Preserve exact original instruction
words and disassembly for specifically selected unmodeled game methods.
Record direct branch targets and exact resolved local PLT identities only.
"""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16500551893
PREVIOUS=16498669451
TARGETS={0xa2a444,0xbed5a0,0xd987dc,0xe9fce0,0xff6c8c,0xff748c,0x100b8ec,0x101bf0c,0x106c2f0,0x10700d8,0x1091698,0x10af680,0x10af838,0x10b03c4,0x10b057c,0x10e4438,0x1113f74,0x1114688,0x1123844,0x1124a44,0x11991d0,0x11df11c,0x1206090,0x120d514}
DEFERRED={0xa30690,0x10434e4,0x11de0c8,0x102bfb4}
DEPENDENCIES={
 0xa307c8:"ProfileManagerComponent::FormatFrameResults()",
 0x1042eb4:"AllYouCanEatBibRenderObject::GetState(AvatarRenderData*)",
 0x11de114:"OtherWingedAngelRenderObject::UpdateSpriteOnStates()",
 0xff092c:"GenericAvatarRenderObject::Update()",
}
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23444
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"clock-method-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==31
    old={r["va"]:r for r in previous["roots"]+previous["first_level_local_dependencies"]}
    assert not old.keys()&TARGETS and not old.keys()&DEPENDENCIES.keys()
    proved=set()
    for va in DEFERRED:
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
        for e in r["edges"]:
            b=e["binding"]
            if b and b["kind"]=="defined_plt":
                assert stubs[e["target"]]==b
                if b["target_va"] in DEPENDENCIES:proved.add(b["target_va"])
    assert proved==DEPENDENCIES.keys()
    with (a.catalog/"direct-edges.tsv").open() as f:
        callers={int(r["caller"],16)-0x100000 for r in csv.DictReader(f,delimiter="\t") if int(r["target"],16) in (0xa65e10,0xa9a400)}
    expected={v for v in callers if v in native and native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"] and 0<int(native[v]["symbol_extent_bytes"] or 0)<=128}-old.keys()
    assert expected==TARGETS
    a.out.mkdir();rows=[];extra=set()
    def extract(va,name):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=next(iter(sizes));assert 4<=size<=4096 and size%4==va%4==0 and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert text[3]<=va<va+size<=text[3]+text[5]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[]
        for i,w in enumerate(words):
            if w&0x7c000000==0x14000000:
                at=va+4*i;target=at+4*lift.sign_value(w&0x3ffffff,26)
                if va<=target<va+size:continue
                rec=stubs.get(target)
                edges.append(dict(site=at,kind="call" if w&0x80000000 else "tail",target=target,binding=rec,
                    aliases=sorted({n for _,n in symbols.get(target,[])})))
                local=rec["target_va"] if rec and rec["kind"]=="defined_plt" else target
                if local in symbols and len({s for s,_ in symbols[local]})==1 and max(s for s,_ in symbols[local])<=512:
                    extra.add(local)
        # Limit disassembly to this exact symbol extent, never the full image.
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
        ins=list(dis.disasm(raw,va))
        assert sum(i.size for i in ins)==size
        asm="\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n"
        (a.out/f"{va:08x}.asm").write_text(asm)
        return dict(va=va,name=name,size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges)
    for va in sorted(TARGETS):
        rows.append(extract(va,native[va]["name"]))
    deps=[]
    for va,name in DEPENDENCIES.items():
        assert native[va]["name"]==name
        deps.append(extract(va,name))
    for va in sorted(extra-TARGETS-set(DEPENDENCIES)-set(old)):
        deps.append(extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,previous_inspection_artifact=PREVIOUS,deferred_dependency_roots=sorted(DEFERRED),roots=rows,first_level_local_dependencies=deps,coverage_credit=0)
    (a.out/"clock-followup-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(roots=len(rows),local_dependencies=len(deps),coverage_credit=0),indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
