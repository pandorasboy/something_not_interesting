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
CATALOG=16507273400
PREVIOUS=16497258404
CLOCK=16503394657
SELECT={0x10e3890,0x10e38d0,0xe2d0fc,0xd82a38,0xdba01c,0xdba1bc,0xdd6d18,0xe27974,0xde732c,0x10e2a34,0x10e2b68,0x10e2b7c,0x1124a44,0xd987dc,0xe9fce0}
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23458
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    old={}
    for path in (a.previous/"game-method-evidence.json",a.clock/"clock-followup-evidence.json"):
        report=json.loads(path.read_text());assert report["elf_sha256"]==lift.SHA
        for r in report["roots"]+report["first_level_local_dependencies"]:old[r["va"]]=r
    assert SELECT<=old.keys()
    targets=set();outside=[]
    for va in SELECT:
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
        for e in r["edges"]:
            b=e["binding"]
            if b and b["kind"]=="defined_plt":
                assert stubs[e["target"]]==b;v=b["target_va"]
            else:v=e["target"]
            if v in old:continue
            if v in symbols and len({s for s,_ in symbols[v]})==1 and 4<=max(s for s,_ in symbols[v])<=4096:targets.add(v)
            else:outside.append(dict(root=va,edge=e))
    a.out.mkdir();extra=set()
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
                if local in symbols and len({s for s,_ in symbols[local]})==1 and max(s for s,_ in symbols[local])<=4096:
                    extra.add(local)
        # Limit disassembly to this exact symbol extent, never the full image.
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
        ins=list(dis.disasm(raw,va))
        assert sum(i.size for i in ins)==size
        asm="\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n"
        (a.out/f"{va:08x}.asm").write_text(asm)
        return dict(va=va,name=name,size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges)
    rows=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(targets)]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_roots=sorted(SELECT),
        previous_artifacts=[PREVIOUS,CLOCK],roots=rows,unresolved_edges=outside,coverage_credit=0)
    (a.out/"game-dependency-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(new_dependencies=len(rows),unresolved=len(outside),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","clock","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
