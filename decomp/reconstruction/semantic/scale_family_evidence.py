#!/usr/bin/env python3
"""Rank remaining exact native bodies by structural instruction skeleton.
Mask only candidate PC-relative immediates and external branch targets for
grouping; preserve every exact digest and edge/relocation identity. Ranking
and representative disassembly are not model or semantic credit."""
import argparse,collections,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data"),str(ROOT/"virtual")]
import direct_forwarding as df
from elf_image import Image
from type_layout import relocation
lift=df.lift
CATALOG=16610206322
SUMMARY_SHA="1135b47fac3cb3553012b0542035e128e5a0085a9ca60148582d0ced6f2d44e6"
INVENTORY_SHA="4764655a30e76dde4991c45b305c88063c34d065ac4dda45efb26ae7ddc9cda3"
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,catalog):
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    b=(catalog/"catalog-summary.json").read_bytes();assert digest(b)==SUMMARY_SHA
    summary=json.loads(b);assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23942
    p=catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]));groups=collections.defaultdict(list);excluded=collections.Counter()
    remaining={v for v,r in native.items() if r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]}
    assert len(remaining)==24178
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def extract(va,limit):
        sizes={n for n,_ in symbols.get(va,[])}
        if len(sizes)!=1:return None
        size,=sizes
        if not(4<=size<=limit and size%4==va%4==0 and va+size<=next_start.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]):return None
        raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[];refs=[];skeleton=words[:]
        for i,w in enumerate(words):
            pc=va+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if not va<=target<va+size:
                    rec=stubs.get(target)
                    edges.append(dict(offset=4*i,target=target,kind="call" if w&0x80000000 else "tail",binding=rec,aliases=sorted(n for _,n in symbols.get(target,[]))))
                    skeleton[i]=w&0xfc000000
            if w&0x9f000000==0x90000000:
                reg=w&31;imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);page=(pc&~4095)+(imm<<12)
                skeleton[i]=w&0x9f00001f
                for j in range(i+1,min(i+7,len(words))):
                    v=words[j]
                    if v&0xffc00000!=0xf9400000 or (v>>5)&31!=reg:continue
                    slot=page+8*((v>>10)&4095);r=relocation(image,slot)
                    if r is None:continue
                    sym=image.symbols[r.symbol]
                    refs.append(dict(adrp_offset=4*i,load_offset=4*j,slot=slot,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,symbol=sym["name"],symbol_va=sym["va"],symbol_section=sym["section"]))
                    skeleton[j]=v&0xffc003ff
            if w&0x9f000000==0x10000000:skeleton[i]=w&0x9f00001f
        r=dict(va=va,name=native.get(va,{}).get("name",""),size=size,body_sha256=digest(raw),edges=edges,candidate_relocated_adrp_ldr_references=refs,aliases=sorted(n for _,n in symbols[va]))
        return r,tuple(skeleton),raw
    for v in sorted(remaining):
        r=extract(v,1024)
        if r is None:excluded["outside_exact_bounded_extent"]+=1;continue
        row,key,raw=r;groups[key].append(row)
    assert sum(map(len,groups.values()))+sum(excluded.values())==len(remaining)
    top=[];deps=set()
    for key,members in sorted(groups.items(),key=lambda x:(-len(x[1]),x[0]))[:100]:
        first=members[0];raw=image.file_bytes(first["va"],first["size"])
        asm=[dict(offset=i.address-first["va"],mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,first["va"])]
        targets=collections.Counter((e["offset"],e["binding"]["symbol"] if e["binding"] else (e["aliases"][0] if e["aliases"] else f"unresolved:{e['target']:x}")) for r in members for e in r["edges"])
        for r in members:
            for e in r["edges"]:
                if e["binding"] and e["binding"]["kind"]=="import_plt":continue
                deps.add(e["binding"]["target_va"] if e["binding"] else e["target"])
        top.append(dict(count=len(members),size=first["size"],skeleton_sha256=digest(struct.pack("<"+"I"*len(key),*key)),representative_asm=asm,
            edge_summary=[dict(offset=off,symbol=sym,count=n) for (off,sym),n in targets.most_common(24)],members=members))
    dependencies=[]
    for v in sorted(deps):
        d=extract(v,1024)
        if d is None:continue
        r,_,raw=d
        r["asm"]=[dict(offset=i.address-v,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,v)]
        dependencies.append(r)
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,remaining=len(remaining),bounded=sum(map(len,groups.values())),group_count=len(groups),excluded=dict(excluded),coverage_credit=0,groups=top,bounded_direct_dependencies=dependencies,
        caveat="Skeleton masks candidate address immediates only for ranking; not proof of dataflow or equivalent behavior.")
def generate(a):
    report=scan(a.elf.read_bytes(),a.catalog);a.out.mkdir()
    (a.out/"scale-family-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("groups","bounded_direct_dependencies")}))
    for g in report["groups"][:20]:print(g["count"],g["size"],g["members"][0]["name"][:150])
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
