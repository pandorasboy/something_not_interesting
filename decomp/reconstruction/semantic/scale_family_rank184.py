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
CATALOG=16748304170
DELTA=16749727666
DELTA_SUMMARY_SHA="84fe4c5459d5db4d66e1e23124b26d6aca7ec2c4a71b13470dd6f83e2c77dd06"
DELTA_SHA="0739cfe2efd9545d1a3d5478f4d1d0fac0388a6e0db6a9f3f60f26222af67e30"
SUMMARY_SHA="b39c1f1655249ef07ee21254e8704979931059dcfc78bc370f7dd388f657d134"
INVENTORY_SHA="1c3ae9229d7c0fd464c276d1b2ea6839a9e2c306c184e839dd81fed6f9234aa0"
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,catalog,delta):
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    b=(catalog/"catalog-summary.json").read_bytes();assert digest(b)==SUMMARY_SHA
    summary=json.loads(b);assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29644
    p=catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]));groups=collections.defaultdict(list);excluded=collections.Counter()
    remaining={v for v,r in native.items() if r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]}
    assert len(remaining)==18476
    prior={v for v,r in native.items() if r["defined_symbol"]=="1" and (r["machine_lift"] or r["semantic_model"])}
    assert len(prior)==29644
    d=(delta/"verified-delta-summary.json").read_bytes();assert digest(d)==DELTA_SUMMARY_SHA
    ds=json.loads(d)
    assert ds["elf_sha256"]==lift.SHA and ds["parent_catalog_artifact"]==CATALOG and ds["parent_inventory_sha256"]==INVENTORY_SHA
    assert ds["verified_new_roots"]==169 and ds["verified_new_native_compiled_cases"]==3664 and ds["lost_prior_roots"]==ds["duplicate_roots"]==0
    p=delta/"verified-delta.tsv";assert digest(p.read_bytes())==DELTA_SHA==ds["delta_sha256"]
    with p.open() as f:dr=list(csv.DictReader(f,delimiter="\t"))
    pending={int(r["elf_va"],16) for r in dr}
    assert len(pending)==len(dr)==169 and pending<=remaining
    assert sum(int(r["native_compiled_cases"]) for r in dr)==3664
    known=prior|pending;remaining-=pending
    assert len(known)==29813 and len(remaining)==18307
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def extract(va,limit):
        sizes={n for n,_ in symbols.get(va,[])}
        if len(sizes)!=1:return None
        size,=sizes
        if not(4<=size<=limit and size%4==va%4==0 and va+size<=next_start.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]):return None
        raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[];refs=[];indirect=[];skeleton=words[:]
        for i,w in enumerate(words):
            pc=va+4*i
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):indirect.append(4*i)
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
        r=dict(va=va,name=native.get(va,{}).get("name",""),size=size,body_sha256=digest(raw),edges=edges,candidate_relocated_adrp_ldr_references=refs,indirect_sites=indirect,aliases=sorted(n for _,n in symbols[va]))
        return r,tuple(skeleton),raw
    for v in sorted(remaining):
        r=extract(v,1024)
        if r is None:excluded["outside_exact_bounded_extent"]+=1;continue
        row,key,raw=r;groups[key].append(row)
    assert sum(map(len,groups.values()))+sum(excluded.values())==len(remaining)
    def readiness(r):
        if r["indirect_sites"] or r["candidate_relocated_adrp_ldr_references"]:return "object_or_global_review"
        for e in r["edges"]:
            b=e["binding"]
            if b and b["kind"]=="import_plt":return "import_contract_review"
            t=b["target_va"] if b else e["target"]
            if t not in known:return "unproved_callee_or_fde"
        return "modeled_direct_dependencies"
    ordered=sorted(groups.items(),key=lambda x:(-len(x[1]),x[0]))
    ready=sorted(groups.items(),key=lambda x:(-sum(readiness(r)=="modeled_direct_dependencies" for r in x[1]),-len(x[1]),x[0]))
    selected=dict(ordered[:400])
    for key,members in ready[:150]:
        if any(readiness(r)=="modeled_direct_dependencies" for r in members):selected.setdefault(key,members)
    top=[];deps=set()
    for key,members in selected.items():
        first=members[0];raw=image.file_bytes(first["va"],first["size"])
        asm=[dict(offset=i.address-first["va"],mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,first["va"])]
        targets=collections.Counter((e["offset"],e["binding"]["symbol"] if e["binding"] else (e["aliases"][0] if e["aliases"] else f"unresolved:{e['target']:x}")) for r in members for e in r["edges"])
        for r in members:
            for e in r["edges"]:
                if e["binding"] and e["binding"]["kind"]=="import_plt":continue
                deps.add(e["binding"]["target_va"] if e["binding"] else e["target"])
        top.append(dict(count=len(members),size=first["size"],skeleton_sha256=digest(struct.pack("<"+"I"*len(key),*key)),representative_asm=asm,readiness=dict(collections.Counter(readiness(r) for r in members)),
            edge_summary=[dict(offset=off,symbol=sym,count=n) for (off,sym),n in targets.most_common(24)],members=members))
    dependencies=[]
    for v in sorted(deps):
        d=extract(v,1024)
        if d is None:continue
        r,_,raw=d
        r["asm"]=[dict(offset=i.address-v,mnemonic=i.mnemonic,operands=i.op_str) for i in dis.disasm(raw,v)]
        dependencies.append(r)
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,verified_pending_roots=169,remaining=len(remaining),bounded=sum(map(len,groups.values())),group_count=len(groups),excluded=dict(excluded),coverage_credit=0,readiness=dict(collections.Counter(readiness(r) for members in groups.values() for r in members)),groups=top,bounded_direct_dependencies=dependencies,
        caveat="Skeleton and readiness are inspection only; no proof of semantic equivalence, ABI, safety of callbacks or eligibility to retry historical exclusions. Prior exclusions remain in force.")
def generate(a):
    report=scan(a.elf.read_bytes(),a.catalog,a.delta);a.out.mkdir()
    (a.out/"scale-family-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k not in ("groups","bounded_direct_dependencies")}))
    for g in report["groups"][:25]:print(g["count"],g["size"],g["readiness"],g["members"][0]["name"][:150])
    print("Selected groups with modeled direct dependencies:")
    for g in sorted(report["groups"],key=lambda g:-g["readiness"].get("modeled_direct_dependencies",0))[:25]:print(g["readiness"].get("modeled_direct_dependencies",0),g["size"],g["skeleton_sha256"],g["members"][0]["name"][:150])
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","delta","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
