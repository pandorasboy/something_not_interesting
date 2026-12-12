#!/usr/bin/env python3
"""Inspection only: exact bounded deep custom COW String and game Surface
constructor dependencies, including the ErrorDetails literal. Preserve exact
body identity, address provenance and exclusion diagnostics; no credit."""
import argparse,collections,csv,hashlib,json,pathlib,struct
import trivial_copy_forwarders as tc
import scale_family_evidence as sc
from scale_family_evidence import df,Image,relocation,lift
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS={
    0x1410734:"ubiservices::ErrorDetails::ErrorDetails()",
    0x14434dc:"ubiservices::String::String(char const*)",
    0x1447218:"ubiservices::String::InternalContent::InternalContent(ubiservices::BasicString<char> const&)",
    0x140b418:"ubiservices::BasicString<char>::BasicString(ubiservices::BasicString<char> const&)",
    0x151e270:"std::basic_string<char, std::char_traits<char>, ubiservices::ContainerAllocator<char> >::basic_string(char const*, ubiservices::ContainerAllocator<char> const&)",
    0x155e6c8:"std::basic_string<char, std::char_traits<char>, ubiservices::ContainerAllocator<char> >::basic_string(ubiservices::ContainerAllocator<char> const&)",
    0x1511ef8:"std::basic_string<char, std::char_traits<char>, ubiservices::ContainerAllocator<char> >::~basic_string()",
    0xa4e78c:"Surface::Surface()",
    0xa50fb4:"SurfaceAnim::SurfaceAnim()",
}
CATALOG=16630392296
SUMMARY_SHA="af372d08f97cbd16fcf2296992ba2c75193b674413a5c0f9d66ba7e1726b3553"
INVENTORY_SHA="dcb31bb8ba7151eacf850831b54dc9c79412810d6d0dcb3e959e2c1c65ea41d4"
PREVIOUS_SHA="ce58d2ec524b4a8fe425c0849732834f420fd80fbdc525f95530b47cb6a54377"
LIMIT=4096
MAX_DEPTH=5
MAX_BODIES=320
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
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,roots=sorted(ROOTS),max_depth=MAX_DEPTH,max_bodies=MAX_BODIES,max_extent=LIMIT,bodies=[rows[v] for v in sorted(rows)],excluded=[excluded[v] for v in sorted(excluded)],imports=[imports[v] for v in sorted(imports)],caveat="Exact bounded extents and candidate relocation/address pairs only; no inferred active path, register flow, object lifetime or model credit.")
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    summary=tc.af.load_json(a.catalog/"catalog-summary.json",SUMMARY_SHA)
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==27606
    inv=a.catalog/"native-functions.tsv";assert digest(inv.read_bytes())==INVENTORY_SHA
    with inv.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    previous=tc.af.load_json(a.previous/"job-game-dependency-inspection.json",PREVIOUS_SHA)
    report=scan(data,rank,native)
    old={r["va"]:r for r in previous["bodies"]}
    for r in report["bodies"]:
        if r["va"] in old:
            assert all(r[k]==old[r["va"]][k] for k in ("name","size","aliases","body_sha256","words","edges","indirect","candidate_relocated_adrp_ldr_references","candidate_local_addresses"))
    # ErrorDetails explicitly passes an original PC-relative C-string.
    image=Image(data);err=next(r for r in report["bodies"] if r["va"]==0x1410734)
    aw,lw=struct.unpack_from("<II",image.file_bytes(0x1410734,84),40)
    assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000001
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    address=((0x1410734+40)&~4095)+(imm<<12)+((lw>>10)&4095)
    assert address==0x187ae40
    chars=bytearray()
    for i in range(128):
        b=image.immutable(address+i,1);assert b is not None
        chars.extend(b)
        if b==bytes(1):break
    assert chars[-1:]==bytes(1)
    report["error_details_literal"]=dict(va=address,bytes=list(chars),sha256=digest(chars),root=err["va"],adrp_offset=40,add_offset=44)
    report["previous_artifact"]=16629053523
    a.out.mkdir()
    (a.out/"string-surface-dependency-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),imports=len(report["imports"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
