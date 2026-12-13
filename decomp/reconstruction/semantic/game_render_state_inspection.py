#!/usr/bin/env python3
"""Exact bounded game-render state and transform dependency inspection. No model credit."""
import argparse,collections,csv,hashlib,json,pathlib,struct
import trivial_copy_forwarders as tc
import scale_family_evidence as sc
from scale_family_evidence import df,Image,relocation,lift
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16640118330
SUMMARY_SHA="a24fb98a08caf4ffe8b67ad0a4fafa13aeace16b8ca8996201f11c0c0df5c7f8"
INVENTORY_SHA="9c2b449c885de7edfbced70745ea434a8e9b749d9db2961f5275440c72d8441a"
EXISTING_SHARED=set()
ROOTS=(0xfcf7d4,0xfcf848,0xfcf8d4,0xfcf9a0,0xfcfedc,0xfcfef4,0xfcffc4,0xe61310,0xe61448,0xfcfa2c,0xfcfaf8,0xfcfb94,0xfcfc64,0xfd000c,0xff0718,0xe5eb34,0xfcf454,0xde6878,0xe2d0fc,0x10e2a34,0x10e2b68,0x10e2b7c,0x10e3890,0x10e38d0)
def roots(native):
    result={v:native[v]["name"] for v in ROOTS}
    assert len(result)==24
    assert all(native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"] for v in ROOTS)
    return result
LIMIT=2048
MAX_DEPTH=5
MAX_BODIES=400
def digest(b):return hashlib.sha256(b).hexdigest()
def scan(data,rank,native):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    root_names=roots(native)
    rows={};excluded={};imports={};pending=collections.deque((v,0) for v in sorted(root_names))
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
        if v in root_names:assert name==root_names[v]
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
        if depth and v in EXISTING_SHARED:reject(v,"existing_verified_shared_closure",depth);continue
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
    assert set(root_names)<=rows.keys()
    return dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,roots=sorted(root_names),max_depth=MAX_DEPTH,max_bodies=MAX_BODIES,max_extent=LIMIT,bodies=[rows[v] for v in sorted(rows)],excluded=[excluded[v] for v in sorted(excluded)],imports=[imports[v] for v in sorted(imports)],caveat="Exact bounded extents and candidate relocation/address pairs only; no inferred active path, register flow, object lifetime or model credit.")
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    summary=tc.af.load_json(a.catalog/"catalog-summary.json",SUMMARY_SHA)
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==27904
    inv=a.catalog/"native-functions.tsv";assert digest(inv.read_bytes())==INVENTORY_SHA
    with inv.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    report=scan(data,rank,native)
    # Verify the exact immutable nine-pair initializer list in AvatarRenderObject.
    image=Image(data);body=image.file_bytes(0xfcf454,152)
    aw,lw=struct.unpack_from("<II",body,76)
    assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0x91000021
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    address=((0xfcf454+76)&~4095)+(imm<<12)+((lw>>10)&4095)
    assert address==0x180e940 and struct.unpack_from("<I",body,84)[0]==0x52800122
    literal=image.immutable(address,72);assert literal is not None
    report["avatar_initializer_list"]=dict(root=0xfcf454,va=address,adrp_offset=76,add_offset=80,bytes=list(literal),sha256=digest(literal),pairs=list(struct.iter_unpack("<II",literal)))
    a.out.mkdir()
    (a.out/"game-render-state-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps(dict(bodies=len(report["bodies"]),excluded=len(report["excluded"]),imports=len(report["imports"]),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
