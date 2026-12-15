#!/usr/bin/env python3
"""Frontier188w inspection of exact renderer lookup, dynamic cast and particle forwarding. No coverage credit."""
import argparse,csv,json,pathlib,re,struct,subprocess,traceback
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16885785508
INV_SHA="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
SUMMARY_SHA="d44537b90be73d1a9073a824afa61d5563f479281abf405c5ba66f3efc53d60a"
TRANSITION_SHA="8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUPS={
"8cd03ad22c3b8fbcdb7cf9de1d959449fd75cb85ab068da7bcf9b6642c535f01":{0xffce50,0x100b04c,0x100facc,0x100fe14,0x1015558,0x120ab84},
"ad0df9db6f9e088a34ee4e6e52b77a8de7327cb0202657b43a52935e62c90462":{0xffcf18,0xffcf68,0xffecb0,0x101578c,0x10157dc}}
ROOTS=set.union(*GROUPS.values())
PARENT=16901158752
PARENT_SHA="06e10a2eb3a7c3232670baa908a8e1ec0b628b0d134210d2c5f39e77c0878531"
PARENT_SUMMARY="0407c26834a660795037188e22e2e5c5a25bf819e46be4c866b86da313e8d3d5"
EXCLUDED={0x1777564,0x177758c}
BUF=0x710100;OBJ=0x720100;ARG=0x730100;MASK=(1<<64)-1
def read(i):
    raw=pinned(i/"catalog"/"native-functions.tsv",INV_SHA)
    entries=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in entries}
    assert len(entries)==len(current)==57572
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA));t=json.loads(pinned(i/"catalog"/"catalog188-transition.json",TRANSITION_SHA))
    assert len(defined)==s["defined_dynamic_starts"]==t["defined_starts"]==48120 and len(base)==s["unique_modeled_dynamic_starts"]==t["new_modeled"]==30855
    assert s["elf_sha256"]==t["elf_sha256"]==lift.SHA and t["result_inventory_sha256"]==INV_SHA
    assert t["exact_delta"]==307 and t["new_native_compiled_cases"]==9824 and t["lost_prior_roots"]==t["duplicate_roots"]==0 and set(t["retained_excluded_roots"])==EXCLUDED and not base&EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==202 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6464
    assert summary["verified_union_count"]==31057 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==11 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

from type_layout import unique_defined,exact_pointer,relocation,function_slot
import mystical_state as ms
LOOKUP=0xdeeaec;CAST=0x1776dd0;SI=0x1778ccc;CLASS=0x1776cd0
SOURCE="_ZTI24AvatarRenderObjectLogics"
def inspect(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        assert digest(data)==lift.SHA
        image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
        types=unique_defined(image,"_ZTI");vt=proof.vt;dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
        bodies={};rows={};records={}
        def exact(v,rankrow=None):
            n,={x for x,_ in symbols[v]};assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=4096 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
            raw=image.file_bytes(v,n);assert not image.overlaps_reloc(v,n)
            instructions=list(dis.disasm(raw,v));assert len(instructions)*4==n
            if rankrow:assert raw==proof.exact(rankrow)
            edges=[]
            for x in instructions:
                if x.mnemonic not in ("b","bl"):continue
                t=x.operands[0].imm
                if v<=t<v+n:continue
                rec=mc.STUBS.get(t)
                if rec:assert words(image.file_bytes(t,16))==rec["words"]
                edges.append(dict(offset=x.address-v,target=t,binding=rec))
            bodies[v]=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),words=words(raw),asm=[[x.mnemonic,x.op_str] for x in instructions],edges=edges)
            return raw,instructions
        def type_record(name):
            if name in records:return
            rec=proof.types[name];meta=dict(record=rec)
            vname="_ZTV"+name[4:]
            if vname in vt:
                tv=vt[vname];assert tv["size"]>=16
                meta.update(vtable=tv,header=exact_pointer(image,tv["va"]+8,{name:types[name]}),zero_offset=image.file_bytes(tv["va"],8)==bytes(8))
            abi=rec["vptr"]["symbol"];av=vt[abi]
            meta["abi_vtable"]=av
            meta["abi_dyncast_slot"]=function_slot(image,av["va"]+16+0x38,set(symbols))
            meta["abi_find_public_src_slot"]=function_slot(image,av["va"]+16+0x40,set(symbols))
            records[name]=meta
            for b in rec["bases"]:type_record(b["typeinfo"]["symbol"])
        for v in (LOOKUP,CAST,SI,CLASS):
            raw,_=exact(v,proof.deps.get(v))
            if v in (LOOKUP,CAST,SI):assert v in base
            if v==CAST:assert digest(raw)==ms.CAST_SHA
            if v==SI:assert digest(raw)==ms.SI_SHA
        type_record(SOURCE)
        for group,roots in GROUPS.items():
            g=proof.groups[group];assert {r["va"] for r in g["members"]}==roots
            for r in g["members"]:
                v=r["va"];proof.new(r);raw,ins=exact(v,r)
                particle=len(raw)==80;assert len(raw)==(80 if group.startswith("ad0d") else 76)
                delta=4*int(particle)
                assert [e["offset"] for e in r["edges"]]==[24+delta,52+delta,64+delta]
                bindings=[]
                for e in r["edges"]:
                    rec=e["binding"];assert rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and words(image.file_bytes(e["target"],16))==rec["words"]
                    w,=struct.unpack_from("<I",raw,e["offset"]);assert w&0x7c000000==0x14000000 and v+e["offset"]+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
                    assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                    bindings.append(rec)
                assert [x["target_va"] for x in bindings[:2]]==[LOOKUP,CAST]
                target=bindings[2]["target_va"];exact(target,proof.deps.get(target))
                target_owner=current[target]["name"].split("::")[0];dest="_ZTI"+str(len(target_owner))+target_owner
                assert len(r["candidate_relocated_adrp_ldr_references"])==2
                refs=[]
                for ref,ao,lo,name in zip(r["candidate_relocated_adrp_ldr_references"],(32+delta,36+delta),(40+delta,44+delta),(SOURCE,dest)):
                    aw,lw=struct.unpack_from("<I",raw,ao)[0],struct.unpack_from("<I",raw,lo)[0]
                    assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and aw&31==(lw>>5)&31
                    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                    slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
                    assert (ao,lo,slot,name)==(ref["adrp_offset"],ref["load_offset"],ref["slot"],ref["symbol"])
                    p=exact_pointer(image,slot,{name:types[name]});assert p and p["binding"]!="external_symbol_identity"
                    refs.append(dict(rank=ref,relocation=p))
                type_record(dest)
                owner=r["name"].split("::")[0];rt="_ZTI"+str(len(owner))+owner;type_record(rt)
                table=proof.tables.get(owner);path=proof.path(rt,"_ZTI18AvatarRenderObject")
                slots=[s for s in table["slots"].values() if s["target_va"]==v] if table else []
                rows[v]=dict(root=v,group=group,name=r["name"],particle=particle,bindings=bindings,rtti_refs=refs,owner=owner,owner_rtti=rt,owner_path=path,root_slots=slots,point=table["address_point"] if table else None,dest=dest,dest_path=proof.path(dest,SOURCE))
        assert set(rows)==ROOTS
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,rank_artifact=RANK,coverage_credit=0,roots=sorted(ROOTS),descriptors=rows,types=records,bodies=bodies)
        (out/"renderer-lookup-rtti-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(rows)} exact roots, {len(bodies)} bodies and {len(records)} RTTI records inspected; zero credit")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();inspect(a.inputs,a.out)
