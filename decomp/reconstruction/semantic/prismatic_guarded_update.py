#!/usr/bin/env python3
"""Frontier188v: distinct concrete PrismaticAuraRenderObject2 / AvatarRenderObject receiver contract. Prior GenericAvatarRenderObject rejection remains valid. Exact guard and typed primary Init entry only; no Init execution, GPU or lifetime claim."""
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
GROUP="d1ea86bf6a651284792e26af7a67fce82ba497f148146db5a4b836195f3bc12c"
TARGETS={0xfefed0:0xfefab0,0x10425a8:0x10425a4,0x10f8ed4:0x10f8e10,0x1100c40:0x1100b80}
ROOTS={0xfefed0}
PARENT=16897197998
PARENT_SHA="450690106ba039709fda9ff35d8694dd643b808956a3d20bf6b4c69025afe36f"
PARENT_SUMMARY="1f448a6035860d5eeefc143f52b570514c004457d6c68a47d7d4ab86149e68e5"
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
    assert len(rows)==len(ledger)==201 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6432
    assert summary["verified_union_count"]==31056 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==1 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert g["count"]==len(g["members"])==4 and {r["va"] for r in g["members"]}==set(TARGETS)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={};rejected=[]
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"]
        if v not in ROOTS:continue
        proof.new(r);b=proof.exact(r);t=TARGETS[v]
        assert len(b)==24 and digest(b)==GROUP and not image.overlaps_reloc(v,24) and len(r["aliases"])==1
        assert not r["edges"] and r["indirect_sites"]==[20] and not r["candidate_relocated_adrp_ldr_references"]
        di=list(dis.disasm(b,v));assert [(x.mnemonic,x.op_str) for x in di]==[("ldr","x8, [x0, #0x78]"),("cbz",f"x8, #0x{v+12:x}"),("ret",""),("ldr","x8, [x0]"),("ldr","x1, [x8, #0x10]"),("br","x1")]
        assert di[1].operands[-1].imm==v+12
        owner,method=r["name"].split("::",1);assert method=="Update()" and current[t]["name"]==owner+"::Init()"
        n,={n for n,_ in symbols[t]};assert t in defined and n==int(current[t]["symbol_extent_bytes"]) and n>=4 and n%4==0 and text[3]<=t<t+n<=text[3]+text[5] and t+n<=mc.NEXT_START.get(t,t+n)
        tb=image.file_bytes(t,n);assert len(tb)==n and not image.overlaps_reloc(t,4)
        aliases=sorted(a for _,a in symbols[t])
        names=subprocess.check_output(["c++filt"],input=("\n".join([r["aliases"][0],*aliases])+"\n").encode()).decode().splitlines()
        assert names[0]==r["name"] and current[t]["name"] in names[1:]
        matched=[a for a,name in zip(aliases,names[1:]) if name==current[t]["name"]];assert len(matched)==1
        rt="_ZTI"+str(len(owner))+owner
        assert owner=="PrismaticAuraRenderObject2" and rt=="_ZTI26PrismaticAuraRenderObject2"
        assert not proof.path(rt,"_ZTI25GenericAvatarRenderObject"),"historical exclusion changed"
        path=proof.path(rt,"_ZTI18AvatarRenderObject")
        assert path==[rt,"_ZTI18AvatarRenderObject"]
        assert len(proof.types[rt]["bases"])==1
        assert proof.types[rt]["bases"][0]["typeinfo"]["symbol"]=="_ZTI18AvatarRenderObject"
        table=proof.tables[owner];at=table["vtable_va"];point=table["address_point"]
        assert table["rtti_evidence"]!="null_rtti" and table["vtable_symbol"]=="_ZTV"+str(len(owner))+owner and point==at+16
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rtti=rb.exact_pointer(image,at+8,{rt:types[rt]});assert rtti and rtti["binding"]!="external_symbol_identity"
        ss=[s for s in table["slots"].values() if s["target_va"]==v];assert len(ss)==1
        assert image.defined_function(rb.relocation(image,ss[0]["slot_va"]),set(symbols))[0]==v
        slot=table["slots"][0x10];assert slot["slot_va"]==point+0x10 and slot["target_va"]==t
        actual,kind=image.defined_function(rb.relocation(image,slot["slot_va"]),set(symbols));assert actual==t
        descs[v]=dict(root=v,name=r["name"],body_sha256=digest(b),words=words(b),target=t,target_name=current[t]["name"],target_alias=matched[0],target_size=n,target_sha256=digest(tb),target_first_word=words(tb[:4])[0],owner=owner,rtti_path=path,rtti_binding=rtti,point=point,root_slot=ss[0],dispatch_slot=slot,slot_binding=kind)
    assert set(descs)|{r["va"] for r in rejected}==ROOTS and not set(descs)&{r["va"] for r in rejected} and descs
    return descs,rejected
from guarded_render_update import replay
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs,rejected=derive(data,current,defined,base,rank);assert set(descs)==ROOTS and not rejected;cases=[]
        with (out/"prismatic_guarded_update_fixtures.txt").open("w") as f:
            f.write("gt403-prismatic-guarded-update-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"prismatic_guarded_update_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
