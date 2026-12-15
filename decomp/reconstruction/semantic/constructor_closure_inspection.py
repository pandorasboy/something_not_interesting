#!/usr/bin/env python3
"""Frontier188ac constructor dependency and exact primary RTTI inspection. No native replay or coverage credit. Inspect original Background constructor and direct dependencies; do not assume normal-return or allocation semantics."""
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
GROUP="737c11e5d2e160703b50ea37308cb99730292311272afc780ce9e6e16da7b13b"
ROOTS={0xac3d6c,0xac6050,0xb2aa8c,0xe62658,0xe63f94,0xe644b8,0xe654b8,0xe74f70,0xfeb4c4,0xfeee40,0x103a608,0x10b5bcc,0x10b8d18,0x10c157c,0x1133278,0x1133cd8,0x113b638,0x121a9fc,0x121b1f0}
PARENT=16906521459
PARENT_SHA="344363d419d75e6423d68f4b6725c3eefd2415bd3f9071ea5e2825f7c24898aa"
PARENT_SUMMARY="744f0837cf438de7bfa47b2fa43c6999b8a748491960f420d99d9ff4ebb4608c"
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
    assert len(rows)==len(ledger)==252 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8064
    assert summary["verified_union_count"]==31107 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==19 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



BG=0xe4a8f8;CUSTOM=0xe5eb34
def inspect(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        assert digest(data)==lift.SHA
        image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
        types=rb.unique_defined(image,"_ZTI");bodies={};descs={};unresolved={}
        def exact(v,rankrow=None):
            if v in bodies:return bodies[v]
            sizes={n for n,_ in symbols[v]};assert len(sizes)==1
            n,=sizes
            assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=4096 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
            raw=image.file_bytes(v,n);assert not image.overlaps_reloc(v,n)
            instructions=list(dis.disasm(raw,v));assert len(instructions)*4==n
            if rankrow:assert raw==proof.exact(rankrow)
            edges=[];indirect=[];references=[]
            for x in instructions:
                if x.mnemonic in ("blr","br"):indirect.append(dict(offset=x.address-v,instruction=x.mnemonic,operands=x.op_str))
                if x.mnemonic in ("adrp","adr","ldr","ldrsw") and any(o.type==2 for o in x.operands):
                    references.append(dict(offset=x.address-v,instruction=x.mnemonic,operands=x.op_str))
                if x.mnemonic not in ("b","bl"):continue
                t=x.operands[0].imm
                if v<=t<v+n:continue
                rec=mc.STUBS.get(t)
                if rec:
                    assert words(image.file_bytes(t,16))==rec["words"]
                    if rec["kind"]=="defined_plt":assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                edges.append(dict(offset=x.address-v,kind="call" if x.mnemonic=="bl" else "tail",target=t,binding=rec,defined_target=t in defined))
            if rankrow:
                assert [(e["offset"],e["target"],e["binding"]) for e in edges]==[(e["offset"],e["target"],e["binding"]) for e in rankrow["edges"]]
            bodies[v]=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),asm=[[x.mnemonic,x.op_str] for x in instructions],edges=edges,indirect=indirect,pc_references=references,prior_modeled=v in base or v in ledger)
            return bodies[v]
        def vtable(v,r,raw,ao=20,lo=24):
            owner=r["name"].split("::")[0];ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==lo]
            aw,lw=struct.unpack_from("<I",raw,ao)[0],struct.unpack_from("<I",raw,lo)[0]
            assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and aw&31==(lw>>5)&31
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
            assert slot==ref["slot"]
            name=ref["symbol"];ti="_ZTI"+name[4:]
            p=rb.exact_pointer(image,slot,proof.vt)
            assert p and p["symbol"]==name and p["binding"]!="external_symbol_identity"
            vt=proof.vt[name];assert vt["va"]==ref["symbol_va"]
            assert image.file_bytes(vt["va"],8)==bytes(8) and not image.overlaps_reloc(vt["va"],8)
            header=rb.exact_pointer(image,vt["va"]+8,{ti:types[ti]})
            assert header and header["symbol"]==ti and ti in proof.types
            table=proof.tables.get(owner);assert table and table["vtable_symbol"]==name and table["address_point"]==vt["va"]+16
            return dict(owner=owner,got=slot,relocation=p,table=vt,header=header,point=vt["va"]+16,rtti=ti,type_record=proof.types[ti])
        g=proof.groups[GROUP];assert {r["va"] for r in g["members"]}==ROOTS and g["size"]==48
        parents=set()
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);raw=proof.exact(r);b=exact(v,r)
            assert len(raw)==48 and not b["indirect"] and len(r["edges"])==1
            rec=proof.binding(r,raw,16);assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            t=rec["target_va"];parents.add(t);parent=exact(t,proof.deps[t])
            vd=vtable(v,r,raw)
            owner=parent["name"].split("::")[0];ti="_ZTI"+str(len(owner))+owner
            path=proof.path(vd["rtti"],ti)
            descs[v]=dict(root=v,name=r["name"],binding=rec,vtable=vd,parent=t,parent_name=parent["name"],parent_rtti=ti,path=path,zero_offset_unique=path is not None)
        assert len(descs)==19 and CUSTOM in parents
        assert sum(d["parent"]==CUSTOM for d in descs.values())==13
        custom=proof.deps[CUSTOM];custom_vt=vtable(CUSTOM,custom,proof.exact(custom))
        assert custom_vt["rtti"]=="_ZTI23Background_Customizable"
        bgpath=proof.path(custom_vt["rtti"],"_ZTI10Background")
        assert bgpath is not None
        assert bodies[CUSTOM]["edges"][0]["binding"]["target_va"]==BG
        bg=exact(BG);assert bg["size"]==1060
        # First-level concrete dependencies of the shared parent constructors.
        # Large bodies and unresolved non-symbol local branches are recorded,
        # never guessed or substituted. No invocation or coverage credit.
        dependencies=set()
        for v in sorted(parents|{BG}):
            for e in bodies[v]["edges"]:
                rec=e["binding"]
                if rec and rec["kind"]=="defined_plt":dependencies.add(rec["target_va"])
                elif not rec and e["target"] in defined:dependencies.add(e["target"])
                elif not rec:unresolved[f"{v:x}:{e['offset']}"]=dict(kind="unbound_external_direct",target=e["target"])
        for t in sorted(dependencies):
            if t in bodies:continue
            if t not in symbols or len({n for n,_ in symbols[t]})!=1 or not 4<=int(current[t]["symbol_extent_bytes"])<=4096:
                unresolved[f"{t:x}"]=dict(kind="extent_not_in_bounded_inspection",name=current[t]["name"],size=current[t]["symbol_extent_bytes"]);continue
            exact(t,proof.deps.get(t) if int(current[t]["symbol_extent_bytes"])<=1024 else None)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,rank_artifact=RANK,coverage_credit=0,roots=sorted(ROOTS),descriptors=descs,parents=sorted(parents),custom_vtable=custom_vt,custom_background_path=bgpath,background=BG,bodies=bodies,unresolved=unresolved)
        (out/"constructor-closure-inspection.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots, {len(parents)} immediate base constructors, {len(bodies)} exact bodies; zero credit")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();inspect(a.inputs,a.out)
