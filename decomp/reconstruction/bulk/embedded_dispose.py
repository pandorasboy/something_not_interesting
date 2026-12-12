#!/usr/bin/env python3
"""Exact bounded in-place shared-pointer disposal tail dispatch.

The receiver is an explicitly initialized synthetic embedded object of the
exact template pointee type, not a recovered allocation or lifetime model.
Only original straight-line adjust/load/slot/tail instructions and a closed,
register-only returning destructor body are admitted. No deallocation,
terminal control-block release, constructor execution or other subclass
dispatch is claimed.
"""
import argparse,collections,csv,hashlib,inspect,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"virtual"),str(ROOT/"elf_data")]
import lift_virtual as virt
import lift_calls as calls
import provenance_batch as prov
from elf_image import Image
from type_layout import relocation,typeinfo_records
lift=calls.lift
CATALOG=16561875958
PREFIX="std::_Sp_counted_ptr_inplace<"
SUFFIX="::_M_dispose()"

def embedded_owner(name):
    if not name.startswith(PREFIX) or not name.endswith(SUFFIX):return None
    depth=0
    for i,c in enumerate(name[len(PREFIX):],len(PREFIX)):
        if c=="<":depth+=1
        elif c==">":
            if not depth:return None
            depth-=1
        elif c=="," and depth==0:return name[len(PREFIX):i].strip()
    return None

def pattern(ws):
    """Prove the actual x0 adjustment, embedded vptr and slot load."""
    if len(ws) not in (3,4) or ws[-1]&0xfffffc1f!=0xd61f0000:return None
    reg=(ws[-1]>>5)&31
    if reg in (0,30,31):return None
    ops=[lift.decode(w) for w in ws[:-1]]
    if any(o is None for o in ops):return None
    # The first exact run found 189 bodies with an intermediate x8
    # vptr and final x1 target: f8410c08 f9400101 d61f0020.
    # Prove both register identities, not an assumption that they alias.
    if len(ws)==3:
        a=ops[0];vptr=a[1]
        if vptr in (0,30,31) or tuple(a)!=("writeback",vptr,0,16,64,"load",True):return None
    else:
        if tuple(ops[0])!=("add",0,0,16,64):return None
        vptr=ops[1][1]
        if vptr in (0,30,31) or tuple(ops[1])!=("load",vptr,0,0,64):return None
    slot=ops[-1]
    if tuple(slot)!=("load",reg,vptr,0,64):return None
    return reg,ops

def derive(image,text,symbols,native):
    tables,stats=virt.primary_tables(image,set(symbols))
    types={r['symbol']:r for r in typeinfo_records(image)[0]}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    available={};candidates={};rejected=[]
    def body(va,limit):
        sizes={s for s,_ in symbols.get(va,[])}
        if len(sizes)!=1:return None
        size=next(iter(sizes))
        if not (4<=size<=limit and size%4==0 and va%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)):return None
        return list(struct.unpack("<"+"I"*(size//4),image.file_bytes(va,size)))
    def row(va,ws,ops,targets,**fields):
        return dict(va=va,size=4*len(ws),words=[f"{w:08x}" for w in ws],ops=ops,targets=targets,
            aliases=sorted({n for _,n in symbols[va]}),kind="text",depth=int(bool(targets)),
            expanded_instruction_bound=len(ws)+sum(available[t]["expanded_instruction_bound"] for t in targets),
            contains_internal_loop=False,contains_fp=False,**fields)
    for va,r in sorted(native.items()):
        name=r["name"];owner=embedded_owner(name)
        if owner is None or r["defined_symbol"]!="1" or r["machine_lift"] or r["semantic_model"]:continue
        def deny(reason,**extra):rejected.append(dict(va=va,name=name,reason=reason,**extra))
        ws=body(va,16)
        if ws is None:deny("no_exact_short_extent");continue
        match=pattern(ws)
        if match is None:deny("not_exact_embedded_primary_tail",words=[f"{w:08x}" for w in ws]);continue
        reg,ops=match
        control=tables.get(name[:-len(SUFFIX)]);t=tables.get(owner)
        if control is None or t is None or not any(s["target_va"]==va for s in control["slots"].values()):
            deny("unproved_template_control_or_pointee_primary",owner=owner);continue
        slot=t["slots"].get(0)
        if not slot or t["rtti_evidence"]=="null_rtti":deny("unproved_pointee_destructor_slot",owner=owner);continue
        target=slot["target_va"];rel=relocation(image,slot["slot_va"])
        if rel is None or image.defined_function(rel,set(symbols))[0]!=target:
            deny("unproved_slot_relocation",target=target);continue
        leaf=body(target,64)
        if leaf is None:deny("no_exact_target_extent",target=target);continue
        leafops=[lift.decode(w) for w in leaf]
        # Restrict target to actual register-only instructions and final RET.
        # A destructor with any memory, branch, import, or nested call remains
        # a diagnostic, not a manufactured no-op.
        pure={"nop","move","const","keep","add","sub","regop","logic","return"}
        if leaf[-1]!=0xd65f03c0 or any(o is None or o[0] not in pure for o in leafops) or any(o[0]=="return" for o in leafops[:-1]):
            deny("target_not_register_only_return",target=target,words=[f"{w:08x}" for w in leaf]);continue
        # No stack or callee-saved mutations, even temporarily, in this
        # restricted first batch. The original callee's identity is retained.
        if any(o[0]!="return" and o[0]!="nop" and o[1] not in range(19) for o in leafops):
            deny("target_register_domain",target=target);continue
        target_names=[n for _,n in symbols[target]]
        demangled=virt.demangle(target_names)
        short=owner.split("::")[-1].split("<")[0]
        chain=[];target_owner=owner
        if not any(n.startswith(owner+"::~"+short+"(") for n in demangled.values()):
            # 144 original slots resolve to the same inherited AvROState
            # destructor. Prove the single-inheritance RTTI chain and the
            # identical base primary destructor slot before admitting them.
            base=tables.get("AvROState")
            # Some abstract bases have no independently emitted primary table.
            # The concrete slot is already verified. Require the original
            # destructor symbol, exact RET, and relocation-backed base RTTI,
            # regardless of whether a separate base table was emitted.
            if target!=0x1038564 or not any(n.startswith("AvROState::~AvROState(") for n in demangled.values()):
                deny("wrong_inherited_destructor_symbol",target=target,aliases=list(demangled.values()));continue
            base_name="_ZTI9AvROState"
            if base_name not in types:
                deny("missing_exact_base_RTTI",target=target,base_table=bool(base));continue
            if base is not None:
                base_slot=base["slots"].get(0)
                if base_slot is None or base_slot["target_va"]!=target or base["rtti_evidence"]=="null_rtti":
                    deny("conflicting_base_primary_destructor",target=target,base_slot=base_slot);continue
            name="_ZTI"+t["vtable_symbol"][4:]
            while name!=base_name and len(chain)<8:
                rec=types.get(name)
                if rec is None or rec["kind"]!="single" or len(rec["bases"])!=1:break
                chain.append(rec);name=rec["bases"][0]["typeinfo"]["symbol"]
            if name!=base_name:
                deny("unproved_single_inheritance_to_AvROState",target=target,stopped_at=name,chain=[r["symbol"] for r in chain]);continue
            chain.append(types[base_name])
            target_owner="AvROState"
            assert leaf==[0xd65f03c0]

        if target in candidates or va in available:deny("overlapping_candidate_dependency",target=target);continue
        available[target]=row(target,leaf,leafops,[])
        vb={k:v for k,v in t.items() if k!="slots"};vb["slots"]=[slot]
        available[va]=row(va,ws,ops+[("virtual_tail",reg,0,target,64)],[target],
            virtual_binding=vb,virtual_sites=1,bulk_fixture_profile="conditional_embedded_primary_dispose_register_only",
            embedded_receiver=dict(offset=16,owner=owner,control_owner=control["owner"],
              control_vtable=control["vtable_symbol"],control_address_point=control["address_point"],
              control_slots=[s for s in control["slots"].values() if s["target_va"]==va],
              target_va=target,slot_offset=0,target_owner=target_owner,rtti_chain=chain,base_table_available=bool(tables.get(target_owner))))
        candidates[va]=available[va]
    return available,candidates,rejected,stats

def replay():
    source=inspect.getsource(calls.native_case)
    def rep(a,b):
        nonlocal source
        assert source.count(a)==1,a
        source=source.replace(a,b)
    rep('    virtual_bytes=set()','    initial[0]&=~15\n    virtual_bytes=set()')
    rep('        bindings={initial[0]:bias+virtual["address_point"]}','        bindings={initial[0]+16:bias+virtual["address_point"]}')
    rep('    def access(uc,kind,addr,size,value,_):\n','    def access(uc,kind,addr,size,value,_):\n'
        '        span=set(range(addr,addr+size))\n'
        '        if kind==UC_MEM_WRITE or not span<=virtual_bytes:\n'
        '            block("outside_exact_embedded_receiver_read",pc=uc.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind);uc.emu_stop();return\n'
        '        all_reads.update(span)\n')
    rep('    return (initial,flags,vectors,native,root),None\n',
        '    assert all_reads==virtual_bytes and not written\n'
        '    assert actual[0]==initial[0]+16 and actual[19:31]==initial[19:31] and actual[32]==initial[32]\n'
        '    native["image_bytes"]=[];native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls));exec(compile(source,"<embedded disposal replay>","exec"),scope)
    return scope["native_case"]

def run_cases(available,candidates):
    run=replay();accepted=[];failed=[];evidence=[];fixtures=[]
    for va,row in sorted(candidates.items()):
        pair=[]
        for seed in (0,1):
            diag={};case,reason=run(va,available,seed,diagnostic=diag)
            if reason:
                failed.append(dict(va=va,reason=reason,seed=seed,diagnostic=diag));break
            initial,_,_,result,root=case
            pair.append((seed,case,dict(va=va,seed=seed,bias=root-va,receiver=initial[0]+16,
                trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"])))
        if len(pair)==2:
            accepted.append(va)
            for seed,case,e in pair:fixtures.append((va,seed,case));evidence.append(e)
    return accepted,failed,evidence,fixtures

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23686
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    available,candidates,rejected,stats=derive(image,text,symbols,native)
    a.out.mkdir()
    accepted,failed,evidence,fixtures=run_cases(available,candidates)
    (a.out/"structural-rejections.json").write_text(json.dumps(rejected,indent=2)+"\n")
    (a.out/"native-rejections.json").write_text(json.dumps(failed,indent=2)+"\n")
    assert len(accepted)+len(failed)==len(candidates)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,table_report=stats,
        considered=len(candidates)+len(rejected),structurally_eligible=len(candidates),lifted=len(accepted),
        structural_rejections=dict(collections.Counter(r["reason"] for r in rejected)),
        native_rejections=len(failed),native_cases_passed=len(fixtures),semantic_coverage_credit=0,
        classification="conditional_embedded_primary_dispose_register_only")
    if accepted:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va,seed,case in fixtures:calls.write_fixture(f,va,seed,case)
            f.write(f"end {len(fixtures):x} 0\n")
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"embedded-dispose-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
