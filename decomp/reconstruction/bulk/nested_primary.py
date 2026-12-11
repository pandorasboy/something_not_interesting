#!/usr/bin/env python3
"""Exact nested receiver machine lift for three typed JSON accessors.

The wrapper's first word is an initialized synthetic pointer to an object
with the specified concrete primary vtable. Verify the complete RTTI chain,
exact relocation and exact target body. No arbitrary dynamic dispatch,
ownership, allocation or general JSON ABI equivalence is asserted.
"""
import argparse,csv,hashlib,inspect,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"virtual"),str(ROOT/"elf_data")]
import lift_virtual as virt
import lift_calls as calls
import provenance_batch as prov
from elf_image import Image
from type_layout import typeinfo_records,relocation
lift=calls.lift
CATALOG=16505345628
INSPECTION=16507581458
ROOTS={
 0xf13e98:("json11::Json::string_value() const","json11::JsonString",56,0xf1a5c4),
 0xf13eb8:("json11::Json::array_items() const","json11::JsonArray",64,0xf17b68),
 0xf13ed8:("json11::Json::object_items() const","json11::JsonObject",80,0xf17e58),
}
def derive(image,text,symbols):
    tables,_=virt.primary_tables(image,set(symbols))
    typeinfo,_=typeinfo_records(image);types={r["symbol"]:r for r in typeinfo}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    available={}
    def body(va,extent):
        assert {s for s,_ in symbols[va]}=={extent} and va+extent<=next_start.get(va,va+extent)
        assert text[3]<=va<va+extent<=text[3]+text[5]
        raw=image.file_bytes(va,extent)
        return list(struct.unpack("<"+"I"*(extent//4),raw))
    def row(va,words,ops,targets,**extra):
        return dict(va=va,size=4*len(words),words=[f"{w:08x}" for w in words],ops=ops,targets=targets,
            aliases=sorted({n for _,n in symbols[va]}),kind="text",depth=int(bool(targets)),
            expanded_instruction_bound=len(words)+2*len(targets),contains_internal_loop=False,contains_fp=False,**extra)
    for va,(name,owner,offset,target) in ROOTS.items():
        table=tables[owner];s=table["slots"][offset]
        assert s["target_va"]==target
        r=relocation(image,s["slot_va"]);assert r is not None and image.defined_function(r,set(symbols))[0]==target
        # Single, nonvirtual public-base RTTI chain to JsonValue.
        t="_ZTI"+table["vtable_symbol"][4:];chain=[]
        while t!="_ZTIN6json119JsonValueE":
            assert len(chain)<4
            rec=types[t];assert rec["kind"]=="single" and len(rec["bases"])==1
            chain.append(rec);t=rec["bases"][0]["typeinfo"]["symbol"]
        chain.append(types[t])
        words=body(va,32)
        assert words==[0xa9bf7bfd,0x910003fd,0xf9400000,0xf9400008,
                        0xf9400108|((offset//8)<<10),0xd63f0100,0xa8c17bfd,0xd65f03c0]
        leaf=body(target,8);assert leaf==[0x91002000,0xd65f03c0]
        ops=[("virtual_call",8,0,target,64) if i==5 else lift.decode(w) for i,w in enumerate(words)]
        assert all(o is not None for o in ops)
        assert ops[2]==("load",0,0,0,64) and ops[3]==("load",8,0,0,64) and ops[4]==("load",8,8,offset,64)
        available[target]=row(target,leaf,[lift.decode(w) for w in leaf],[])
        binding={k:v for k,v in table.items() if k!="slots"};binding["slots"]=[s]
        available[va]=row(va,words,ops,[target],virtual_binding=binding,virtual_sites=1,
            nested_receiver=dict(wrapper_register=0,wrapper_pointer_offset=0,fixture_child_register=1,
                expected_concrete_owner=owner,rtti_chain=chain,slot_offset=offset,target_va=target))
    return available
def replay():
    source=inspect.getsource(calls.native_case)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace('        bindings={initial[0]:bias+virtual["address_point"]}',
        '        assert available[va]["nested_receiver"]["wrapper_pointer_offset"]==0\n'
        '        initial[0]&=~15;initial[1]&=~15\n'
        '        assert initial[0]!=initial[1]\n'
        '        bindings={initial[0]:initial[1],initial[1]:bias+virtual["address_point"]}')
    replace('    def access(uc,kind,addr,size,value,_):\n',
        '    def access(uc,kind,addr,size,value,_):\n'
        '        if kind!=UC_MEM_WRITE:all_reads.update(range(addr,addr+size))\n')
    replace('    return (initial,flags,vectors,native,root),None\n',
        '    assert all_reads==virtual_bytes|set(range(initial[32]-16,initial[32]))\n'
        '    assert written==set(range(initial[32]-16,initial[32]))\n'
        '    assert actual[0]==initial[1]+8 and actual[32]==initial[32] and actual[30]==STOP\n'
        '    native["image_bytes"]=[];native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls));exec(compile(source,"<exact nested receiver replay>","exec"),scope)
    return scope["native_case"]
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data)
    available=derive(image,text,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23448
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    report=json.loads((a.inspection/"indirect-call-evidence.json").read_text())
    assert report["elf_sha256"]==lift.SHA and len(report["roots"])==205
    old={r["va"]:r for r in report["roots"]+report["closed_typed_target_bodies"]}
    for va,row in available.items():
        assert row["words"]==old[va]["words"]
        assert hashlib.sha256(image.file_bytes(va,row["size"])).hexdigest()==old[va]["body_sha256"]
        if va in ROOTS:
            assert native[va]["name"]==ROOTS[va][0] and native[va]["defined_symbol"]=="1"
            assert not native[va]["machine_lift"] and not native[va]["semantic_model"]
        else:assert native[va]["machine_lift"]
    a.out.mkdir();run=replay();evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in ROOTS:
            for seed in (0,1):
                diag={};case,reason=run(va,available,seed,diagnostic=diag)
                assert reason is None,(hex(va),seed,reason,diag)
                calls.write_fixture(f,va,seed,case)
                initial,_,_,result,root=case
                evidence.append(dict(va=va,seed=seed,bias=root-va,wrapper=initial[0],child=initial[1],
                    trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"],return_value=result["registers"][0]))
        f.write("end 6 0\n")
    closure=prov.write_cpp(a.out,available,list(ROOTS))
    assert closure==6
    (a.out/"manifest.json").write_text(json.dumps([available[v] for v in ROOTS],indent=2)+"\n")
    (a.out/"nested-primary-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in ROOTS])+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,considered=3,lifted=3,
        closure_functions=6,native_cases_passed=6,semantic_coverage_credit=0,classification="conditional_nested_primary_vtable")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
