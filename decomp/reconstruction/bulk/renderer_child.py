#!/usr/bin/env python3
"""Exact conditional renderer-child dispatch machine lift.

The concrete DalsPhasers::Punch receiver is proved from the original
constructor pointer assignment, RTTI and primary slot. Constructor and
allocator are never executed. Replay both image biases for every predicate
branch and the ordinary initialized parent loader; compare full registers,
flags, trace, memory writes and reads against generated C++.
"""
import argparse,csv,hashlib,inspect,json,pathlib,struct,sys
from dataclasses import asdict
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"virtual"),str(ROOT/"elf_data")]
import lift_virtual as virt
import lift_calls as calls
import provenance_batch as prov
from elf_image import Image
from type_layout import typeinfo_records,relocation
lift=calls.lift
CATALOG=16512193288
INSPECTION=16514260651
OWNER="DalsPhasersRenderObject::Punch"
TARGET=0x108260c
CTOR=0x1080398
CTOR_GOT=0x1df8400
ROOTS={
    0x1081b08:("DalsPhasersRenderObject::HasDamagedTileEffect(AvatarRenderData*)",11,8),
    0x1081b5c:("DalsPhasersRenderObject::ShouldIgnoreOtherDamagedTileEffect(AvatarRenderData*)",11,8),
    0x108be60:("TransformItemsRenderObject::LoadAvroPunchType()",7,2),
}
PRED_WORDS=[int(x,16) for x in "b4000221 528387c8 38686828 37000208 f81e0ff3 a9017bfd 910043fd f9412c00 b95ccc33 f9400008 f9401d08 d63f0100 a9417bfd 6b00027f 1a9f17e0 f84207f3 d65f03c0 2a1f03e0 d65f03c0 2a1f03e0 d65f03c0".split()]
LOAD_WORDS=[int(x,16) for x in "f81e0ff3 a9017bfd 910043fd aa0003f3 f9412e60 f9400008 f9401d08 d63f0100 b9000a60 a9417bfd f84207f3 d65f03c0".split()]
def derive(image,text,symbols):
    tables,_=virt.primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    t=tables[OWNER];slot=t["slots"][56]
    assert slot["target_va"]==TARGET
    r=relocation(image,slot["slot_va"])
    assert r is not None and image.defined_function(r,set(symbols))[0]==TARGET
    chain=[types["_ZTIN23DalsPhasersRenderObject5PunchE"],types["_ZTI23TransformItemsPunchImpl"]]
    assert chain[0]["kind"]=="single" and len(chain[0]["bases"])==1
    assert chain[0]["bases"][0]["typeinfo"]["symbol"]==chain[1]["symbol"]
    assert chain[1]["kind"]=="class"
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    def body(va,extent):
        assert {s for s,_ in symbols[va]}=={extent} and va+extent<=next_start.get(va,va+extent)
        assert text[3]<=va<va+extent<=text[3]+text[5]
        raw=image.file_bytes(va,extent)
        return list(struct.unpack("<"+"I"*(extent//4),raw))
    ctor=body(CTOR,312)
    assert hashlib.sha256(image.file_bytes(CTOR,312)).hexdigest()=="7bc2f84dc6c3edbbf27ff61a376412c7a8572274cf320755f4c51c6e4b1dc9fa"
    i=(0x108041c-CTOR)//4
    assert ctor[i:i+8]==[0x321d03e0,0x97e39e94,0x90006bc8,0xf9420108,0x91004108,0xf9000008,0xf9412e68,0xf9012e60]
    # ADRP x8 followed by LDR x8,[x8,#0x400] -> exact GOT symbol.
    w=ctor[i+2];imm=lift.sign_value(((w>>5)&0x7ffff)<<2|((w>>29)&3),21)
    assert ((0x1080424&~0xfff)+(imm<<12)+0x400)==CTOR_GOT
    got=relocation(image,CTOR_GOT)
    assert got is not None and got.kind in (257,1025) and got.symbol and got.addend==0
    sym=image.symbols[got.symbol]
    assert sym["name"]==t["vtable_symbol"] and sym["va"]+16==t["address_point"]
    assert sym["section"] not in (0,0xfff1,0xfff2)
    proof=dict(constructor_va=CTOR,constructor_sha256=hashlib.sha256(image.file_bytes(CTOR,312)).hexdigest(),
        sequence_va=0x108041c,sequence_words=[f"{w:08x}" for w in ctor[i:i+8]],
        got_va=CTOR_GOT,got_relocation=asdict(got),vtable_symbol=sym,pointer_offset=0x258)
    available={}
    def row(va,words,ops,targets,**extra):
        return dict(va=va,size=len(words)*4,words=[f"{w:08x}" for w in words],ops=ops,targets=targets,
            aliases=sorted({n for _,n in symbols[va]}),kind="text",depth=int(bool(targets)),
            expanded_instruction_bound=len(words)+2*len(targets),contains_internal_loop=False,contains_fp=False,**extra)
    leaf=body(TARGET,8);assert leaf==[0x52801da0,0xd65f03c0]
    available[TARGET]=row(TARGET,leaf,[lift.decode(w) for w in leaf],[])
    for va,(name,site,count) in ROOTS.items():
        expected=PRED_WORDS if count==8 else LOAD_WORDS
        words=body(va,4*len(expected));assert words==expected
        ops=[("virtual_call",8,0,TARGET,64) if j==site else lift.decode(w) for j,w in enumerate(words)]
        assert all(o is not None for o in ops)
        # Full acyclic CFG including both early returns, exact indirect edge.
        visited=set();pending=[0]
        while pending:
            j=pending.pop()
            if j in visited:continue
            assert 0<=j<len(ops)
            visited.add(j);op=ops[j]
            if op[0]=="return":continue
            if op[0] in lift.BRANCHES:
                nxt=j+op[3];assert nxt>j;pending.append(nxt)
                if op[0]=="branch":continue
            pending.append(j+1)
        assert visited==set(range(len(words)))
        binding={k:v for k,v in t.items() if k!="slots"};binding["slots"]=[slot]
        available[va]=row(va,words,ops,[TARGET],virtual_binding=binding,virtual_sites=1,
            nested_receiver=dict(wrapper_register=0,wrapper_pointer_offset=0x258,fixture_child_register=2,
                expected_concrete_owner=OWNER,rtti_chain=chain,slot_offset=56,target_va=TARGET,
                constructor_proof=proof),bulk_fixture_profile="guarded_renderer_child_exact_receiver")
    return available

def replay():
    source=inspect.getsource(calls.native_case)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    source=source.replace("if seed else 0","if seed&1 else 0")
    replace('    virtual=available[va].get("virtual_binding")',
        '    predicate=va in (0x1081b08,0x1081b5c)\n'
        '    profile=seed//2\n'
        '    assert 0<=seed<(8 if predicate else 2)\n'
        '    active=not predicate or profile<2\n'
        '    initial[0]&=~15;initial[1]&=~15;initial[2]&=~15\n'
        '    assert len(set(initial[:3]))==3\n'
        '    if predicate and profile==3:initial[1]=0\n'
        '    virtual=available[va].get("virtual_binding") if active else None')
    replace('        bindings={initial[0]:bias+virtual["address_point"]}',
        '        bindings={initial[0]+0x258:initial[2],initial[2]:bias+virtual["address_point"]}')
    replace('    for address,value in got.items():\n',
        '    if predicate and profile<3:\n'
        '        got[initial[1]+0x1c38]=(0x81 if profile==2 else 0x80)<<48\n'
        '        if active:got[initial[1]+0x1ccc]=0xed if profile==0 else 0xee\n'
        '    for address,value in got.items():\n')
    replace('else seed_vectors(seed)','else seed_vectors(seed&1)')
    replace('    def access(uc,kind,addr,size,value,_):\n',
        '    def access(uc,kind,addr,size,value,_):\n'
        '        if kind!=UC_MEM_WRITE:all_reads.update(range(addr,addr+size))\n')
    replace('    return (initial,flags,vectors,native,root),None\n',
        '    stack=set(range(initial[32]-32,initial[32]-24))|set(range(initial[32]-16,initial[32])) if active else set()\n'
        '    reads=stack|virtual_bytes\n'
        '    if predicate and profile<3:reads.add(initial[1]+0x1c3e)\n'
        '    if predicate and active:reads.update(range(initial[1]+0x1ccc,initial[1]+0x1cd0))\n'
        '    writes=stack if predicate else stack|set(range(initial[0]+8,initial[0]+12))\n'
        '    assert all_reads==reads,(hex(va),seed,sorted(all_reads^reads))\n'
        '    assert written==writes,(hex(va),seed,sorted(written^writes))\n'
        '    assert actual[0]==(int(profile==0) if predicate else 0xed)\n'
        '    if not predicate:assert int.from_bytes(u.mem_read(initial[0]+8,4),"little")==0xed\n'
        '    assert actual[32]==initial[32] and actual[30]==STOP\n'
        '    native["image_bytes"]=[];native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls));exec(compile(source,"<exact guarded renderer child replay>","exec"),scope)
    return scope["native_case"]

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);available=derive(image,text,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23495
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    report=json.loads((a.inspection/"child-dispatch-evidence.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==CATALOG
    old={r["va"]:r for r in report["roots"]}
    assert old[CTOR]["body_sha256"]==available[0x1081b08]["nested_receiver"]["constructor_proof"]["constructor_sha256"]
    for va,row in available.items():
        assert row["words"]==old[va]["words"]
        assert hashlib.sha256(image.file_bytes(va,row["size"])).hexdigest()==old[va]["body_sha256"]
        if va in ROOTS:
            assert native[va]["name"]==ROOTS[va][0] and native[va]["defined_symbol"]=="1"
            assert not native[va]["machine_lift"] and not native[va]["semantic_model"]
        else:assert native[va]["machine_lift"]
    a.out.mkdir();run=replay();evidence=[];total=0
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va,(_,_,count) in ROOTS.items():
            for seed in range(count):
                diag={};case,reason=run(va,available,seed,diagnostic=diag)
                assert reason is None,(hex(va),seed,reason,diag)
                calls.write_fixture(f,va,seed,case)
                initial,_,_,result,root=case
                evidence.append(dict(va=va,seed=seed,bias=root-va,wrapper=initial[0],avatar=initial[1],child=initial[2],
                    trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"],return_value=result["registers"][0]))
                total+=1
        f.write(f"end {total:x} 0\n")
    closure=prov.write_cpp(a.out,available,list(ROOTS));assert closure==4
    runner=a.out/"call-runner.cpp";cpp=runner.read_text();assert cpp.count("seed>1||")==1
    runner.write_text(cpp.replace("seed>1||","seed>7||"))
    (a.out/"manifest.json").write_text(json.dumps([available[v] for v in ROOTS],indent=2)+"\n")
    (a.out/"renderer-child-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=count) for v,(_,_,count) in ROOTS.items()])+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,considered=3,lifted=3,
        closure_functions=4,native_cases_passed=total,semantic_coverage_credit=0,classification="conditional_guarded_renderer_child")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
