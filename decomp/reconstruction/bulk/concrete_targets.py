#!/usr/bin/env python3
"""Machine reconstruction of exact finite primary dispatch target sets.

Five original MysticTonfa config assignments and a concrete inherited /
overridden event timestamp receiver pair. No allocator, constructor execution
or arbitrary dispatch target. All original code and relocations re-derived
from the authorized ELF. Only these conditional receiver domains are claimed.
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
CATALOG=16515872869
INSPECTION=16517756256
TONFA=0x1118d14
EVENT=0x1499e98
BASE_TS=0x14a4bcc
OVERRIDE_TS=0x14a6fac
PLT=0x9280a0
ROOTS={TONFA:("MysticTonfaRenderObject::LoadAvroPunchType()",10),
       EVENT:("ubiservices::EventInfoBaseProxy::getTimeStamp(ubiservices::EventInfoBase const&)",4)}
CONFIG=0x1117240
CONFIG_SHA="ccc71ef3be9d1b93b76c19b2c23c07359ae3c392c959b82c43ca8009dabb5d68"
TONFA_SITES=(
 (0x1117278,0x1117304,0x1dfcca8),
 (0x1117310,0x111739c,0x1dfb670),
 (0x11173a8,0x1117434,0x1dfe3b8),
 (0x1117440,0x11174cc,0x1e00a38),
 (0x11174fc,0x1117588,0x1df99c0),
)
TONFA_TYPES={
 "_ZTVN10TMNTDonnie8PigPunchE":(0x111c30c,0xd6),
 "_ZTVN7TMNTLeo8DogPunchE":(0x111be8c,0xd5),
 "_ZTVN9TMNTMikey10MousePunchE":(0x111bdac,0xd7),
 "_ZTVN11TMNTRaphael11BadgerPunchE":(0x111b6cc,0xcf),
 "_ZTVN12TMNTSplinter11RabbitPunchE":(0x111c418,0xd4),
}
def derive(image,text,symbols):
    tables,_=virt.primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    by_vtable={t["vtable_symbol"]:t for t in tables.values()}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    def words(va,size):
        assert {s for s,_ in symbols[va]}=={size} and va+size<=next_start.get(va,va+size)
        assert text[3]<=va<va+size<=text[3]+text[5]
        return list(struct.unpack("<"+"I"*(size//4),image.file_bytes(va,size)))
    def chain(t,base):
        if t["rtti_evidence"]=="null_rtti":return None
        name="_ZTI"+t["vtable_symbol"][4:];out=[]
        while name!=base:
            rec=types.get(name)
            if rec is None or rec["kind"]!="single" or len(rec["bases"])!=1 or len(out)>=5:return None
            out.append(rec);name=rec["bases"][0]["typeinfo"]["symbol"]
        return out+[types[base]]
    def binding(t,offset,target,base,**extra):
        s=t["slots"][offset];r=relocation(image,s["slot_va"])
        assert s["target_va"]==target and r is not None and image.defined_function(r,set(symbols))[0]==target
        c=chain(t,base);assert c is not None and len(c)>1
        return dict(**{k:v for k,v in t.items() if k!="slots"},slots=[s],rtti_chain=c,slot_relocation=asdict(r),**extra)
    cfg=words(CONFIG,896)
    assert hashlib.sha256(image.file_bytes(CONFIG,896)).hexdigest()==CONFIG_SHA
    def at(pc,n=1):
        i=(pc-CONFIG)//4;return cfg[i:i+n]
    assert at(0x1117264,5)==[0xd0003809,0x910c8129,0xb8a87928,0x8b090108,0xd61f0100]
    jt=image.immutable(0x1819320,36);assert jt is not None
    entries=[0x1819320+v for v in struct.unpack("<9i",jt)]
    assert set(entries)<={c for c,_,_ in TONFA_SITES}|{0x11175b4}
    assert {c for c,_,_ in TONFA_SITES}<=set(entries)
    tonfa=[]
    for case,pc,got in TONFA_SITES:
        a,b=at(pc,2)
        assert a&0x9f00001f==0x90000009 and b&0xffc003ff==0xf9400129
        imm=lift.sign_value(((a>>5)&0x7ffff)<<2|((a>>29)&3),21)
        assert (pc&~4095)+(imm<<12)+(((b>>10)&0xfff)*8)==got
        mov,bl=at(pc-8,2);assert mov==0x321d03e0 and bl&0xfc000000==0x94000000
        assert pc-4+4*lift.sign_value(bl&0x3ffffff,26)==0x967e70
        nxt=pc+8
        if at(nxt)[0]&0xfc000000==0x14000000:
            nxt+=4*lift.sign_value(at(nxt)[0]&0x3ffffff,26)
        assert at(nxt,5)==[0xaa0003e8,0x91004129,0xf9000109,0xf9412260,0xf9012268]
        r=relocation(image,got)
        assert r is not None and r.kind in (257,1025) and r.symbol and r.addend==0
        sym=image.symbols[r.symbol];t=by_vtable[sym["name"]]
        assert sym["section"] not in (0,0xfff1,0xfff2) and sym["va"]+16==t["address_point"]
        target,ret=TONFA_TYPES[sym["name"]]
        tonfa.append(binding(t,32,target,"_ZTIN23MysticTonfaRenderObject9PunchImplE",
            constant_return=ret,configuration=dict(case_va=case,load_va=pc,got_va=got,
                got_relocation=asdict(r),vtable_symbol_record=sym,assignment_va=nxt,pointer_offset=0x240,
                words=[f"{w:08x}" for w in at(nxt,5)])))
    assert {x["vtable_symbol"] for x in tonfa}==set(TONFA_TYPES)
    event_base="_ZTIN11ubiservices13EventInfoBaseE"
    derived=tables["ubiservices::EventInfoGameSuspendedStart"]
    inherited=sorted((t for t in tables.values() if t["slots"].get(24,{}).get("target_va")==BASE_TS
            and (c:=chain(t,event_base)) is not None and len(c)>1),key=lambda t:t["address_point"])
    assert inherited
    events=[binding(inherited[0],24,BASE_TS,event_base),binding(derived,24,OVERRIDE_TS,event_base)]
    available={}
    def row(va,ws,ops,targets,**extra):
        dep=[available[t] for t in targets]
        return dict(va=va,size=4*len(ws),words=[f"{w:08x}" for w in ws],ops=ops,targets=targets,
            aliases=sorted({n for _,n in symbols[va]}),kind="text",depth=1+max(d["depth"] for d in dep) if dep else 0,
            expanded_instruction_bound=len(ws)+sum(d["expanded_instruction_bound"] for d in dep),
            contains_internal_loop=False,contains_fp=False,**extra)
    for target,ret in TONFA_TYPES.values():
        ws=words(target,8);assert ws==[0x52800000|(ret<<5),0xd65f03c0]
        available[target]=row(target,ws,[lift.decode(w) for w in ws],[])
    ws=words(BASE_TS,24)
    assert ws==[0xd10043ff,0xf90007e0,0xf94007e0,0xf9400800,0x910043ff,0xd65f03c0]
    available[BASE_TS]=row(BASE_TS,ws,[lift.decode(w) for w in ws],[])
    stubs,_=calls.resolved_plt(image.data);p=stubs[PLT]
    assert p["targets"]==[BASE_TS] and p["got_slot"]==0x1db9420
    rels=image.reloc_by_offset.get(p["got_slot"],[]);assert len(rels)==1
    r=rels[0];assert r.kind==1026 and r.addend==0 and image.defined_function(r,set(symbols))[0]==BASE_TS
    p.update(depth=1,expanded_instruction_bound=4+len(ws),contains_internal_loop=False)
    available[PLT]=p
    ws=words(OVERRIDE_TS,44)
    assert ws==[0xa9be7bfd,0x910003fd,0xf9000fa0,0xf9400fa0,0x97d20439,0xaa0003e1,0xf9400fa0,0xf9402800,0xcb000020,0xa8c27bfd,0xd65f03c0]
    result,reason=calls.decode_extent(OVERRIDE_TS,ws);assert reason is None and result[1]=={PLT}
    available[OVERRIDE_TS]=row(OVERRIDE_TS,ws,result[0],[PLT])
    for va,bs,site,reg,ws in (
        (TONFA,tonfa,7,8,[0xf81e0ff3,0xa9017bfd,0x910043fd,0xaa0003f3,0xf9412260,0xf9400008,0xf9401108,0xd63f0100,0xb9000a60,0xa9417bfd,0xf84207f3,0xd65f03c0]),
        (EVENT,events,8,1,[0xa9be7bfd,0x910003fd,0xf9000fa0,0xf9400fa0,0xf9400000,0x91006000,0xf9400001,0xf9400fa0,0xd63f0020,0xd503201f,0xa8c27bfd,0xd65f03c0])):
        assert words(va,48)==ws
        targets=sorted({b["slots"][0]["target_va"] for b in bs})
        assert len(targets)==len(bs)
        ops=[("virtual_call_set",reg,0,0,64,targets) if i==site else lift.decode(w) for i,w in enumerate(ws)]
        assert all(o is not None for o in ops) and not any(o[0] in lift.BRANCHES for o in ops)
        available[va]=row(va,ws,ops,targets,virtual_binding={k:v for k,v in bs[0].items() if k not in ("configuration","constant_return")},
            virtual_sites=1,concrete_bindings=bs,bulk_fixture_profile="concrete_primary_receiver_target_set",
            receiver_proof=dict(pointer_offset=0x240 if va==TONFA else 0,
                config_sha256=CONFIG_SHA if va==TONFA else None,
                table_va=0x1819320 if va==TONFA else None,
                table_bytes=jt.hex() if va==TONFA else None,
                config_entries=entries if va==TONFA else []))
    return available

def replay():
    source=inspect.getsource(calls.native_case)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    source=source.replace("if seed else 0","if seed&1 else 0")
    replace('    virtual=available[va].get("virtual_binding")',
        '    profile=seed//2\n'
        '    initial[0]&=~15;initial[2]&=~15\n'
        '    assert initial[0]!=initial[2]\n'
        '    virtual=available[va]["concrete_bindings"][profile]\n'
        '    selected=virtual["slots"][0]["target_va"]')
    replace('        bindings={initial[0]:bias+virtual["address_point"]}',
        '        bindings={initial[0]+0x240:initial[2],initial[2]:bias+virtual["address_point"]} if va==0x1118d14 else {initial[0]:bias+virtual["address_point"]}')
    replace('    for address,value in got.items():\n',
        '    timestamp=[0,0xffffffffffffffff,17,0x8000000000000000][seed%4]\n'
        '    elapsed=[1,0,19,0xffffffffffffffff][seed%4]\n'
        '    if va==0x1499e98:\n'
        '        got[initial[0]+0x10]=timestamp\n'
        '        if selected==0x14a6fac:got[initial[0]+0x50]=elapsed\n'
        '    for address,value in got.items():\n')
    replace('else seed_vectors(seed)','else seed_vectors(seed&1)')
    replace('    def access(uc,kind,addr,size,value,_):\n',
        '    def access(uc,kind,addr,size,value,_):\n'
        '        if kind!=UC_MEM_WRITE:all_reads.update(range(addr,addr+size))\n')
    replace('        if kind in ("virtual_call","virtual_tail","indirect_call","indirect_tail"):\n',
        '        if kind=="virtual_call_set":\n'
        '            actual=uc.reg_read(ids[op[1]])\n'
        '            if actual-bias not in op[5] or actual!=bias+selected:\n'
        '                block("unexpected_concrete_target",pc=addr,actual=actual,selected=selected);uc.emu_stop();return\n'
        '            links.append(addr+4);expected={actual};return\n'
        '        if kind in ("virtual_call","virtual_tail","indirect_call","indirect_tail"):\n')
    replace('    return (initial,flags,vectors,native,root),None\n',
        '    sp=initial[32]\n'
        '    if va==0x1118d14:\n'
        '        stack=set(range(sp-32,sp-24))|set(range(sp-16,sp))\n'
        '        reads=stack|virtual_bytes;writes=stack|set(range(initial[0]+8,initial[0]+12))\n'
        '        want=virtual["constant_return"]\n'
        '        assert int.from_bytes(u.mem_read(initial[0]+8,4),"little")==want\n'
        '    else:\n'
        '        stack=set(range(sp-32,sp-16))|set(range(sp-8,sp))\n'
        '        if selected==0x14a6fac:\n'
        '            stack|=set(range(sp-64,sp-48))|set(range(sp-40,sp-32))|set(range(sp-72,sp-64))\n'
        '            extra_reads=set(range(initial[0]+0x50,initial[0]+0x58))|set(range(bias+0x1db9420,bias+0x1db9428))\n'
        '            want=(timestamp-elapsed)&MASK\n'
        '        else:\n'
        '            stack|=set(range(sp-40,sp-32));extra_reads=set();want=timestamp\n'
        '        reads=stack|virtual_bytes|set(range(initial[0]+0x10,initial[0]+0x18))|extra_reads;writes=stack\n'
        '    assert all_reads==reads,(hex(va),seed,sorted(all_reads^reads))\n'
        '    assert written==writes,(hex(va),seed,sorted(written^writes))\n'
        '    assert actual[0]==want and actual[32]==sp and actual[30]==STOP\n'
        '    native["image_bytes"]=[];native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls));exec(compile(source,"<exact concrete receiver replay>","exec"),scope)
    return scope["native_case"]

def write_cpp(out,available):
    source=inspect.getsource(calls.emit)
    old='        elif kind in ("call","tail","plt_jump","virtual_call","virtual_tail","indirect_call","indirect_tail"):'
    assert source.count(old)==1
    source=source.replace(old,'''        elif kind=="virtual_call_set":
            yield f"    r.x[30]=base+{(i+1)*4}ULL;"
            for j,t in enumerate(extra[0]):
                lead="if" if j==0 else "else if"
                yield f"    {lead}(r.x[{rd}]==base+{(t-va)&MASK}ULL) {{"
                yield f"        r.code_base=base+{(t-va)&MASK}ULL; fn_{t:08x}(r,m);"
                yield "    }"
            yield '    else throw std::runtime_error("unproved concrete receiver target");'
            yield "    r.code_base=base;"
'''+old)
    scope=dict(vars(calls));exec(compile(source,"<exact concrete receiver emitter>","exec"),scope)
    prior=calls.emit
    try:
        calls.emit=scope["emit"];count=prov.write_cpp(out,available,list(ROOTS))
    finally:calls.emit=prior
    runner=out/"call-runner.cpp";cpp=runner.read_text();assert cpp.count("seed>1||")==1
    runner.write_text(cpp.replace("seed>1||","seed>9||"))
    return count

def evidence_case(run,va,available,seed):
    diag={};case,reason=run(va,available,seed,diagnostic=diag)
    assert reason is None,(hex(va),seed,reason,diag)
    initial,_,_,result,root=case
    b=available[va]["concrete_bindings"][seed//2]
    e=dict(va=va,seed=seed,bias=root-va,receiver=b["owner"],target=b["slots"][0]["target_va"],
        trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"],return_value=result["registers"][0])
    return case,e
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);available=derive(image,text,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23498
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    report=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==CATALOG and len(report["roots"])==64
    old={r["va"]:r for r in report["roots"]+report["first_level_local_dependencies"]}
    assert old[CONFIG]["body_sha256"]==CONFIG_SHA
    for va,row in available.items():
        if row["kind"]=="plt":
            assert old[OVERRIDE_TS]["edges"][0]["binding"]["words"]==row["words"];continue
        assert row["words"]==old[va]["words"] and hashlib.sha256(image.file_bytes(va,row["size"])).hexdigest()==old[va]["body_sha256"]
        if va in ROOTS:
            assert native[va]["name"]==ROOTS[va][0] and native[va]["defined_symbol"]=="1"
            assert not native[va]["machine_lift"] and not native[va]["semantic_model"]
        else:assert native[va]["machine_lift"]
    a.out.mkdir();run=replay();ev=[];total=0
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va,(_,n) in ROOTS.items():
            for seed in range(n):
                case,e=evidence_case(run,va,available,seed);calls.write_fixture(f,va,seed,case);ev.append(e);total+=1
        f.write(f"end {total:x} 0\n")
    closure=write_cpp(a.out,available);assert closure==10
    (a.out/"manifest.json").write_text(json.dumps([available[v] for v in ROOTS],indent=2)+"\n")
    (a.out/"concrete-target-evidence.json").write_text(json.dumps(ev,indent=2)+"\n")
    (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=n) for v,(_,n) in ROOTS.items()])+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,considered=2,lifted=2,
        closure_functions=closure,native_cases_passed=total,semantic_coverage_credit=0,classification="conditional_concrete_primary_target_set")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
