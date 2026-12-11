#!/usr/bin/env python3
"""Concrete existing MysticalBow state lookup, original ABI cast and atomic retain.
The original state's exact public single-base RTTI and exact type-name pointer
identity are proved. No general dynamic_cast, insertion, destruction, allocation,
external thread call, or arbitrary dispatch. All relocation-backed data are
explicit synthetic loaded-image bindings.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
from type_layout import unique_defined,typeinfo_records,exact_pointer,relocation,raw as original_data,function_slot
CASES=32
CATALOG=16537976223
INSPECTION=16540311272
ROOTS={0x1778ccc:("SingleBaseMatchedDestination",0),0x1776dd0:("DynamicCastMysticalState",1),0x117d6bc:("GetExistingMysticalState",2)}
BASE_TI=0x1d47678
STATE_TI=0x1d7a0b0
STATE_VT=0x1d7a088
CONTROL_VT=0x1d7a038
SI_VT=0x1db52b0
BASE_VT=0x1db47a0
BASE_GOT=0x1dfd168
STATE_GOT=0x1dfeb20
PTHREAD_GOT=0x1dfad80
CAST_SHA="9fd217f1c185ea8efad6062a1ab41e1cd166b87de372bb89dbc30affa4052552"
GET_SHA="b735d83602c35cf07942b10575c38e870eced7cf00d4499258d938f7f8eeed8f"
SI_SHA="247f4b6077a2d36a8167c8d773a079761fb77c4a0be37ee2407774e175adc8be"
span,put,get=gs.span,gs.put,gs.get
MASK=gs.MASK
_cache=None
def receiver_proof(image):
    global _cache
    if _cache is not None and _cache[0] is image:return _cache[1]
    text,symbols=mc.IMAGE_SYMBOLS
    types=unique_defined(image,"_ZTI");vtables=unique_defined(image,"_ZTV")
    records={r["symbol"]:r for r in typeinfo_records(image)[0]}
    base_name="_ZTI9AvROState";state_name="_ZTIN23MysticalBowRenderObject5StateE"
    b,d=records[base_name],records[state_name]
    assert b["va"]==BASE_TI and b["kind"]=="class" and d["va"]==STATE_TI and d["kind"]=="single"
    assert d["bases"][0]["typeinfo"]["symbol"]==base_name and len(d["bases"])==1
    assert b["vptr"]["symbol"]=="_ZTVN10__cxxabiv117__class_type_infoE" and d["vptr"]["symbol"]=="_ZTVN10__cxxabiv120__si_class_type_infoE"
    assert vtables[b["vptr"]["symbol"]]["va"]==BASE_VT and vtables[d["vptr"]["symbol"]]["va"]==SI_VT
    table_name="_ZTV"+state_name[4:];control_name="_ZTVSt23_Sp_counted_ptr_inplaceIN23MysticalBowRenderObject5StateESaIS1_ELN9__gnu_cxx12_Lock_policyE2EE"
    assert vtables[table_name]["va"]==STATE_VT and vtables[control_name]["va"]==CONTROL_VT
    assert vtables[table_name]["size"]==32 and original_data(image,STATE_VT,8)==bytes(8)
    header=exact_pointer(image,STATE_VT+8,{state_name:types[state_name]});assert header is not None
    slots=[function_slot(image,STATE_VT+16+i*8,set(symbols)) for i in range(2)]
    assert all(s and s["target_va"] in symbols for s in slots)
    assert [s["target_va"] for s in slots]==[0x1038564,0x117da88]
    slot=function_slot(image,SI_VT+16+0x38,set(symbols));assert slot and slot["target_va"]==0x1778ccc
    assert SI_VT+16+0x40<=SI_VT+vtables[d["vptr"]["symbol"]]["size"]
    got=[]
    for va,choice,name in ((BASE_GOT,types,base_name),(STATE_GOT,types,state_name),(0x1dfd888,vtables,table_name),(0x1dfbca8,vtables,control_name)):
        p=exact_pointer(image,va,{name:choice[name]});assert p is not None
        got.append(p)
    rel=relocation(image,PTHREAD_GOT);assert rel and rel.kind==1025 and rel.addend==0
    sym=image.symbols[rel.symbol];assert sym["name"]=="pthread_create" and sym["section"]==0 and sym["va"]==0
    for va,n,sha in ((0x1776dd0,304,CAST_SHA),(0x117d6bc,856,GET_SHA),(0x1778ccc,344,SI_SHA)):
        assert {s for s,_ in symbols[va]}=={n} and va+n<=mc.NEXT_START[va]
        assert hashlib.sha256(image.file_bytes(va,n)).hexdigest()==sha
    # Original construction path proves in-place State offset 16 and
    # the exact two vtable stores. It is inspected, not executed here.
    ctor1=[0xd00063e8,0xf9465508,0xaa0003f6,0x910042d7,0x0f000420,0x91004108,0x52800b02,0xaa1703e0,0x2a1f03e1,0xfd0006c0,0xf90002c8]
    ctor2=[0x90006408,0xf9444508,0xaa1503e0,0xaa1703e1,0xaa1703e2,0x91004108,0xb90062df,0xa900dbf7,0xf9000ac8]
    for at,words,got_va in ((0x117d79c,ctor1,0x1dfbca8),(0x117d800,ctor2,0x1dfd888)):
        assert list(struct.unpack("<"+"I"*len(words),image.file_bytes(at,4*len(words))))==words
        adr,ldr=words[:2];imm=mc.lift.sign_value(((adr>>5)&0x7ffff)<<2|((adr>>29)&3),21)
        assert (at&-4096)+(imm<<12)+8*((ldr>>10)&0xfff)==got_va
    result=dict(base=b,state=d,state_vtable_header=header,state_slots=slots,si_dispatch=slot,got=got,
        selector=dict(relocation=gs.asdict(rel),symbol=sym,classification="synthetic_nonzero_uninvoked_pthread_create_selector"),
        constructor_words=[ctor1,ctor2],get_sha256=GET_SHA,cast_sha256=CAST_SHA,si_sha256=SI_SHA)
    _cache=(image,result)
    return result
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);meta=receiver_proof(image)
    ctrl=0x700100+seed*0x1000;state=ctrl+16
    out=0x900100;bucket=0xa00100;head=0xb00100;n0=0xc00100;n1=0xd00100
    base=bias+BASE_TI;dst=bias+STATE_TI
    # Pointer identity is exact, not a fabricated type-name comparison.
    destname=bias+meta["state"]["type_name_va"];basename=bias+meta["base"]["type_name_va"]
    regions={};expected={};read=set();write=set()
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,o,n=8):read.update(span(at+o,n))
    def wr(at,o,v,n=8):put(expected[at],o,v,n);write.update(span(at+o,n))
    si_data=struct.pack("<3Q",bias+SI_VT+16,destname,base)
    # State vtable and adjacent typeinfo share one guarded region.
    rel_data=bytearray(image.file_bytes(STATE_VT,STATE_TI+24-STATE_VT))
    put(rel_data,8,dst,8)
    for i,s in enumerate(meta["state_slots"]):put(rel_data,16+i*8,bias+s["target_va"],8)
    rel_data[STATE_TI-STATE_VT:STATE_TI-STATE_VT+24]=si_data
    region(bias+STATE_VT,rel_data);region(base,struct.pack("<2Q",bias+BASE_VT+16,basename))
    region(bias+meta["si_dispatch"]["slot_va"],(bias+0x1778ccc).to_bytes(8,"little"))
    count=[1,2,7,17,127,0x7fff,0x10000,0x7ffffffe][seed%8]
    weak=1+(seed*3)%13
    c=bytearray((i*13+seed*17)&255 for i in range(0x68));put(c,0,bias+CONTROL_VT+16,8);put(c,8,count);put(c,12,weak);put(c,16,bias+STATE_VT+16,8)
    region(ctrl,c)
    original=[0xa55a12340000+seed,0x11223344+seed,0x22334455+seed,0x33445566+seed,0x44556677+seed]
    ob=bytearray(24);put(ob,0,original[0],8)
    for i,v in enumerate(original[1:]):put(ob,8+i*4,v)
    region(out,ob)
    path=[2,6,1,0][seed%4];hint=[0,0xffffffffffffffff,0xfffffffffffffffe,8][seed//4%4] if kind==0 else 0
    buckets=[1,2,4,8][seed//2%4];key=[0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe][seed%8]
    other=(key+buckets)&MASK;which=seed%2
    cb=ctrl if seed//8!=3 else 0
    def hashed(k):return (k if k<0x80000000 else k-(1<<32))%(1<<64)%buckets
    assert hashed(key)==hashed(other)
    virtual={};nested={}
    def cast_reads():
        rd(ctrl,16);rd(bias+STATE_VT,0,16);rd(dst,0);rd(dst,8);rd(bias+meta["si_dispatch"]["slot_va"],0)
    ret=0
    if kind==0:
        rd(dst,8);wr(out,0,state);wr(out,8,path,4)
        if hint!=0xffffffffffffffff:wr(out,16,6 if hint==0 else 1,4)
        args=[dst,hint,path,dst,state,base,state,out]
    elif kind==1:
        cast_reads();virtual={0x1776e44:0x1778ccc};args=[state,base,dst,0];ret=state
    else:
        storage=bytearray(0x30);put(storage,0,bucket,8);put(storage,8,buckets,8)
        slots=bytearray(8*buckets);put(slots,8*hashed(key),head,8)
        region(gs.OBJ,storage);region(bucket,slots);region(head,n0.to_bytes(8,"little"))
        keys=[key,other] if which==0 else [other,key]
        for i,at in enumerate((n0,n1)):
            node=bytearray(32);put(node,0,n1 if i==0 else 0,8);put(node,8,keys[i]);put(node,16,state,8);put(node,24,cb,8);region(at,node)
        selected=n1 if which else n0
        rd(gs.OBJ,0,16);rd(bucket,8*hashed(key));rd(head,0);rd(n0,8,4)
        if which:rd(n0,0);rd(n1,8,4)
        rd(selected,16);rd(selected,24)
        region(bias+BASE_GOT,base.to_bytes(8,"little"));region(bias+STATE_GOT,dst.to_bytes(8,"little"))
        rd(bias+BASE_GOT,0);rd(bias+STATE_GOT,0);cast_reads()
        wr(out,0,state);wr(out,8,cb)
        if cb:
            region(bias+PTHREAD_GOT,(bias+0x25000000).to_bytes(8,"little"));rd(bias+PTHREAD_GOT,0)
            rd(ctrl,8,4);wr(ctrl,8,count+1,4)
        nested={0x1776e44:(0x1776dd0,0x1778ccc,CAST_SHA)}
        args=[gs.OBJ,key,0,0,0,0,0,0,out]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={},virtual_sites=virtual,nested_virtual_sites=nested)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable and tls==(list(range(0x28,0x30)) if kind==2 else []) and fpsr==0
    if kind in (0,1):assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==ret
    actual=bytes(u.mem_read(out,24));strong=get(bytes(u.mem_read(ctrl+8,4)),0);w=get(bytes(u.mem_read(ctrl+12,4)),0)
    if kind==2:result=[0,get(actual,0,8),get(actual,8,8),original[2],original[3],original[4],strong,w]
    else:result=[ret,get(actual,0,8),get(actual,8),get(actual,12),get(actual,16),get(actual,20),strong,w]
    vals=[root,seed,kind,state,path,hint,cb,*original,count,weak,buckets,key,which,other]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,
        metadata=meta,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23630
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"mystical-rtti-dispatch-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==6
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"mystical-state-fixtures.txt").open("w") as f:
        f.write("gt403-mystical-state-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="MysticalStateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact concrete MysticalBow state single public zero-offset base, pointer-identical RTTI names, original dynamic_cast and exact nested ABI dispatch, two existing signed-key bucket nodes, nonzero atomic retain selector, no insertion or destruction")
    (a.out/"mystical-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
