#!/usr/bin/env python3
"""Original ParticleV2 constructor with exact base/derived vptrs, original
array new wrapper, synthetic successful malloc and exact zero-fill contracts.
All caller instructions execute; allocator/libc internals not executed.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_v2_state as pv
import particle_destruction as pd
from type_layout import unique_defined,exact_pointer,raw as original_data
CASES=32
CATALOG=16557502297
INSPECTION=16552270995
ROOTS={0xfbaf70:("ConstructV2FreshArray",0)}
BASE_GOT=0x1dfb008
DERIVED_GOT=pd.GOT
span,put,get=gs.span,gs.put,gs.get
def vtable_proof(image):
    vt=unique_defined(image,"_ZTV");ti=unique_defined(image,"_ZTI")
    name="_ZTV8Particle";va=vt[name]["va"];n="_ZTI8Particle"
    ptr=exact_pointer(image,BASE_GOT,{name:vt[name]});header=exact_pointer(image,va+8,{n:ti[n]})
    assert ptr is not None and header is not None and original_data(image,va,8)==bytes(8)
    return dict(base=dict(binding=ptr,header=header,va=va),derived=pd.vtable_proof(image))
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);meta=vtable_proof(image)
    fresh=0x700100+seed*0x1000
    a=bytearray((i*13+seed*17)&255 for i in range(0x280))
    b=bytes((i*19+seed*7)&255 for i in range(128))
    cv=image.immutable(0x180e018,8);assert cv is not None
    constant=int.from_bytes(cv,"little")
    regions={gs.OBJ:bytes(a),fresh:b,bias+BASE_GOT:struct.pack("<Q",bias+meta["base"]["va"]),bias+DERIVED_GOT:struct.pack("<Q",bias+meta["derived"]["va"])}
    expected={at:bytearray(blob) for at,blob in regions.items()};rd=span(bias+BASE_GOT,8)|span(bias+DERIVED_GOT,8);wr=set()
    def w(o,v,n):put(expected[gs.OBJ],o,v,n);wr.update(span(gs.OBJ+o,n))
    w(8,0,4);w(0x58,0,16);w(0,bias+meta["base"]["va"]+16,8);vptr=bias+meta["derived"]["va"]+16;w(0,vptr,8)
    for o in (0x138,0x154,0x1a8,0x1b4,0x1c0,0x1dc,0x11c,0x180,0x248):w(o,0,8)
    for o in (0x6c,0xd8,0x124,0x188,0x254):w(o,0,16)
    w(0x240,0,4);w(0x1f8,0,65);w(0x268,0x3f800000,4);w(0x26c,0x3f8000003f800000,8);w(0x27c,0,4)
    expected[fresh][:]=bytes(128);wr|=span(fresh,128);w(0xc0,fresh,8)
    for o,n in pv.ZEROS:w(o,0,n)
    for o,n in pv.ONES:w(o,int.from_bytes(struct.pack("<I",0x3f800000)*n,"little"),4*n)
    w(0x14c,2,4);w(0xd4,1,1);w(0x174,1,4);w(0x1e4,constant,8)
    rd|=span(gs.OBJ+0x1f8,16)|span(gs.OBJ+0x210,16);w(0x200,0,8);w(0x218,0,8)
    for o,n in pv.LAST:w(o,0,n)
    w(0x250,1,4)
    closure={};slots={};bindings={};endpoints={}
    def stub(plt,name,target,external=False):
        rec=mc.STUBS[plt];assert rec["symbol"]==name and rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target)
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
        else:
            n,=set(n for n,_ in mc.IMAGE_SYMBOLS[1][target]);assert 4<=n<=808 and target+n<=mc.NEXT_START.get(target,target+n)
            closure[target]=image.file_bytes(target,n)
    def edge(at,target,call=True):
        w,=struct.unpack("<I",image.file_bytes(at,4));assert w&0xfc000000==(0x94000000 if call else 0x14000000) and at+4*mc.lift.sign_value(w&0x3ffffff,26)==target
    for plt,name,target in ((0x966b40,"_ZN8ParticleC2Ev",0xb90388),(0x98c170,"_Znam",0x1778b34),(0x967e70,"_Znwm",0x1778ac4),(0x95afc0,"_ZN10ParticleV212InitSettingsEv",0xfbb06c)):
        stub(plt,name,target)
    for plt,name in ((0x94fbd0,"memset"),(0x954260,"malloc")):stub(plt,name,0x21000000+plt,True)
    for at,plt in ((0xfbaf80,0x966b40),(0xfbaffc,0x94fbd0),(0xfbb024,0x98c170),(0x1778b3c,0x967e70),(0x1778adc,0x954260),(0xfbb038,0x94fbd0)):edge(at,plt)
    edge(0xfbb04c,0x95afc0,False)
    assert hashlib.sha256(closure[0x1778ac4]).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
    plan=[(root,0xfbaffc,0x94fbd0,0xfbb000,gs.OBJ+0x1f8,gs.OBJ+0x1f8),(0x1778ac4,0x1778adc,0x954260,0x1778ae0,128,fresh),(root,0xfbb038,0x94fbd0,0xfbb03c,fresh,fresh)]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[gs.OBJ],regions,rd,rd,wr,wr,{bias+0x180e018:cv},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert fpsr==0 and not tls and imm==[(0x180e018+i,v) for i,v in enumerate(cv)]
    for at,blob in expected.items():assert bytes(u.mem_read(at,len(blob)))==blob,(hex(root),seed,at)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,word=code[pc]
        if word&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(word&0x3ffffff,26)
            if word&0x80000000:links.append(pc+bias+4)
        elif word==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif word&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(word)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and [e["symbol"] for e in events]==["memset","malloc","memset"]
    assert [e.get("memory_size") for e in events]==[65,None,128]
    vals=[root,seed,kind,fresh,vptr,constant,*a,*b]
    result=[*bytes(u.mem_read(gs.OBJ,len(a))),*bytes(u.mem_read(fresh,128))]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,vtable=meta,inputs=vals,result=result,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23678
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-constructor-fixtures.txt").open("w") as f:
        f.write("gt403-particle-constructor-v1\n")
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
            accepted.append(dict(**r,model="ParticleConstructorModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact ParticleV2 construction with original base and derived vptr, successful fresh 128-byte allocation and two explicit synthetic zero-fill import contracts, original settings reset; no allocator internals or exception cleanup")
    (a.out/"particle-constructor-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
