#!/usr/bin/env python3
"""Exact capacity-bounded assignment, MoodMask, Peacock and initialized GetBaseApp.
Peacock trail dispatch deliberately covers only the three predicate-denial
causes and their combinations; RNG, emission and allocation are not executed.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,sys
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
from renderer_virtual import primary_tables,typeinfo_records,relocation,exact_pointer,unique_defined
ac=mc.ac
CASES=32
CATALOG=16529411726
INSPECTION=16518245139
ROOTS={0x110f624:("PeacockUpdateSuppressedTrail",0),0x110f67c:("PeacockTrailSuppressed",1),0x11a7388:("MoodMaskUpdate",2),0xb2cf54:("GetBaseAppInitialized",3),0xd306d0:("AssignPreallocatedFrames",4)}
OTHER=0x700100
DST=0x900100
B=0xa00100
S=(0xb00100,0xc00100,0xd00100)
STATIC=(0x1f1c0b8,0x1f1c0c0,0x1f1c0c8,0x1f1c0e0)
span,put,get=gs.span,gs.put,gs.get
MASK=gs.MASK

def receiver_proof(image):
    text,symbols=mc.IMAGE_SYMBOLS;tables,_=primary_tables(image,set(symbols))
    t=tables["PeacockWingsRenderObject"];s=t["slots"][0x2f0]
    assert t["address_point"]==0x1d67f90 and s["target_va"]==0x110f37c
    assert any(x["target_va"]==0x110f624 for x in t["slots"].values())
    rel=relocation(image,s["slot_va"]);assert rel is not None and image.defined_function(rel,set(symbols))[0]==0x110f37c
    symbol=t["vtable_symbol"];vt=unique_defined(image,"_ZTV")
    assert vt[symbol]["va"]+16==t["address_point"]
    ctor=0x110f1dc;size,=set(n for n,_ in symbols[ctor]);assert ctor+size<=mc.NEXT_START[ctor]
    raw=image.file_bytes(ctor,size)
    assert struct.unpack_from("<I",raw,0x10)[0]==0xaa0003f3
    words=[0xb0006769,0xf9470529,0x321f03e8,0x9104c274,0xb9012a68,0x91004128,0xa913fe7f,0xf9000268]
    assert list(struct.unpack_from("<8I",raw,0x1c))==words
    ptr=exact_pointer(image,0x1dfce08,{symbol:vt[symbol]});assert ptr is not None
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    chain=[];name="_ZTI"+symbol[4:]
    while name!="_ZTI25GenericAvatarRenderObject":
        rec=types[name];chain.append(rec);assert rec["kind"]=="single" and len(rec["bases"])==1 and len(chain)<5
        name=rec["bases"][0]["typeinfo"]["symbol"]
    chain.append(types[name])
    trail=0x110f67c;n,=set(n for n,_ in symbols[trail])
    assert n==336 and struct.unpack("<I",image.file_bytes(0x110f6b4,4))[0]==0xd63f0100
    return dict(app=gs.global_binding(image),receiver=dict(owner=t["owner"],address_point=t["address_point"],slot=s,relocation=gs.asdict(rel),
        constructor=ctor,constructor_sha256=hashlib.sha256(raw).hexdigest(),constructor_got=ptr,constructor_words=[f"{w:08x}" for w in words],rtti_chain=chain,
        trail_sha256=hashlib.sha256(image.file_bytes(trail,n)).hexdigest()))

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    n2=[0,1,3,5][seed//2%4]
    choices=[0,1,7,8,9,16,17,24];oldcount=choices[seed%8]
    counts=[choices[(seed//4+3*i)%8] for i in range(3)]
    present=int(seed%7!=0) if kind==0 else 1
    ground=seed//4%2;action=[0,2,4,255][seed%4];mood=[0,6,7,8,5,0xffffffff,6,7][seed//2%8]
    mode=1+seed%7;clothing=0x178c if mode&1 else 100+seed;f1=0x10000 if mode&2 else 0;f2=0x80000 if mode&4 else 0
    f1|=(seed*313)&0xffff;f2|=(seed*17)&0xffff
    src=[[( (seed+1)*0x1020304+j*0x80001001+(i+1)*0x314159)&MASK for j in range(48)] for i in range(3)]
    dst=[((seed+11)*0x4050607+j*0x1020304)&MASK for j in range(48)]
    pair=[(seed*97+action*101+3)&MASK,(seed*79+action*103+9)&MASK]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    rec=binding["receiver"];put(a,0,bias+rec["address_point"],8)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x18,OTHER if present else 0,8)
    a[0xd0:0xe8]=struct.pack("<QQQ",DST,DST+oldcount*8,DST+24*8)
    a[0xe8:0x100]=struct.pack("<QQQ",B,B+n2*8,B+24*8)
    for i,off in enumerate((0x130,0x148)):a[off:off+24]=struct.pack("<QQQ",S[i],S[i]+8*counts[i],S[i]+24*8)
    put(b,0x1c78,ground,1);put(b,0x1d38,action,1);put(b,0x227c,mood);put(b,0x24f8,0,8)
    put(b,0x28ae,clothing,2);put(b,0x1c3c,f1);put(b,0x1c40,f2)
    regions={};expected={};read=set();write=set();virt={};nested={};meta=[];static=[];called=False;vecn=oldcount
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["app"]["target_va"]).to_bytes(8,"little"));region(bias+binding["app"]["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["app"]["target_va"],0,8)
    def clock():singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def base():
        nonlocal called
        called=True;rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108);f=cur(gs.OBJ,0x114)
        if f&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=vecn;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if f&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def assign(i):
        nonlocal vecn
        rd(gs.OBJ,0xd0,24);vecn=counts[i]
        if vecn:rd(S[i],0,vecn*8)
        for j in range(2*vecn):wr(DST,j*4,src[i][j])
        wr(gs.OBJ,0xd8,DST+vecn*8,8)
    def trail():
        at=bias+rec["slot"]["slot_va"];region(at,(bias+0x110f37c).to_bytes(8,"little"))
        rd(gs.OBJ,0,8);rd(at,0,8);meta.append(rec)
        if kind==0:nested[0x110f6b4]=(0x110f67c,0x110f37c,rec["trail_sha256"])
        else:virt[0x110f6b4]=0x110f37c
        rd(gs.OBJ,0x18,8);rd(OTHER,0x24f8,8);rd(OTHER,0x28ae,2);rd(OTHER,0x1c3c,4);rd(OTHER,0x1c40,4)
        assert clothing==0x178c or f1&0x10000 or f2&0x80000
    region(gs.OBJ,a);region(OTHER,b);region(DST,struct.pack("<48I",*dst))
    for i in range(3):region(S[i],struct.pack("<48I",*src[i]))
    args=[gs.OBJ];ret=0
    if kind==0:
        base();rd(gs.OBJ,0x18,8)
        if present:rd(OTHER,0x1c78,1);rd(gs.OBJ,0x148 if ground else 0x130,16);assign(1 if ground else 0);trail()
    elif kind==1:trail()
    elif kind==2:
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1)
        va={2:STATIC[1],4:STATIC[3]}.get(action,STATIC[0])
        # adjacent 8-byte static frame objects, explicitly synthesized
        lo=STATIC[0];blob=bytearray(48)
        blob[va-lo:va-lo+8]=struct.pack("<2I",*pair)
        blob[16:40]=struct.pack("<QQQ",S[2],S[2]+8*counts[2],S[2]+24*8)
        region(bias+lo,blob)
        for st in (va,STATIC[2]):
            static.append(rext.static_provenance(image,st))
        read.update(span(bias+va,8));rd(gs.OBJ,0xd0,24)
        wr(DST,0,pair[0]);wr(DST,4,pair[1]);vecn=1;wr(gs.OBJ,0xd8,DST+8,8)
        rd(gs.OBJ,0x114,4);rd(gs.OBJ,0x18,8);wr(gs.OBJ,0x100,0);wr(gs.OBJ,0x114,flags&~1)
        rd(OTHER,0x227c,4)
        if mood&~1==6:
            read.update(span(bias+STATIC[2],16));assign(2);rd(gs.OBJ,0x114,4);wr(gs.OBJ,0x114,flags|1)
        base()
    elif kind==3:singleton();ret=gs.APP
    else:args=[gs.OBJ+0xd0,S[0],S[0]+8*counts[0]];assign(0)
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={},virtual_sites=virt,nested_virtual_sites=nested)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==list(range(0x28,0x30)) if called or kind==1 else not tls
    if kind==3:assert u.reg_read(ac.UC_ARM64_REG_X0)==ret
    actual=bytes(u.mem_read(gs.OBJ,len(a)))
    result=[get(actual,o) for o in (0x100,0x104,0x108,0x114)]+[(get(actual,0xd8,8)-DST)//8,ret]
    result+=list(struct.unpack("<48I",bytes(u.mem_read(DST,192))))
    inputs=[tick,flags,n2,0,cached,oldframe,oldalt,divisor,oldcount,present,ground,*counts[:2],*pair,clothing,f1,f2,gs.APP,mood,counts[2],action]
    assert len(inputs)==22
    vals=[root,seed,kind,*inputs,*dst,*[w for v in src for w in v]]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,
        static_descriptors=static,metadata=meta,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=receiver_proof(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23614
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-vectors-final-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-vectors-final-v1\n")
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
            accepted.append(dict(**r,model="RendererVectorsFinalModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        receiver_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; exact suppressed Peacock dispatch; initialized singleton and nonaliasing capacity-bounded frame assignment; no allocation, RNG or emission; FPCR 0")
    (a.out/"renderer-vectors-final-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
