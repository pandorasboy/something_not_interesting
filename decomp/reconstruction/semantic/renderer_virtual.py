#!/usr/bin/env python3
"""Exact concrete primary virtual calls and tails on initialized renderer views.
No arbitrary dispatch, allocation or emission; actual vtable slot relocation
and constructor vptr store association are proved before any native fixture.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,sys,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
# The dispatch contract uses only these exact proven roots and sites;
# do not import the disassembler-only inspection program in replay.
SPECS={
 "HatRenderObject2":(0x10df3bc,0x10df1d4,0x148,0x10df42c),
 "TSEDRenderObject":(0x1106d5c,0x1106a20,0x2f0,0x1106d8c),
 "SakurasRevengeRenderObject":(0x1161678,0x11615fc,0x2d0,0x116169c),
 "RidingGorillaRenderObject":(0x1106858,0x11067c0,0x2f0,0x1106880),
 "YingYangPendantRenderObject":(0x113bed4,0x113bdf0,0x2f0,0x113bf00),
}
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"virtual"))
from lift_virtual import primary_tables
from type_layout import typeinfo_records,relocation,exact_pointer,unique_defined
ac=mc.ac
CASES=32
CATALOG=16524919937
INSPECTION=16528240258
ROOTS={0x10df3bc:("HatRenderObject2Update",0),0x1106d5c:("TSEDUpdate",1),0x1161678:("SakurasRevengeUpdate",2),
 0x1106858:("RidingGorillaUpdate",3),0x113bed4:("YingYangPendantUpdate",4),0x1106d04:("TSEDIsAllowed",5),0x113be70:("YingYangIsAllowed",6)}
OWNERS=("HatRenderObject2","TSEDRenderObject","SakurasRevengeRenderObject","RidingGorillaRenderObject","YingYangPendantRenderObject")
TARGETS=(0x10df954,0x1106d04,0x1161d7c,0x1106840,0x113be70)
CTOR={
 "HatRenderObject2":(0x10df1e0,0x10df1f0,0x1dfd918,[0xd00068e8,0xf9448d08,0xfd001260,0x91004108,0xf9000268]),
 "TSEDRenderObject":(0x1106a2c,0x1106a38,0x1dfb260,[0xb00067a9,0xf9413129,0x321f03e8,0xb9012a68,0x91004128,0xf9000268]),
 "SakurasRevengeRenderObject":(0x1161610,0x1161618,0x1dff488,[0xd00064e8,0xf9424508,0x91004108,0xf9000268]),
 "RidingGorillaRenderObject":(0x11067cc,0x11067d8,0x1dfde20,[0xf00067a9,0xf9471129,0x321f03e8,0xb9012a68,0x91004128,0xf9000268]),
 "YingYangPendantRenderObject":(0x113bdfc,0x113be08,0x1df8b40,[0xb00065e9,0xf945a129,0x321f03e8,0xb9012a68,0x91004128,0xf9000268]),
}
OTHER=0x700100
A=0x900100
B=0xa00100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def receiver_proof(image):
    text,symbols=mc.IMAGE_SYMBOLS;tables,_=primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]};vt=unique_defined(image,"_ZTV")
    result=[]
    for kind,owner in enumerate(OWNERS):
        root,ctor,off,site=SPECS[owner];t=tables[owner];s=t["slots"][off]
        assert s["target_va"]==TARGETS[kind]
        rel=relocation(image,s["slot_va"]);assert rel is not None and image.defined_function(rel,set(symbols))[0]==TARGETS[kind]
        assert any(x["target_va"]==root for x in t["slots"].values())
        symbol=t["vtable_symbol"];assert vt[symbol]["va"]+16==t["address_point"]
        move,at,got,ws=CTOR[owner]
        size,=set(n for n,_ in symbols[ctor]);assert ctor<=move<at<at+4*len(ws)<=ctor+size<=mc.NEXT_START.get(ctor,ctor+size)
        assert struct.unpack("<I",image.file_bytes(move,4))[0]==0xaa0003f3
        assert list(struct.unpack("<"+"I"*len(ws),image.file_bytes(at,4*len(ws))))==ws
        adr,ldr=ws[:2]
        imm=mc.lift.sign_value(((adr>>5)&0x7ffff)<<2|((adr>>29)&3),21)
        assert (at&~4095)+(imm<<12)+8*((ldr>>10)&0xfff)==got
        pointer=exact_pointer(image,got,{symbol:vt[symbol]});assert pointer is not None
        chain=[];name="_ZTI"+symbol[4:]
        while name!="_ZTI25GenericAvatarRenderObject":
            rec=types[name];chain.append(rec);assert rec["kind"]=="single" and len(rec["bases"])==1 and len(chain)<5
            name=rec["bases"][0]["typeinfo"]["symbol"]
        chain.append(types[name])
        result.append(dict(owner=owner,constructor=ctor,constructor_sha256=hashlib.sha256(image.file_bytes(ctor,size)).hexdigest(),
            constructor_move=move,constructor_store_words=[f"{w:08x}" for w in ws],constructor_got=pointer,rtti_chain=chain,
            root=root,site=site,address_point=t["address_point"],slot=s,slot_relocation=gs.asdict(rel)))
    return dict(app=gs.global_binding(image),receivers=result)

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed//2%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    present=1 if kind in (2,6) else int(seed%7!=0)
    action=[0,4,4,2,3,5,6,8][seed//4%8];suppress=seed//4%2;blocked=seed//8%2
    w40=[0,0x400,0x80000,0x80400][seed//2%4]
    w44=[0,0x40,0x40000,0x200000,0x800,0x800000,0x400000,0][seed%8]
    index=seed%4;item=(0x2740 if index==1 and seed%3==0 else 100+seed)
    item1=item if index==1 else (0x2740 if seed%3==0 else 101)
    expected_item=item if seed%3 else item+1;code=0x7e if seed%2 else 0x7d
    delta=[0,1,100,125,250,500,1000,2000][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    vx=[0.,1.,0.,-1.][seed%4];vy=[0.,0.,2.,0.][seed//2%4];moving=bool(vx or vy)
    def c(va,n=4):
        blob=image.immutable(va,n);assert blob is not None
        return int.from_bytes(blob,"little")
    denom=c(0x17e8fc4);gth=c(0x17e9bb8)
    ycs=[c(v) for v in (0x17f4084,0x17e4acc,0x17eb9b4,0x17e4b0c)]
    em=c(0x18088e0,16);ec=[(em>>(32*i))&MASK for i in range(4)]
    assert fval(denom)>0
    gt=fbits(fval(gth)-.125*(1+seed%3))
    yt1=fbits(min(fval(ycs[2]),fval(ycs[3]))-.125*(1+seed%3))
    yt2=fbits(min(fval(ycs[0]),fval(ycs[1]))-.125*(1+seed%3))
    angle=fbits(float(seed-16))
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x18,OTHER if present else 0,8)
    put(a,0x20,index);put(a,0x24,expected_item)
    put(b,0x1d38,action,1);put(b,0x1e11,suppress,1);put(b,0x1c3e,blocked,2);put(b,0x1c40,w40);put(b,0x1c44,w44)
    put(b,0x24f8,0,8);put(b,0x28a4+2*index,item,2);put(b,0x28a6,item1,2)
    put(b,0x1ccc,code);put(b,0x1c50,fbits(vx));put(b,0x1c54,fbits(vy))
    put(b,0x1ef0,gt);put(b,0x1ed0,yt1);put(b,0x1ed4,yt2);put(b,0x1db4,angle)
    eo=index*0x288+0x18;oldem=bytes(b[eo:eo+160])
    rec=binding["receivers"][kind] if kind<5 else None
    if rec:put(a,0,bias+rec["address_point"],8)
    regions={};expected={};read=set();write=set();imm={};virt={};tail={};meta=[]
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def constant(va,v,n=4):imm.update({va+i:b for i,b in enumerate(v.to_bytes(n,"little"))})
    def singleton():
        if gs.APP not in regions:
            app_binding=binding["app"];region(bias+gs.GOT,(bias+app_binding["target_va"]).to_bytes(8,"little"))
            region(bias+app_binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["app"]["target_va"],0,8)
    def clock():singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def dt():singleton();rd(gs.APP,0x1e8,4)
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);cc=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not cc:rd(gs.OBJ,0xd0,16);cc=count;wr(gs.OBJ,0x108,cc)
            if 0<cc<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,cc))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def dispatch(is_tail):
        assert rec and rec["root"]==root
        s=rec["slot"];at=bias+s["slot_va"];region(at,(bias+s["target_va"]).to_bytes(8,"little"))
        rd(gs.OBJ,0,8);rd(at,0,8);meta.append(rec)
        (tail if is_tail else virt)[rec["site"]]=s["target_va"]
    def custom():
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1);assert action!=9
    def tsed():
        rd(gs.OBJ,0x18,8)
        if not present:return 0
        rd(OTHER,0x1e11,1);custom();rd(gs.OBJ,0x18,8)
        rd(OTHER,0x1c3e,2);rd(OTHER,0x1c44,4)
        return int(not (suppress&1 or blocked&1 or w44&0x40000))
    def ying():
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1c3e,1)
        if not blocked:custom();rd(gs.OBJ,0x18,8)
        rd(OTHER,0x24f8,8);rd(OTHER,0x28a6,2)
        return int(not blocked and item1!=0x2740)
    def timer(v):
        dt();constant(0x17e8fc4,denom)
        return fbits(fval(v)+fval(fbits(fval(fbits(float(delta)))/fval(denom))))
    def end_hat():
        rd(gs.OBJ,0x20,4);wr(gs.OBJ,0x18,OTHER,8)
        wr(OTHER,eo+4,0,1);wr(OTHER,eo+0x70,0);wr(OTHER,eo+0x98,0)
        constant(0x18088e0,em,16)
        for off,v,n in ((0x18,0x100000000,8),(0x5c,0x3f8000003f800000,8),(0x70,0,4),(0x2c,0,1),
          (0x24,0,1),(0x28,0,4),(0x20,0,4),(8,0,8),(16,0,8),(0x39,0,8),(0x34,0,8),(0x30,0,4),
          (0x74,0,2),(0x80,0,2),(0x84,0,8),(0x64,0,4),(0x78,0x3f800000,8),(0x44,em,16),(0x90,0,8)):
            wr(OTHER,eo+off,v,n)
    region(gs.OBJ,a);region(OTHER,b);ret=0;particle=False
    if kind<5:base();rd(gs.OBJ,0x18,8)
    if kind==0 and present:
        rd(OTHER,0x24f8,8);rd(gs.OBJ,0x20,8);rd(OTHER,0x28a4+2*index,2)
        reset=item!=expected_item
        if not reset:
            rd(OTHER,0x1c41,1);reset=bool(w40&0x400)
            if not reset:rd(OTHER,0x1c3e,1);reset=bool(blocked&1)
        if reset:dispatch(True);end_hat()
    elif kind==1 and present:dispatch(True);ret=tsed()
    elif kind==2:
        dispatch(False);rd(OTHER,0x1c3e,1);punch=False
        if not blocked:
            rd(OTHER,0x1d38,1)
            if action==4:
                rd(OTHER,0x1c44,4)
                if not w44&0x40:rd(OTHER,0x1c40,4)
                punch=not (w44&(0x40|0x9c0c00|0x200000) or w40&0x80000)
        if not punch:wr(OTHER,0x1db4,0xc2b40000)
    elif kind==3 and present:
        dispatch(False);rd(gs.OBJ,0x18,8);rd(OTHER,0x1c3e,1)
        if not blocked:
            rd(OTHER,0x1d38,1)
            if action==4:
                constant(0x17e9bb8,gth);rd(gs.OBJ,0x18,8);rd(OTHER,0x1ccc,4);particle=True
                if code==0x7e:
                    rd(OTHER,0x1ef0,4);assert fval(gt)<fval(gth)
                    wr(OTHER,0x1ef0,timer(gt))
    elif kind==4 and present:
        dispatch(False)
        if ying():
            rd(OTHER,0x1c50,4);rd(OTHER,0x1c54,4)
            for va,v in zip((0x17f4084,0x17e4acc,0x17eb9b4,0x17e4b0c),ycs):constant(va,v)
            rd(OTHER,0x1ed0,4);assert fval(yt1)<fval(ycs[3 if moving else 2])
            wr(OTHER,0x1ed0,timer(yt1));rd(gs.OBJ,0x18,8)
            rd(OTHER,0x1ed4,4);assert fval(yt2)<fval(ycs[1 if moving else 0])
            wr(OTHER,0x1ed4,timer(yt2));particle=True
    elif kind==5:ret=tsed()
    elif kind==6:ret=ying()
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={},virtual_sites=virt,virtual_tail_sites=tail,closure_overflow={0xb2cfa8:'f9e5ee6a332dbe0fbdfeaf0caa415896ae21b3192c33fd7c57dd7aa9639dd783'} if kind==4 else None)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items())
    assert tls==list(range(0x28,0x30)) if kind<5 else not tls
    if kind in (5,6) or kind==1 and present:assert u.reg_read(ac.UC_ARM64_REG_X0)==ret
    fields=[(gs.OBJ,0x100),(gs.OBJ,0x104),(gs.OBJ,0x108),(OTHER,0x1ef0),(OTHER,0x1ed0),(OTHER,0x1ed4),(OTHER,0x1db4)]
    result=[get(bytes(u.mem_read(at+off,4)),0) for at,off in fields]+[ret]
    result+=list(u.mem_read(OTHER+eo,160))
    inputs=[tick,flags,count,n2,cached,oldframe,oldalt,divisor,present,action,suppress,blocked,w40,w44,item,item1,expected_item,code,delta,gt,yt1,yt2,angle,denom,gth,*ycs,fbits(vx),fbits(vy),index,flag,*ec]
    assert len(inputs)==37
    vals=[root,seed,kind,*inputs,*oldem]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,metadata=meta,virtual_calls=virt,virtual_tails=tail,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=receiver_proof(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23579
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-virtual-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-virtual-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-virtual-v1\n")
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
            accepted.append(dict(**r,model="RendererVirtualModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        receiver_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact primary vtable constructor stores and relocation-bound virtual call/tail, initialized flags, inline clothing, no sleeping action or particle emission; finite timers, FPCR 0")
    (a.out/"renderer-virtual-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
