#!/usr/bin/env python3
"""Exact bounded frame selection and cached two-node state updates.
No allocations, uncached lookup, arbitrary dispatch, or general ABI claim.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16523705501
INSPECTION=16518245139
ROOTS={
 0x11e6a10:("ComidaCrusherUpdate",0),
 0x114cad8:("SeafoamScarfUpdate",1),
 0x104a988:("ShadowCrownUpdate",2),
 0x1113bac:("ZombieHorseUpdate",3),
 0x104a070:("ShadowCrownCachedStateLookup",4),
 0x11131ec:("ZombieHorseCachedStateLookup",5),
}
OTHER=0x700100
A=0x900100
B=0xa00100
OWNER=0xb00100
T0=0xc00100
T1=0xd00100
SELECTOR=0xe00100
FRAMES=0xf00100
BUCKET=0x1000100
HEAD=0x1100100
N0=0x1200100
N1=0x1300100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,199,200,399,400,0x7fffffff,0x80000000,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4]
    mode=seed//2%3
    count=1+seed%8 if seed%8 or mode==1 else 0
    n2=[0,1,3,5][seed//2%4];cached=count if seed//4%2 else 0
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    present=1 if kind>=3 else int(seed%7!=0)
    action=[0,4,2,4,6,255,1,3][seed%8]
    oldframe=seed%count if count else 0;oldalt=(seed*0x1020304+0x1234)&MASK
    db4=(seed*0x313+1)&MASK;sea_x=(seed+37)&MASK;sea_y=(seed+79)&MASK
    vx,vy=[(0.,0.),(3.,4.),(-3.,4.),(0.,-5.),(1.5,2.),(0.,0.),(8.,15.),(-6.,-8.)][seed%8]
    code=0xed if seed//4%2 else 0xab
    selector=(seed*19)&255
    state=action if kind in (2,4) and seed%2 else seed%3
    elapsed=[0,1,0xffffffff,0x80000000,99,123,0x7fffffff,0xfffffffe][seed%8]
    stamp=tick if seed%4==0 else (tick-1)&MASK
    delta=[0,1,100,125,250,500,1000,2000][seed%8]
    threshold_blob=image.immutable(0x17e4b14,4);assert threshold_blob is not None
    threshold=int.from_bytes(threshold_blob,"little");assert math.isfinite(fval(threshold))
    slot=seed%2;keys=[OTHER,OTHER+0x4000] if slot==0 else [OTHER+0x4000,OTHER]
    node=N0 if slot==0 else N1
    initial_vec=[(seed*0x101+29*i+3)&MASK for i in range(8)]
    sea_frames=[(seed*13+17*i+5)&MASK for i in range(8)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    for off,at,n in ((0xd0,A,count),(0xe8,B,n2)):
        put(a,off,at,8);put(a,off+8,at+n*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
    put(a,0x18,OTHER if present else 0,8);put(a,0x10,OWNER,8);put(a,0x28,SELECTOR,8)
    put(a,0x148,sea_x);put(a,0x14c,sea_y)
    put(b,0x1d38,action,1);put(b,0x1db4,db4);put(b,0x1ccc,code)
    put(b,0x1c50,fbits(vx));put(b,0x1c54,fbits(vy))
    regions={};expected={};read=set();write=set();actual_immutable={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():
        singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def dt():
        singleton();rd(gs.APP,0x1e8,4)
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    if kind==1:
        put(a,0x130,FRAMES,8);put(a,0x138,FRAMES+32,8)
        region(FRAMES,struct.pack("<8I",*sea_frames))
    if kind>=2:
        put(a,0x130,BUCKET,8);put(a,0x138,1,8)
        region(BUCKET,HEAD.to_bytes(8,"little"));region(HEAD,N0.to_bytes(8,"little"))
        for at,nxt,key in ((N0,N1,keys[0]),(N1,0,keys[1])):
            blob=bytearray(0x28);put(blob,0,nxt,8);put(blob,8,key,8)
            put(blob,16,state if at==node else 0x77777777)
            put(blob,20,elapsed);put(blob,24,stamp);put(blob,28,0x11223344);put(blob,32,0x55667788)
            region(at,blob)
    if kind==0:
        owner=bytearray(0x200);put(owner,0x168,T0 if mode else 0,8);region(OWNER,owner)
        if mode:
            n=bytearray(0x40);put(n,0x20,7 if mode==1 else 3);put(n,0x10 if mode==1 else 0x18,T1,8);region(T0,n)
            n=bytearray(0x40);put(n,0x20,5 if mode==1 else 7);region(T1,n)
        s=bytearray(0x40);put(s,0x30,selector,1);region(SELECTOR,s)
    region(gs.OBJ,a);region(OTHER,b)
    region(A,b"".join(struct.pack("<II",x,0xface0000+i) for i,x in enumerate(initial_vec)))
    def lookup():
        rd(gs.OBJ,0x130,16);rd(BUCKET,0,8);rd(HEAD,0,8)
        rd(N0,0,16);rd(N1,8,8)
        if slot:rd(N1,0,8)
    def thresh():
        actual_immutable.update({0x17e4b14+i:v for i,v in enumerate(threshold_blob)})
    invoked_base=kind<4 and (present or kind not in (0,2))
    if kind in (0,2):rd(gs.OBJ,0x18,8)
    if invoked_base:base();rd(gs.OBJ,0x18,8)
    if kind==0 and present:
        rd(OTHER,0x1d38,1)
        if action!=4:wr(OTHER,0x1db4,0)
        rd(gs.OBJ,0x10,8);rd(OWNER,0x168,8)
        if mode:
            rd(T0,0x20,4);rd(T0,0x10 if mode==1 else 0x18,8)
            rd(T1,0x20,4);rd(T1,0x10,8)
        if mode!=1:rd(OTHER,0x1ccc,4)
        if mode==1 or code==0xed:
            if mode!=1:rd(gs.OBJ,0xd0,16)
            if mode==1 or count:
                rd(gs.OBJ,0x28,8);rd(gs.OBJ,0x100,4);rd(gs.OBJ,0xd0,8);rd(SELECTOR,0x30,1)
                index=cur(gs.OBJ,0x100);assert index<count
                wr(A,index*8,selector+int(mode!=1 and action==4))
    elif kind==1 and present:
        rd(OTHER,0x1c50,8)
        if vx or vy:
            singleton();rd(gs.APP,0x1cc,4);rd(gs.OBJ,0x130,16)
            index=(t0//200)%4;rd(FRAMES,index*8,8);wr(gs.OBJ,0x148,sea_frames[2*index]);wr(gs.OBJ,0x14c,sea_frames[2*index+1])
        else:wr(gs.OBJ,0x148,11);wr(gs.OBJ,0x14c,10)
    elif kind in (2,3) and present:
        lookup();rd(node,24,4);clock()
        if stamp!=tick:
            if kind==2:
                dt();rd(gs.OBJ,0x18,8);rd(node,16,8);rd(OTHER,0x1d38,1)
                wr(node,16,action);wr(node,20,(elapsed+delta)&MASK if state==action else 0)
            else:
                rd(node,16,4)
                if state==1:
                    rd(gs.OBJ,0x18,8);rd(OTHER,0x1c50,4);thresh()
                    if abs(vx)<fval(threshold):wr(node,16,0,8)
                elif state==0:
                    singleton();rd(gs.APP,0x1e4,1)
                    if not flag:rd(gs.APP,0x1e8,4)
                    rd(node,20,4);wr(node,20,(elapsed+(0 if flag else delta))&MASK)
                    rd(gs.OBJ,0x18,8);rd(OTHER,0x1c50,4);thresh()
                    if abs(vx)>fval(threshold):wr(node,16,1)
            clock();wr(node,24,tick)
    elif kind>=4:lookup()
    args=[gs.OBJ,OTHER] if kind>=4 else [gs.OBJ]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(actual_immutable.items())
    assert tls==(list(range(0x28,0x30)) if invoked_base else [])
    ret=0
    if kind>=4:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==node+16
        ret=slot+1
    fields=[(gs.OBJ,0x100),(gs.OBJ,0x104),(gs.OBJ,0x108),(OTHER,0x1db4),(gs.OBJ,0x148),(gs.OBJ,0x14c)]
    result=[get(bytes(u.mem_read(at+off,4)),0,4) for at,off in fields]
    result+=([get(bytes(u.mem_read(node+off,4)),0,4) for off in (16,20,24)] if kind>=2 else [state,elapsed,stamp])
    result+=[ret]+[get(bytes(u.mem_read(A+8*i,4)),0,4) for i in range(8)]
    inputs=[t0,t1,flag,flags,count,n2,cached,divisor,present,action,oldframe,oldalt,db4,sea_x,sea_y,fbits(vx),fbits(vy),mode,code,selector,state,elapsed,stamp,delta,threshold,slot,*initial_vec,*sea_frames,OTHER,*keys]
    assert len(inputs)==45 and len(result)==18
    vals=[root,seed,kind,*inputs]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23570
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-cached-state-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-cached-state-v1\n")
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
            accepted.append(dict(**r,model="RendererCachedStateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; bounded tree and selected frame storage, finite length/velocity, raw and selected clocks, two-node existing hash bucket only, no allocation or virtual dispatch; FPCR 0")
    (a.out/"renderer-cached-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
