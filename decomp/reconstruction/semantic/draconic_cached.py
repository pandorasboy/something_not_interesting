#!/usr/bin/env python3
"""Bounded existing-key DraconicFlameCharm map lookup and same-tick update.
Two distinct keys in one selected bucket, signed key hash converted to u64.
No insertion, allocation, destruction, animation update or arbitrary dispatch.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16529411726
INSPECTION=16518245139
ROOTS={0x1057980:("DraconicUpdateSameTick",0),0x1056fd4:("GetStateExistingKey",1)}
OTHER=0x700100
A=0x900100
B=0xa00100
BUCKET=0xb00100
HEAD=0xc00100
N0=0xd00100
N1=0xe00100
span,put,get=gs.span,gs.put,gs.get
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    count=[0,1,7,8,9,16,17,24][seed%8];n2=[0,1,3,5][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    present=int(seed%7!=0) if kind==0 else 1
    buckets=[1,2,4,8][seed//2%4]
    key=[0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe][seed%8]
    other=(key+buckets)&MASK;slot=seed%2;keys=[key,other] if slot==0 else [other,key]
    node=N0 if slot==0 else N1
    def h(k):return (k if k<0x80000000 else k-(1<<32))%(1<<64)%buckets
    bucket=h(key);assert h(other)==bucket
    stamps=[tick if slot==0 else (tick-1)&MASK,tick if slot==1 else (tick+1)&MASK]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x18,OTHER if present else 0,8)
    for off,at,n in ((0xd0,A,count),(0xe8,B,n2)):
        put(a,off,at,8);put(a,off+8,at+n*8,8)
    put(a,0x128,BUCKET,8);put(a,0x130,buckets,8);put(b,0x2500,key)
    table=bytearray(8*buckets);put(table,8*bucket,HEAD,8)
    nodes=[]
    for i,k in enumerate(keys):
        data=bytearray((j*31+seed*17+i*13)&255 for j in range(0x38))
        put(data,0,N1 if i==0 else 0,8);put(data,8,k);put(data,0x20,stamps[i])
        nodes.append(data)
    regions={};expected={};read=set();write=set()
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def clock():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"));region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8);rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def lookup():
        rd(OTHER,0x2500,4);rd(gs.OBJ,0x128,16);rd(BUCKET,8*bucket,8);rd(HEAD,0,8)
        rd(N0,0,8);rd(N0,8,4);rd(N1,8,4)
        if slot:rd(N1,0,8)
    region(gs.OBJ,a);region(OTHER,b);region(BUCKET,table);region(HEAD,N0.to_bytes(8,"little"));region(N0,nodes[0]);region(N1,nodes[1])
    ret=0
    if kind==0:
        rd(gs.OBJ,0x18,8)
        if present:base();lookup();clock();rd(node,0x20,4)
    else:lookup()
    args=[gs.OBJ] if kind==0 else [gs.OBJ,OTHER]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==(list(range(0x28,0x30)) if kind==1 or present else [])
    if kind==1:
        ret=u.reg_read(ac.UC_ARM64_REG_X0);assert ret==node+16
    result=[get(bytes(u.mem_read(gs.OBJ+off,4)),0) for off in (0x100,0x104,0x108)]+[ret]
    vals=[root,seed,kind,tick,flags,count,n2,cached,oldframe,oldalt,divisor,present,key,buckets,*keys,N0,N1,*stamps,flag,bucket]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23614
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"draconic-cached-fixtures.txt").open("w") as f:
        f.write("gt403-draconic-cached-v1\n")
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
            accepted.append(dict(**r,model="DraconicCachedModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; two distinct signed keys in one selected existing bucket; same-tick update and null receiver, no insertion, allocation, destruction, or animation transition; FPCR 0")
    (a.out/"draconic-cached-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
