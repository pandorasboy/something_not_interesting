#!/usr/bin/env python3
"""Bounded particle math: original HSV table and degree-angle arithmetic.
HSV executes without imported code; atan2f is a separately identified
synthetic finite binary32 response with both original argument bits checked.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
CASES=32
CATALOG=16561875958
INSPECTION=16552270995
ROOTS={0xd6fd38:("HSVToRGB",0),0xa563f4:("AngleBetweenPointsDegrees",1)}
OTHER=0x700100
OUT=(0x800100,0x900100,0xa00100)
TABLE=0x17fe180
TARGETS=(0xd6fdb8,0xd6fe1c,0xd6fdf4,0xd6fe04,0xd6fe10)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
def f(v):return fval(fbits(v))
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    regions={};expected={};rd=set();wr=set();extra={};closure={};slots={};bindings={}
    def region(at,b):regions[at]=bytes(b);expected[at]=bytearray(b)
    def literal(at,n=4,used=True):
        b=image.immutable(at,n);assert b is not None
        if used:extra[bias+at]=b
        return int.from_bytes(b,"little")
    boundary=None;target=None;proof=None
    if kind==0:
        h=[0.,30.,60.,90.,120.,150.,180.,210.,240.,270.,300.,330.,359.5,360.,720.,59.5][seed//2]
        sat=[0.,.125,.5,1.][(seed//2+seed%2)%4]
        if seed//2 in (0,3,4,5,6,7,8,9,10,11,12,13,14,15) and seed%2==1:sat=.75
        value=[0.,.125,.5,1.][seed%4]
        if seed%2:value=1.
        scale=literal(0x17e37e0);assert scale==fbits(255.)
        c360=literal(0x17e3cec,used=sat>0);c60=literal(0x17e31e4,used=sat>0)
        assert c360==fbits(360.) and c60==fbits(60.)
        tb=image.immutable(TABLE,20);assert tb is not None
        targets=[TABLE+v for v, in struct.iter_unpack("<i",tb)]
        assert tuple(targets)==TARGETS
        proof=dict(table_va=TABLE,table_sha256=hashlib.sha256(tb).hexdigest(),targets=targets)
        if sat<=0:rgb=[int(f(value*255.))]*3
        else:
            sector=f(h/60.) if h<360. else 0.
            n=int(sector);frac=f(sector-f(float(n)))
            p=f(f(1.-sat)*value);q=f(f(1.-f(frac*sat))*value)
            if n<5:
                target=targets[n];literal(TABLE+n*4)
                t=f(f(1.-f(f(1.-frac)*sat))*value)
                rgbf=[(value,t,p),(q,value,p),(p,value,t),(p,q,value),(t,p,value)][n]
            else:assert n==5;rgbf=(value,p,q)
            rgb=[int(f(c*255.)) for c in rgbf]
        for i,at in enumerate(OUT):
            region(at,struct.pack("<I",0x12345678+seed+i))
            put(expected[at],0,rgb[i]);wr|=span(at,4)
        args=list(OUT);qargs={0:fbits(h),1:fbits(sat),2:fbits(value)}
        vals=[root,seed,kind,fbits(h),fbits(sat),fbits(value),scale,c360,c60]
        out=rgb
    else:
        pts=[((1.,0.),(0.,0.)),((0.,1.),(0.,0.)),((-1.,0.),(0.,0.)),((0.,-1.),(0.,0.)),
             ((3.,4.),(0.,0.)),((-3.,4.),(0.,0.)),((3.,-4.),(0.,0.)),((-3.,-4.),(0.,0.))]
        a,b=pts[seed//2%8];shift=(seed//16)*2.
        a=(f(a[0]+shift),f(a[1]-shift));b=(f(b[0]+shift),f(b[1]-shift))
        ax,ay=map(fbits,a);bx,by=map(fbits,b)
        region(gs.OBJ,struct.pack("<2I",ax,ay));region(OTHER,struct.pack("<2I",bx,by))
        rd|=span(gs.OBJ,8)|span(OTHER,8)
        y=fbits(f(a[1]-b[1]));x=fbits(f(a[0]-b[0]))
        # Independently supplied binary32 response; caller arithmetic only.
        response=fbits(math.atan2(fval(y),fval(x)))
        c180=literal(0x17e158c);pi=literal(0x17e1588)
        assert c180==fbits(180.) and 3.14<fval(pi)<3.15
        angle=fbits(f(f(fval(response)*fval(c180))/fval(pi)))
        plt=0x988990;ep=0x22000000+plt;rec=mc.STUBS[plt]
        assert rec["kind"]=="import_plt" and rec["symbol"]=="atan2f" and rec["target_va"]==0 and rec["slot_va"]==31365272
        assert image.segment(ep,4) is None
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=ep;bindings[plt]=rec
        boundary=({ep:rec},[(root,0xa5640c,plt,32,(y,x),response)])
        args=[gs.OBJ,OTHER];qargs={}
        vals=[root,seed,kind,ax,ay,bx,by,response,c180,pi]
        out=[angle,y,x]
    result=mc.execute(root,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs=qargs,math_boundary=boundary)
    events=result[-1] if boundary else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if boundary else result
    assert not tls and imm==sorted((at-bias+j,v) for at,b in extra.items() for j,v in enumerate(b))
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    if kind:
        got=u.reg_read(mc.ac.UC_ARM64_REG_Q0)&0xffffffff
        assert got==out[0] and len(events)==1 and events[0]["argument"]==(out[1],out[2])
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    if boundary:code[0x22000000+0x988990]=(0x22000000+0x988990,0xd65f03c0)
    links=[mc.STOP];switches=0
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if pc==0xd6fdb4:assert owner==root and nxt==target;switches+=1
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and switches==int(target is not None)
    return vals+out,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        bindings=[bindings[v] for v in sorted(bindings)],math_import_events=events,switch_proof=proof,switches=switches,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23686
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-math-fixtures.txt").open("w") as f:
        f.write("gt403-particle-math-v1\n")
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
            accepted.append(dict(**r,model="ParticleMathModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="finite nonnegative HSV hue and saturation/value 0..1, exact six sectors and grayscale; finite two-point differences and explicit atan2f response, both argument bits, original degree conversion; no imported implementation")
    (a.out/"particle-math-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
