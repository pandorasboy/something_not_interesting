#!/usr/bin/env python3
"""Named bounded short-instruction contracts with exact original replay.

Disjoint storage, finite bounded coordinates, exact immutable constants,
explicit initialized writable scalar/descriptor bindings and valid list links.
No graphics runtime, JNI activity, allocation, or complete class ABI claim.
"""
import argparse,csv,hashlib,json,pathlib,struct,math,traceback
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16515872869
INSPECTION=16517756256
ROOTS={
 0xa635dc:("IPhoneMapVector",4),0xa6361c:("IPhoneMapScalars",5),
 0x17601d8:("ImageRgba8ToRgba32f",9),
}
A=0x700100
B=0x800100
OUT=0x900100
NODE=0xa00100
STATIC=(0x1f1a3d0,)
GOTS=(0x1e009b8,0x1dfa548,0x1df89a8)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def signed32(x):return x if x<0x80000000 else x-(1<<32)
def f32(x):return fval(fbits(x))
def bits(x,w):return int.from_bytes(struct.pack("<f" if w==4 else "<d",x),"little")
def real(x,w):return struct.unpack("<f" if w==4 else "<d",x.to_bytes(w,"little"))[0]
def data_binding(image,va,n):
    rs=image.reloc_by_offset[va];assert len(rs)==1
    r=rs[0];assert r.kind in (257,1025) and r.symbol and r.addend==0
    sym=image.symbols[r.symbol]
    assert sym["section"] not in (0,0xfff1,0xfff2) and sym["info"]&15==1 and sym["size"]>=n
    dest=sym["va"];seg=image.segment(dest,n)
    assert seg and seg[4]&2 and not seg[4]&1 and dest%4==0 and dest!=va
    return dict(got_va=va,target_va=dest,symbol=sym,relocation=gs.asdict(r),
                classification="synthetic_initialized_writable_scalar_binding")
def static_proof(image,va,n):
    seg=image.segment(va,n);sec=image.section(va,n)
    assert seg and seg[4]&2 and not seg[4]&1 and sec is not None and image.sections[sec][2]&3==3
    assert not image.overlaps_reloc(va,n) and seg not in image.unknown_relocation_segments
    return dict(va=va,size=n,segment=seg,section=image.names[sec],classification="synthetic_initialized_writable_coordinates")
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    regions={};expected={};read=set();write=set();actual_immutable={};metadata=[];qargs={};args=[];regret=None
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def constant(va,n):
        blob=image.immutable(va,n);assert blob is not None
        actual_immutable.update({va+i:v for i,v in enumerate(blob)});return blob
    def global_scalar(va,blob):
        rec=data_binding(image,va,len(blob));metadata.append(rec)
        at=bias+rec["target_va"];region(bias+va,at.to_bytes(8,"little"));region(at,blob)
        rd(bias+va,0,8);return at
    if kind<4:
        w=4 if kind<2 else 8
        a=[((seed*7+i*13)%31-15)*.25 for i in range(9)]
        b=[((seed*11+i*7)%37-18)*.125 for i in range(16)]
        if seed==0:a=[0.]*9
        if seed==1:b=[0.]*16
        if seed==2:b=[float(i) for i in range(16)]
        av=[bits(x,w) for x in a];bv=[bits(x,w) for x in b]
        region(A,mc.pack(av,w*8));region(B,mc.pack(bv,w*8));region(OUT,bytes([0x5c])*9*w)
        rd(A,0,9*w)
        for i in range(9):
            j=i//3*4+i%3;rd(B,j*w,w)
            wr(OUT,i*w,bits(a[i]+(-b[j] if kind%2 else b[j]),w),w)
        args=[A,B,0,0,0,0,0,0,OUT];fields=[(OUT,w*i,w) for i in range(9)];vals=av+bv
    elif kind in (4,5):
        x,y=((seed*7)%31-15)*.25,((seed*11)%33-16)*.5
        screen=[(1,1),(320,480),(1024,768),(1920,1080),(800,600),(4096,2048),(7,13),(16,32)][seed%8]
        records=[data_binding(image,g,4) for g in GOTS[:2]]
        metadata.extend(records)
        p,q=[bias+r["target_va"] for r in records]
        assert abs(p-q)>=4
        for rec,at in zip(records,(p,q)):
            region(bias+rec["got_va"],at.to_bytes(8,"little"));rd(bias+rec["got_va"],0,8)
        # Adjacent exported screen fields share one guarded allocation;
        # the gap is neither read nor written, and each relocation is exact.
        if abs(p-q)<36:
            lo=min(p,q);hi=max(p,q)+4;blob=bytearray([0x6d])*(hi-lo)
            put(blob,p-lo,screen[0]);put(blob,q-lo,screen[1]);region(lo,blob)
        else:
            region(p,struct.pack("<i",screen[0]));region(q,struct.pack("<i",screen[1]))
        rd(p,0,4);rd(q,0,4)
        c=struct.unpack("<II",constant(0x17e3ec0,8));assert all(math.isfinite(fval(v)) and fval(v)>0 for v in c)
        region(OUT,bytes([0x5c])*8)
        if kind==4:
            region(A,struct.pack("<ff",x,y));rd(A,0,8);args=[A,0,0,0,0,0,0,0,OUT]
        else:args=[0,0,0,0,0,0,0,0,OUT];qargs={0:fbits(x),1:fbits(y)}
        for i,v in enumerate((x,y)):
            t=f32(f32(v*float(screen[i]))/fval(c[i]));assert abs(t)<1<<24
            wr(OUT,i*4,fbits(float(int(t))))
        vals=[fbits(x),fbits(y),*screen,*c];fields=[(OUT,0,4),(OUT,4,4)]
    elif kind==6:
        count=seed%6;keys=[-32768,-1,0,17,32767];keys=keys[seed//6%5:]+keys[:seed//6%5]
        query=keys[seed//2%5] if seed%3 else 0x10000+seed
        addresses=[NODE+i*0x1000 for i in range(5)]
        obj=bytearray(0x50);put(obj,0x20,addresses[0] if count else A+0x20,8);region(A,obj);rd(A,0x20,8)
        found=0
        for i in range(count):
            blob=bytearray((j*17+seed*3+i)&255 for j in range(0x30))
            put(blob,0,addresses[i+1] if i+1<count else A+0x20,8);put(blob,0x10,keys[i]&65535,2)
            region(addresses[i],blob)
        for i in range(count):
            rd(addresses[i],0x10,2)
            if keys[i]==query:found=i+1;break
            rd(addresses[i],0,8)
        args=[A,query&MASK];fields=[];regret=addresses[found-1]+0x10 if found else 0;vals=[count,query&MASK,*[k&MASK for k in keys]]
    elif kind==7:
        present=int(seed%7!=0);px,py=(seed-15)*.5,(seed%9-4)*.25
        threshold=[px,px-1,px+1,0.][seed//2%4];dx,dy=(seed%11-5)*.25,(seed%7-3)*.5
        a=bytearray(0x2400);put(a,0x1dec,fbits(threshold));put(a,0x2298,fbits(px));put(a,0x229c,fbits(py))
        region(A,a);region(OUT,bytes([0x5c])*8)
        if present:
            va=STATIC[0];metadata.append(static_proof(image,va,8));region(bias+va,struct.pack("<ff",dx,dy))
            rd(A,0x1dec,4);rd(A,0x2298,8);rd(bias+va,0,8)
            wr(OUT,0,fbits(px+(-dx if px>threshold else dx)));wr(OUT,4,fbits(py+dy))
        else:wr(OUT,0,0,8)
        args=[gs.OBJ,A if present else 0,0,0,0,0,0,0,OUT]
        vals=[present,*map(fbits,(px,py,threshold,dx,dy))];fields=[(OUT,0,4),(OUT,4,4)]
    elif kind==8:
        srcstride=[16,20,32,64][seed%4];dststride=[16,24,36,64][seed//4%4]
        vals=[((seed+1)*0x1040507+i*0x80012345)&MASK for i in range(16)]
        a=bytearray([0xc5])*(4*srcstride)
        for i,v in enumerate(vals):put(a,i//4*srcstride+i%4*4,v)
        region(A,a);region(OUT,bytes([0x5c])*(4*dststride))
        for i in range(4):
            rd(A,i*srcstride,16)
            for j in range(4):wr(OUT,j*dststride+i*4,vals[4*i+j])
        args=[OUT,dststride,A,srcstride];fields=[(OUT,i//4*dststride+i%4*4,4) for i in range(16)]
        vals=[srcstride,dststride,*vals]
    elif kind==9:
        width=[0,1,2,3][seed%4];height=[0,1,2,3][seed//4%4];pitch=max(4,width*4)+4*(seed//16)
        a=bytearray([0x63])*(max(1,height)*pitch);pixels=[]
        for i in range(width*height):
            p=[(seed*17+i*13+j*89)&255 for j in range(4)]
            if seed%8==1:p=[0,255,128,0]
            if seed%8==2:p=[255,0,127,255]
            for j,v in enumerate(p):a[(i//width)*pitch+(i%width)*4+j]=v
            pixels.extend(p)
        region(A,a);region(OUT,bytes([0x5c])*max(16,width*height*16))
        adds=[0]*4;scales=[0]*4
        if width and height:
            adds=list(struct.unpack("<4I",constant(0x18b5eb0,16)))
            scales=list(struct.unpack("<4I",constant(0x18b5f80,16)))
            for i in range(width*height):
                rd(A,(i//width)*pitch+(i%width)*4,4)
                for j in range(4):
                    channel=(pixels[4*i+j]<<(8*j))&MASK
                    if j==3:channel^=0x80000000
                    value=f32(f32(float(signed32(channel)))+fval(adds[j]))
                    wr(OUT,(4*i+j)*4,fbits(f32(value*fval(scales[j]))))
        args=[OUT,width,height,pitch,A];vals=[width,height,pitch,*adds,*scales,*pixels]
        fields=[(OUT,i*4,4) for i in range(width*height*4)]
    else:
        value=[0,1,0xffffffff,0x7fffffff,0x80000000,0x1000001,0xfedcba98,0x12345678][seed%8]
        p=global_scalar(GOTS[2],struct.pack("<II",0x5c5c5c5c,value));rd(p,4,4)
        args=[0];fields=[];vals=[value];regret=fbits(float(signed32(value)))
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs=qargs)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(actual_immutable.items()) and not tls and not slots
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    if kind==6:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==regret;result=[found]
    if kind==10:
        assert u.reg_read(ac.UC_ARM64_REG_Q0)&MASK==regret;result=[regret]
    inputs=[root,seed,kind,len(vals),len(result),*vals]
    return inputs+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,metadata=metadata,inputs=inputs,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23498
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==64
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"short-geometry-retry-fixtures.txt").open("w") as f:
        f.write("gt403-short-geometry-retry-v1\n")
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
            accepted.append(dict(**r,model="ShortGeometryModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded finite arithmetic, disjoint storage, exact immutable constants, synthetic initialized globals, valid list; FPCR 0")
    (a.out/"short-geometry-retry-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
