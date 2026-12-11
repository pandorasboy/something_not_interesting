#!/usr/bin/env python3
"""ParticleV2 settings reset, initialization, bounded AddV2 and cross product.
Original local closure only; vectors retain storage and release surviving
shared owners, no live pointee disposal, no allocation/emission.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_ownership as po
CASES=32
CATALOG=16553395138
INSPECTION=16552270995
ROOTS={0xfbb06c:("ResetSettingsNonterminal",0),0xfbb420:("InitV2Nonterminal",1),0xbad9d4:("AddV2BoundedPool",2),0xfbc964:("CrossProduct",3)}
POOL=0x700100
A=0x800100
B=0x900100
CTRLS=(0xa00100,0xb00100,0xc00100)
STRIDE=0x280
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
ZEROS=[[128,8],[152,8],[176,8],[232,8],[104,16],[120,4],[140,8],[164,8],[200,4],[204,8],[136,1],[160,1],[184,1],[240,2],[268,2],[244,8],[270,1],[272,8],[280,4],[308,1],[324,4],[408,8],[416,2],[432,2],[456,1],[420,4],[320,2],[312,8],[444,1],[464,1],[328,2],[336,1],[352,4],[356,1],[360,8],[368,4],[340,8],[348,1],[376,1],[400,8],[496,2],[473,2],[475,1],[465,8],[492,4],[264,4],[252,1],[498,1]]
ONES=[[256,2],[284,4],[300,2],[380,1],[216,4],[424,2],[476,2]]
LAST=[[8,4],[44,4],[636,4],[572,8],[584,8],[570,1],[568,2],[552,16],[96,8]]
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    if kind==3:
        a=[fbits((seed%9-4)*.25),fbits((seed%7-3)*1.5)]
        b=[fbits((seed%5-2)*.5),fbits((seed%11-5)*.75)]
        regions={gs.OBJ:bytes([0xa5])*STRIDE,A:struct.pack("<2I",*a),B:struct.pack("<2I",*b)}
        rd=span(A,8)|span(B,8)
        u,trace,fpsr,reads,writes,imm,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ,A,B],regions,rd,rd,set(),set(),qargs={})
        want=fbits(fval(fbits(fval(a[0])*fval(b[1])))-fval(fbits(fval(a[1])*fval(b[0]))))
        got=u.reg_read(mc.ac.UC_ARM64_REG_Q0)&MASK
        assert got==want and not imm and tls==list(range(0x28,0x30))
        for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==blob
        vals=[root,seed,kind,*a,*b]
        return vals+[got],dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,inputs=vals,result=[got],**proof)
    constant=image.immutable(0x180e018,8);assert constant is not None
    cv=int.from_bytes(constant,"little")
    pool=bytearray((i*13+seed*17)&255 for i in range(4*STRIDE))
    n=[0,1,2,3,4,4,0xffffffff,0x80000000][seed%8] if kind==2 else 4
    index=[0,1,2,3][seed%4]
    typ=[1,43,0,0xffffffff,0x80000000,1395,772,1278][seed%8]
    q=[fbits((seed%9-4)*1.25),fbits((seed%7-3)*.5),fbits((seed%11-5)*.25),fbits((seed%13-6)*.125),fbits(1.)]
    counts=[17+seed,64+seed,0x7ffffffe-seed];lens=[];links=[]
    ob=bytearray(0x40);put(ob,0,n);put(ob,0x18,POOL,8)
    regions={};expected={};rd=set();wr=set()
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    for i,c in enumerate(CTRLS):
        b=bytearray((j*19+i+seed)&255 for j in range(32));put(b,8,counts[i]);put(b,12,7);region(c,b)
    for i in range(4):
        o=i*STRIDE
        put(pool,o+0x23c,0x40+i);put(pool,o+0x40,200+i,1)
        # Reset is bounded to null preexisting texture/owned raw pointers.
        for off in (0x80,0x98,0xb0,0xe8):put(pool,o+off,0,8)
        li=[];lk=[]
        for v in range(2):
            ln=(seed+i+v)%4;at=0x1000100+i*0x100000+v*0x10000 if ln or seed&1 else 0
            off=o+0x1f8+v*0x18;put(pool,off,at,8);put(pool,off+8,at+16*ln,8);put(pool,off+16,at+48 if at else 0,8)
            idx=[(seed+i+v+j)%4 for j in range(3)];li.append(ln);lk.extend(idx)
            if at:
                vec=bytearray(48)
                for j,c in enumerate(idx):put(vec,16*j,0x1234567800+j*0x100,8);put(vec,16*j+8,CTRLS[c-1] if c else 0,8)
                region(at,vec)
        lens.append(li);links.append(lk)
    if kind==2 and 0<n<=4:
        if seed//8%2==0:put(pool,(index%n)*STRIDE+0x23c,0)
        else:
            for i in range(n):put(pool,i*STRIDE+0x40,3 if i==index%n or i==n-1 else 255,1)
    region(POOL,pool);region(gs.OBJ,ob)
    selected=index
    def read(at,n):rd.update(span(at,n))
    def write(at,off,val,n):put(expected[at],off,val,n);wr.update(span(at+off,n))
    def zero(off,n):write(POOL,off,0,n)
    if kind==2:
        read(gs.OBJ,4);selected=MASK;minimum=9999
        if 0<n<=4:
            read(gs.OBJ+0x18,8)
            for i in range(n):
                read(POOL+i*STRIDE+0x23c,4)
                if not get(pool,i*STRIDE+0x23c):selected=i;break
                read(POOL+i*STRIDE+0x40,1);p=get(pool,i*STRIDE+0x40,1)
                if p<minimum:minimum=p;selected=i
    if selected!=MASK:
        o=selected*STRIDE
        def w(off,v,n=4):write(POOL,o+off,v,n)
        if kind:
            for off,v in ((0x23c,typ),(0xc,q[0]),(0x10,q[1]),(0x1c,q[2]),(0x20,q[3])):w(off,v)
            w(0x38,0);w(0x60,0,8);w(0x40,100,1);w(0x14,0,8)
        for off,nbyte in ZEROS:w(off,0,nbyte)
        for off,count in ONES:w(off,int.from_bytes(struct.pack("<I",0x3f800000)*count,"little"),4*count)
        w(0x14c,2);w(0xd4,1,1);w(0x174,1);w(0x1e4,cv,8)
        for v in range(2):
            off=o+0x1f8+v*0x18;read(POOL+off,16);ptr=get(pool,off,8);ln=lens[selected][v]
            if ln:
                if bias+po.GOT not in regions:region(bias+po.GOT,struct.pack("<Q",bias+0x25000000 if seed&1 else 0))
                read(bias+po.GOT,8)
            for j in range(ln):
                read(ptr+16*j+8,8);c=links[selected][v*3+j]
                if c:
                    at=CTRLS[c-1];read(at+8,4);old=get(expected[at],8);assert old>1;write(at,8,old-1,4)
            w(0x200+v*0x18,ptr,8)
        for off,nbyte in LAST:w(off,0,nbyte)
        w(0x250,1)
    args=[gs.OBJ if kind==2 else POOL+index*STRIDE,typ,seed]
    u,trace,fpsr,reads,writes,imm,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,rd,rd,wr,wr,qargs=dict(enumerate(q)))
    assert not tls and imm==([(0x180e018+i,b) for i,b in enumerate(constant)] if selected!=MASK else [])
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    ret=selected if kind==2 else 0
    if kind==2:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)&MASK==ret
    actual=list(bytes(u.mem_read(POOL,len(pool))))
    result=[ret,*[get(bytes(u.mem_read(at+8,4)),0) for at in CTRLS],*actual]
    vals=[root,seed,kind,cv,n,index,typ,*q,*counts,*[v for a in lens for v in a],*[v for a in links for v in a],*pool]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,selector=po.selector_proof(image),selected=selected,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23671
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-v2-state-fixtures.txt").open("w") as f:
        f.write("gt403-particle-v2-state-v1\n")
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
            accepted.append(dict(**r,model="ParticleV2StateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded initialized ParticleV2 settings and four-slot pools, exact default reset and vector end reset with nonterminal surviving shared owners, original InitV2/AddV2 and finite cross product; no allocation, emission, or disposal")
    (a.out/"particle-v2-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
