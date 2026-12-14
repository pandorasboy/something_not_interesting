#!/usr/bin/env python3
"""Finite avatar/pet position snapshots with original AArch64 geometry.
Original bed predicate, vector length, tile center and collision predicate;
explicit typed synthetic lookup/item-id results, not live world semantics.
"""
import argparse,csv,json,struct,pathlib,traceback
from ordered_tree_single_erase import Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,OBJ,STACK,SP,STOP,MASK,SUMMARY_SHA,INVENTORY_SHA
CATALOG=16737820884
GAME=16660023881
GAME_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"
EDGE=0xfcfa2c
SIT=0xfcfc64
PET=0xe6cee0
SLEEP=0x10e3cb8
BED=0xb57f38
CENTER=0xb6f4f4
LENGTH=0xa01494
COLLIDE=0xb78348
AVLOOK=0xde7338
NETLOOK=0xda4df4
ITEM=0xb6f83c
MAPGET=0xbe883c
MAPLOOK=0xb89e14
DATA=0xa00100
OUT=0xc00100
TILE=0xd00100
NET=0xe00100
MAP=0xf00100
TLS=0x1000100
ROOTS=(EDGE,SIT,PET)
BOUNDARIES={AVLOOK,NETLOOK,ITEM,MAPGET,MAPLOOK}
GRAPH={EDGE:{64:SLEEP,108:SLEEP,120:AVLOOK,128:CENTER},SIT:{188:NETLOOK,192:ITEM},
       PET:{64:LENGTH,168:LENGTH,204:MAPGET,228:MAPLOOK,248:COLLIDE},SLEEP:{20:BED},
       BED:{},CENTER:{},LENGTH:{},COLLIDE:{}}
DEAD={EDGE:{200:"__stack_chk_fail"},PET:{400:"__stack_chk_fail"},LENGTH:{36:"sqrtf"}}
LITERALS={0x17e3ad0:4,0x17f3ef4:4,0x17feba0:8,0x17fe1d0:8}
CASES=64
def fbits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def pair(x,y):return struct.pack("<ff",x,y)
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def derive(data,inspection,current):
    assert digest(data)==lift.SHA==inspection["elf_sha256"] and inspection["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};bodies={};bindings={};calls={}
    for v in {*GRAPH,*BOUNDARIES}:
        r=saved[v];size,={n for n,_ in symbols[v]}
        assert size==r["size"] and 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);assert digest(raw)==r["body_sha256"] and words(raw)==r["words"]
        assert sorted(a for _,a in symbols[v])==r["aliases"] and current[v]["name"]==r["name"]
        assert len(list(dis.disasm(raw,v)))*4==size
        bodies[v]=dict(va=v,name=r["name"],size=size,body_sha256=digest(raw),words=words(raw),aliases=r["aliases"])
        if v in ROOTS:assert current[v]["defined_symbol"]=="1" and not current[v]["machine_lift"] and not current[v]["semantic_model"]
        if v in BOUNDARIES:continue
        assert not r["indirect"]
        es={e["offset"]:e for e in r["edges"]}
        assert set(es)==set(GRAPH[v])|set(DEAD.get(v,{}))
        for off,e in es.items():
            w,=struct.unpack_from("<I",raw,off)
            assert w&0x7c000000==0x14000000 and v+off+4*lift.sign_value(w&0x3ffffff,26)==e["target"]
            rec=stubs[e["target"]];assert rec==e["binding"]
            assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
            if off in DEAD.get(v,{}):assert rec["kind"]=="import_plt" and rec["symbol"]==DEAD[v][off]
            else:
                target=GRAPH[v][off]
                assert rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [a for _,a in symbols[target]]
                bindings[rec["branch_va"]]=rec;calls[v+off]=rec["branch_va"]
    literals={v:image.immutable(v,size) for v,size in LITERALS.items()}
    for v,b in literals.items():assert len(b)==LITERALS[v] and not image.overlaps_reloc(v,len(b))
    assert struct.unpack("<f",literals[0x17e3ad0])==(32.0,) and struct.unpack("<f",literals[0x17f3ef4])==(0.03125,)
    return bodies,bindings,calls,literals

def fixture(root,seed,shared):
    bodies,bindings,calls,literals=shared
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    flag=mode%2;face=(mode//2)%2;action=9 if mode%4!=0 else 4
    beditems=(0x118,0x644,0x4e8,0x1810,0x191a,0x2350,0x261c,0x2a38,999,0x644,0x118,999,0x2350,0x644,999,0x2a38)
    beditem=beditems[mode%len(beditems)]
    items=(0,0xda,0x28c,0x640,0x814,0x1142,0x1160,0x1812,0x1814,0x181e,0x183e,0x18b4,0x1e3a,0x2306,0x23a8,0x23ec,
           0x2a90,0x2b30,0x2cfc,0x2d08,0x2fa6,0x1813,0x183d,0xffff,0x640,0x28c,0x2d08,0x2a90,0x18b4,0x23ec,0x1142,0xda)
    item=items[mode];tx=2+mode%7;ty=3+mode%5
    count=(0,1,2,1)[(mode//2)%4];present=int(mode%5!=0);collision=int(mode%3==0);avatarflag=int(mode%4!=0)
    px=64.0+mode;py=96.0-mode;dx=float(mode%5-2);dy=float(mode%7-3)
    ax=px+8.0;ay=py+12.0;origin=px-4.0
    l=64.0+2*(mode%8);t=96.0+2*(mode%6);rr=l+16.0;b=t+24.0;scale=0.5+0.5*(mode%3)
    petx=0.0 if mode%8==1 else 8.0;pety=0.0
    grid,=struct.unpack("<f",literals[0x17e3ad0]);recip,=struct.unpack("<f",literals[0x17f3ef4])
    pcx,pcy=struct.unpack("<ff",literals[0x17feba0]);lcx,lcy=struct.unpack("<ff",literals[0x17fe1d0])
    cx=px-(petx+pcx)*(1-2*face);cy=py-(pety+pcy)*(1-2*face)
    prevx=cx+(40.0 if mode%4==3 else 4.0);prevy=cy
    floats=(px,py,dx,dy,ax,ay,origin,l,t,rr,b,scale,petx,pety,prevx,prevy,grid,recip,pcx,pcy,lcx,lcy)
    inputs=[root,seed,flag,face,action,beditem,item,tx,ty,count,present,collision,avatarflag,*map(fbits,floats)]
    obj=bytearray((seed*19+i*7)&255 for i in range(0x200))
    data=bytearray((seed*13+i*11)&255 for i in range(0x2600))
    tile=bytearray((seed*17+i*3)&255 for i in range(0x98))
    def put(buf,off,x,size):buf[off:off+size]=x.to_bytes(size,"little")
    put(obj,0x18,DATA,8);obj[0x80:0x84]=struct.pack("<f",scale)
    put(data,0x1e11,flag,1);put(data,0x1d38,action,1);put(data,0x1c70,beditem,4)
    put(data,0x1c7e,face,1);put(data,0x1c78,avatarflag,1);put(data,0x24f8,NET,8)
    data[0x1c48:0x1c50]=pair(px,py);data[0x1c68:0x1c70]=pair(dx,dy)
    data[0x1cf0:0x1cf8]=pair(ax,ay);data[0x1cd8:0x1cdc]=struct.pack("<f",origin)
    data[0x1c58:0x1c68]=struct.pack("<ffff",l,t,rr,b)
    if root==PET:
        obj[0x18:0x20]=pair(petx,pety);put(obj,0x60,count,4)
        for i in range(2):obj[0xc0+20*i:0xc8+20*i]=pair(prevx,prevy)
    put(tile,0xa,tx,1);put(tile,0xb,ty,1);put(tile,0x14,collision,4)
    regions={OBJ:bytes(obj),DATA:bytes(data),TILE:bytes(tile),OUT:bytes([0xa9]*8)}
    def fields(base,spec):return set().union(*(span(base+o,n) for o,n in spec))
    if root==EDGE:
        allowed=fields(DATA,[(0x1c68,8),(0x1e11,1),(0x1d38,1),(0x1c70,4),(0x1cf0,8),(0x1c48,8),(0x1cd8,4)])|fields(TILE,[(0xa,2)])
    elif root==SIT:
        allowed=fields(OBJ,[(0x18,8),(0x80,4)])|fields(DATA,[(0x1c58,16),(0x1c7e,1),(0x24f8,8)])
    else:
        allowed=fields(OBJ,[(0x18,8),(0x60,4),(0xc0,8),(0xd4,8)])|fields(DATA,[(0x1c48,8),(0x1c7e,1),(0x1c78,1)])|fields(TILE,[(0x14,4)])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,raw):
        for p in range(at&-4096,(at+len(raw)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,raw)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for ins in dis.disasm(raw,v):
            assert ins.address not in code
            code[ins.address]=(ins.mnemonic,ins.op_str);owners[ins.address]=v
    for v,x in bodies.items():body(v,x["words"][:1] if v in BOUNDARIES else x["words"])
    for v,rec in bindings.items():
        body(v,rec["words"]);target=rec["target_va"]
        assert slots.get(rec["slot_va"],target)==target;slots[rec["slot_va"]]=target
        mem(bias+rec["slot_va"],(bias+target).to_bytes(8,"little"))
    for v,bv in literals.items():mem(bias+v,bv)
    for p,bv in regions.items():mem(p-16,bytes([0xa5])*16+bv+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6");mem(TLS,bytes(0x28)+struct.pack("<Q",0x519fedc04bfa9387)+bytes(0x40))
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,reg in enumerate(regs):u.reg_write(reg,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in {0:OBJ,1:DATA,2:flag,8:OUT,30:STOP}.items():u.reg_write(regs[i],x)
    for reg,x in [(ac.UC_ARM64_REG_SP,SP),(ac.UC_ARM64_REG_FPCR,0),(ac.UC_ARM64_REG_FPSR,0),(ac.UC_ARM64_REG_TPIDR_EL0,TLS)]:u.reg_write(reg,x)
    trace=[];reads=set();writes=set();slot_reads=set();imm_reads=set();tls_reads=set();stack_writes=set();returns=[STOP];events=[];last=[None];bad=[];resume=[None]
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    imm_bytes=set().union(*(span(bias+x,len(bv)) for x,bv in literals.items()))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=imm_bytes:imm_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=span(TLS+0x28,8):tls_reads.update(s)
        elif k==UC_MEM_WRITE and s<=span(OUT,8):writes.update(s)
        elif k!=UC_MEM_WRITE and s<=allowed:reads.update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and at==returns.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in BOUNDARIES:
                rec=bindings[owners[last[0]]];assert rec["target_va"]==pc and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1]
                site=returns[-1]-bias-4;assert calls[site]==rec["branch_va"]
                a=uc.reg_read(regs[0]);b=uc.reg_read(regs[1]);arg0=arg1=0
                if pc==AVLOOK:assert root==EDGE and a==DATA;arg0=a;result=TILE
                elif pc==NETLOOK:assert root==SIT and a==NET;arg0=a;result=TILE
                elif pc==ITEM:assert root==SIT and a==TILE;arg0=a;result=item
                elif pc==MAPGET:assert root==PET;result=MAP
                else:
                    assert root==PET and a==MAP and span(b,8)<=stack_writes
                    arg0,arg1=struct.unpack("<II",uc.mem_read(b,8));result=TILE if present else 0
                events.append([pc,arg0,arg1,result])
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],result);resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(4):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and trace.count(root)==1
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert not fpsr&7
    assert writes==span(OUT,8) and tls_reads==(set() if root==SIT else span(TLS+0x28,8))
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(bv)))==bv for p,bv in regions.items() if p!=OUT)
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(bv),16))==bytes([0x5a])*16 for p,bv in regions.items())
    result=[*struct.unpack("<II",u.mem_read(OUT,8)),len(events),*(x for e in events for x in e)]
    return dict(va=root,seed=seed,inputs=inputs,result=result,events=events,trace=trace,reads=sorted(reads),writes=sorted(writes),immutable_reads=sorted(imm_reads),tls_reads=sorted(tls_reads),slot_reads=sorted(slot_reads),fpsr=fpsr)
def generate(a):
    data=a.elf.read_bytes()
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29566
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    shared=derive(data,json.loads(pinned(a.game,GAME_SHA)),current)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"avatar_pet_geometry_fixtures.txt").open("w") as f:
        f.write("gt403-avatar-pet-geometry-v1\n")
        for root in ROOTS:
            try:batch=[fixture(root,i,shared) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=root,diagnostic=traceback.format_exc()));continue
            models.append(dict(shared[0][root],root=root,model={EDGE:"CalculateEdgeCasesOffset",SIT:"CalculateSittingPosition",PET:"GetOwnerCenter"}[root]))
            cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,game_inspection_artifact=GAME,models=models,cases=cases,rejected=rejected,
        structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__,bodies=list(shared[0].values()),bindings=list(shared[1].values()),calls=shared[2],
        literals={v:list(b) for v,b in shared[3].items()})
    (a.out/"avatar_pet_geometry_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(rejected)} rejected")
    assert len(models)==3 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
