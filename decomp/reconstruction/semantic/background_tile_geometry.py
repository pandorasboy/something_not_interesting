#!/usr/bin/env python3
"""Finite background parallax and two tile-coordinate queries.
Exact original arithmetic, initialized singleton and bounded tile-map
closure; no allocation, live game state, renderer or network activity."""
import argparse,csv,json,pathlib,struct,math
from vector_byte_fill import Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,digest,pinned,span
from scalar_state_dispose import mc
import game_state as gs
from ordered_tree_search import CATALOG,SUMMARY_SHA,INVENTORY_SHA

ROOTS={0xe61448:0,0xde7338:1,0xda4df4:2}
APPGET=0xb2cf54
LENGTH=0xa01494
MAPGET=0xbe883c
LOGICGET=0xb330cc
TILEGET=0xb89e14
RECT=0xdbd018
GRAPH={0xe61448:{100:APPGET,140:LENGTH},0xde7338:{32:MAPGET,64:TILEGET},
       0xda4df4:{32:MAPGET,48:RECT,52:MAPGET,84:TILEGET},MAPGET:{8:LOGICGET}}
DEAD={0xe61448:{284:"__stack_chk_fail"},0xde7338:{100:"__stack_chk_fail"},0xda4df4:{120:"__stack_chk_fail"},
      APPGET:{32:"_Znwm",40:"_ZN3AppC2Ev",72:"_ZdlPv",80:"_Unwind_Resume"},LENGTH:{36:"sqrtf"}}
LITERAL={0xe61448:(0x17e3f0c,0x17e8fc4),0xde7338:(0x17f3ef4,),0xda4df4:(0x17f3ef4,)}
GAME_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"
OBJ=0x800100
POINT=0x900100
APP=0xa00100
LOGIC=0xb00100
WORLD=0xc00100
TILES=0xd00100
SIZE=0x450
CASES=32
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def val(x):return struct.unpack("<f",struct.pack("<I",x))[0]
def f32(x):return val(bits(x))
def put(b,o,x,n=8):b[o:o+n]=x.to_bytes(n,"little")
def fp(b,o,x):put(b,o,bits(x),4)
def fg(b,o):return struct.unpack_from("<f",b,o)[0]

def derive(data,current,game):
    assert digest(data)==lift.SHA==game["elf_sha256"] and game["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in game["bodies"]}
    proof=gs.global_binding(image)
    assert proof["relocation"]["kind"]==1025 and proof["symbol"]["name"]=="g_pApp" and proof["target_va"]==0x1e16ec0
    for v in (APPGET,LOGICGET):
        ref,=[r for r in saved[v]["candidate_relocated_adrp_ldr_references"] if r["slot"]==gs.GOT and r["symbol"]=="g_pApp"]
        assert ref["symbol_va"]==proof["target_va"] and ref["relocation_type"]==1025
    def exact(v):
        r=saved[v];size=r["size"]
        assert {n for n,_ in symbols[v]}=={size} and 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=current[v]["name"],size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words")) and not r["indirect"]
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    out={}
    for root,kind in ROOTS.items():
        row=current[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        bodies={};bindings={};calls={};excluded=[]
        def visit(v):
            if v in bodies:return
            if v!=root:assert current[v]["machine_lift"] or current[v]["semantic_model"]
            b=exact(v);bodies[v]=b
            es={e["offset"]:e["binding"] for e in saved[v]["edges"]}
            assert set(es)==set(GRAPH.get(v,{}))|set(DEAD.get(v,{}))
            for i,word in enumerate(b["words"]):
                w=int(word,16);off=4*i;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+b["size"]:continue
                rec=stubs.get(t);assert rec and rec==es[off]
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                if off in DEAD.get(v,{}):
                    assert rec["symbol"]==DEAD[v][off];excluded.append(dict(owner=v,offset=off,binding=rec));continue
                target=GRAPH[v][off];assert rec["kind"]=="defined_plt" and rec["target_va"]==target
                assert rec["symbol"] in [a for _,a in symbols[target]]
                bindings[t]=rec;calls[pc]=t;visit(target)
        visit(root)
        # Match the exact literal instruction pair and immutable provenance.
        litowner=root if not kind else TILEGET
        pairs=((144,148,0x17e3f0c),(160,164,0x17e8fc4)) if not kind else ((40,44,0x17f3ef4),)
        literals={}
        for off,ld,p in pairs:
            aw,lw=(int(bodies[litowner]["words"][x//4],16) for x in (off,ld))
            assert aw&0x9f00001f==0x90000008 and lw&0xffc003e0==0xbd400100
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            assert ((litowner+off)&~4095)+(imm<<12)+4*((lw>>10)&4095)==p
            raw=image.immutable(p,4);f=struct.unpack("<f",raw)[0]
            assert math.isfinite(f) and f>0
            literals[str(p)]=raw.hex()
        out[root]=dict(root=root,kind=kind,bodies=list(bodies.values()),bindings=list(bindings.values()),
                       calls=sorted(calls.items()),excluded=excluded,literals=literals,global_binding=proof)
    return out

def replay(d,seed):
    root=d["root"];kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    literals={int(p):bytes.fromhex(b) for p,b in d["literals"].items()}
    const=[struct.unpack("<f",literals[p])[0] for p in LITERAL[root]]
    global_va=d["global_binding"]["target_va"]
    app=bytearray(0x1048);logic=bytearray(0x100);world=bytearray(0xb0)
    regions={bias+global_va:APP.to_bytes(8,"little")}
    rd=set();wr=set();imm=set();expected={};result=0
    if not kind:
        threshold,divisor=const
        # Both disabled axes, individually enabled axes, both enabled,
        # initial anchor reset and finite near/far displacements.
        flags=mode%4;reset=int(mode in (5,6,7,13,14,15))
        tick=(0,1,-1,16,33,100,-120,250)[mode%8]
        scale=(0.,1.,-0.5,2.,0.25,1.5,-1.,4.)[mode%8]
        cx,cy=2.,-3.
        dx,dy=(f32(threshold*0.25),f32(threshold*0.125)) if mode<8 else (f32(threshold*2),0.)
        obj=bytearray((seed*19+i*7)&255 for i in range(SIZE))
        obj[0x1c]=flags&1;obj[0x1d]=(flags>>1)&1;obj[0x444]=reset
        fp(obj,0x20,scale);fp(obj,0x43c,f32(cx+dx));fp(obj,0x440,f32(cy+dy))
        put(app,0x1e8,tick&0xffffffff,4)
        regions[OBJ]=bytes(obj);regions[POINT]=struct.pack("<2f",cx,cy);expected[OBJ]=bytearray(obj)
        def read(off,n):rd.update(span(OBJ+off,n))
        def write(off,data):
            expected[OBJ][off:off+len(data)]=data;wr.update(span(OBJ+off,len(data)))
        read(0x1c,1)
        if not flags&1:read(0x1d,1)
        if flags:
            read(0x444,1);rd|=span(POINT,8)|span(bias+global_va,8)|span(APP+0x1e8,4)
            if reset:write(0x43c,regions[POINT]);write(0x444,b"\0")
            read(0x43c,8)
            dx=f32(fg(expected[OBJ],0x43c)-cx);dy=f32(fg(expected[OBJ],0x440)-cy)
            length=f32(math.sqrt(f32(f32(dx*dx)+f32(dy*dy))))
            imm.add(LITERAL[root][0])
            if length<=threshold:
                imm.add(LITERAL[root][1]);read(0x20,4);read(0x1c,1);read(0x1d,1)
                factor=f32(f32(float(tick)/divisor)*scale)
                if flags&1:write(0x24,struct.pack("<f",f32(dx*factor)))
                if flags&2:write(0x28,struct.pack("<f",f32(factor*dy)))
            write(0x43c,regions[POINT])
        args=[OBJ,POINT]
        inputs=[root,seed,kind,tick&0xffffffff,bits(threshold),bits(divisor),bits(cx),bits(cy),*obj]
    else:
        mul=const[0];width=4;height=3
        # Select interior, edge, outside and negative positions. Binary32
        # arithmetic is deliberately bounded away from integer overflow.
        x,y=((0.,0.),(31.,31.),(32.,32.),(63.5,63.5),(96.,64.),(127.,95.),
             (128.,0.),(0.,96.),(-1.,0.),(0.,-1.),(-16.,-16.),(24.,80.),
             (64.,32.),(96.,96.),(160.,40.),(1.,1.))[mode]
        a=(f32(x-4),f32(y-2));b=(f32(x+4),f32(y+2)) if kind==1 else (8.,4.)
        obj=bytearray((seed*19+i*7)&255 for i in range(0x1c80 if kind==1 else 0x40))
        off=0x1c58 if kind==1 else 8
        obj[off:off+16]=struct.pack("<4f",*a,*b);regions[OBJ]=bytes(obj)
        put(app,0xa08,LOGIC);put(logic,0xf0,WORLD)
        put(world,0x80,width,4);put(world,0x84,height,4);put(world,0x90,TILES)
        regions[LOGIC]=bytes(logic);regions[WORLD]=bytes(world);regions[TILES]=bytes(width*height*0x98)
        rd|=span(OBJ+off,16)|span(bias+global_va,8)|span(APP+0xa08,8)|span(LOGIC+0xf0,8)
        center=tuple(f32(f32(a[i]+b[i])*0.5) if kind==1 else f32(a[i]+f32(f32(f32(a[i]+b[i])-a[i])*0.5)) for i in range(2))
        if center[0]>=0 and center[1]>=0:
            imm.add(LITERAL[root][0])
            ix,iy=(int(f32(v*mul)) for v in center);assert 0<=ix<0x80000000 and 0<=iy<0x80000000
            rd|=span(WORLD+0x80,4)
            if ix<width:
                rd|=span(WORLD+0x84,4)
                if iy<height:rd|=span(WORLD+0x90,8);result=TILES+0x98*(iy*width+ix)
        args=[OBJ]
        inputs=[root,seed,kind,width,height,TILES,bits(mul),*map(bits,(*a,*b))]
    regions[APP]=bytes(app)
    expected={**{p:b for p,b in regions.items()},**expected}
    raw={b["va"]:b"".join(int(w,16).to_bytes(4,"little") for w in b["words"]) for b in d["bodies"]}
    closure={v:b for v,b in raw.items() if v!=root}
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"]);slots={gs.GOT:global_va}
    for v,r in bindings.items():
        closure[v]=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"]);slots[r["slot_va"]]=r["target_va"]
    u,trace,fpsr,reads,writes,im,tls,slot_reads=mc.execute(root,raw[root],seed,args,regions,rd,rd,wr,wr,
        {bias+p:b for p,b in literals.items()},closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and tls==list(range(0x28,0x30))
    assert {p for p,_ in im}==set().union(*(span(p,4) for p in imm))
    assert not set(trace)&{e["owner"]+e["offset"] for e in d["excluded"]}
    expected_slots={r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)}
    if kind or (not kind and flags):expected_slots|=span(gs.GOT,8)
    assert slot_reads==sorted(expected_slots)
    code={i.address:(v,i.mnemonic,i.op_str) for v,b in {root:raw[root],**closure}.items() for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,v)}
    returns=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,op,args=code[pc]
        if op in ("b","bl"):
            assert nxt==int(args[1:],0)
            if op=="bl":assert calls[pc]==nxt;returns.append(bias+pc+4)
        elif op=="ret":assert returns and nxt+bias==returns.pop()
        elif op=="br":assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert nxt in (pc+4,int(args.rsplit("#",1)[1],0))
        else:assert nxt==pc+4
    assert not returns
    assert all(bytes(u.mem_read(p,len(b)))==bytes(expected[p]) for p,b in regions.items())
    if not kind:output=list(bytes(u.mem_read(OBJ,SIZE)))
    else:
        actual=u.reg_read(mc.ac.UC_ARM64_REG_X0);assert actual==result
        output=[actual]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=reads,writes=writes,immutable=im,tls=tls,slot_reads=slot_reads,trace=trace,fpsr=fpsr)

def generate(a):
    data=a.elf.read_bytes()
    game=json.loads(pinned(a.inspection,GAME_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29074
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models=derive(data,native,game);a.out.mkdir();cases=[]
    with (a.out/"background_tile_geometry_fixtures.txt").open("w") as f:
        f.write("gt403-background-tile-geometry-v1\n")
        for root,d in sorted(models.items()):
            for seed in range(CASES):
                e=replay(d,seed);cases.append(e);print(*(f"{v:x}" for v in e["inputs"]+e["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16660023881,models=list(models.values()),
                cases=cases,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"background_tile_geometry_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
