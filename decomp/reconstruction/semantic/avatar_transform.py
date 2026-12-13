#!/usr/bin/env python3
"""Avatar transform and local-scale normal paths; bounded finite inputs.
Exact original conversion/multiply/length bodies, local JUMP_SLOT bindings,
hidden x8 results and initialized TLS guard. No exceptional FP or unwind.
The RB-tree FDE inspection is separate negative/extent evidence, not coverage.
"""
import argparse,csv,hashlib,json,pathlib,re,struct,subprocess,traceback
import game_render_state_models as gm
import game_render_state_inspection as gi
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
import http_default_construction as hd
from scalar_state_dispose import mc,span,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

WORLD=0xfcf7d4
LOCAL=0xfcf848
MAT4=0x9f7d48
MAT3=0x9f26e0
MUL=0x9f2b78
LENGTH=0xa01494
ROOTS={WORLD:0,LOCAL:1}
GRAPH={WORLD:{48:MAT4,60:MAT3,72:MUL},LOCAL:{64:LENGTH,92:LENGTH}}
DEAD={WORLD:{112:"__stack_chk_fail"},LOCAL:{136:"__stack_chk_fail"},MUL:{264:"__stack_chk_fail"},LENGTH:{36:"sqrtf"}}
OBJ=0x800100
A=0xa00100
B=0xb00100
OUT=0xc00100
CASES=32
CATALOG=16661917502
SUMMARY_SHA="62ba308b4617d4fa5a1b5743f6d11780114bfc6d4437511d04c538a5fe91d27f"
INVENTORY_SHA="27bfe42790f183504edf9964ebd79c88a068e025deeabec712b60240fc4b7ffb"

def digest(b):return hashlib.sha256(b).hexdigest()
def latest(path):
    s=tc.af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==mc.lift.SHA and s["unique_modeled_dynamic_starts"]==27984
    inv=path/"native-functions.tsv";assert digest(inv.read_bytes())==INVENTORY_SHA
    with inv.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}

def derive(data,rank,prior,current,inspection):
    assert digest(data)==mc.lift.SHA
    # Re-derive the historical inspection against its own pinned inventory.
    assert gm.canon(gi.scan(data,rank,prior))=={k:v for k,v in inspection.items() if k!="avatar_initializer_list"}
    image,text,symbols=rb.sd.setup(data)
    literal=inspection["avatar_initializer_list"]
    assert literal["va"]==0x180e940 and bytes(literal["bytes"])==image.immutable(0x180e940,72)
    p=rb.Proof(image,text,symbols,rank,current)
    rows={r["va"]:r for r in inspection["bodies"]};raw={};bindings={};edges={}
    for v in (*ROOTS,MAT4,MAT3,MUL,LENGTH):
        r=rows[v];b=p.exact(r);raw[v]=b
        assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        if v in ROOTS:p.new(r)
        else:assert current[v]["machine_lift"] or current[v]["semantic_model"]
        active=GRAPH.get(v,{})
        assert set(active)|set(DEAD.get(v,{}))=={e["offset"] for e in r["edges"]}
        for off,target in active.items():
            rec=p.binding(r,b,off)
            assert rec["target_va"]==target and rec["symbol"] in [a for _,a in symbols[target]]
            at=rec["branch_va"];stub=image.file_bytes(at,16)
            assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if at in raw:assert raw[at]==stub
            raw[at]=stub;bindings[at]=rec;edges[v+off]=rec
        for off,name in DEAD.get(v,{}).items():
            e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
            w,=struct.unpack_from("<I",b,off)
            assert w&0x7c000000==0x14000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert rec==mc.STUBS[e["target"]] and rec["kind"]=="import_plt" and rec["symbol"]==name
    desc={v:dict(kind=k,hidden_result_register=8,closure=sorted(set(GRAPH[v].values())),excluded_sites=sorted(vv+off for vv in (v,*set(GRAPH[v].values())) for off in DEAD.get(vv,{}))) for v,k in ROOTS.items()}
    desc[LOCAL]["component_offsets"]=[[0x30,0x3c],[0x34,0x40]]
    return desc,raw,rows,dict(edges=edges,bindings=bindings,dependencies=[rows[v] for v in (MAT4,MAT3,MUL,LENGTH)])

def words(blob):return list(struct.unpack("<"+"I"*(len(blob)//4),blob))
def pack(values):return struct.pack("<"+"f"*len(values),*values)
def fixture(va,d,seed,raw,s):
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    obj=bytearray((seed*19+i*7)&255 for i in range(0x80))
    if va==WORLD:
        a=[((i*7+mode*3+(i//3)*2)%13-6)/2 for i in range(9)]
        b=[((i*3+mode*7+(i//3)*4)%11-5)/2 for i in range(9)]
        if mode==0:a=[1,0,0,0,1,0,0,0,1]
        if mode==1:b=[1,0,0,0,1,0,0,0,1]
        if mode==2:a=[0]*9
        if mode==3:b=[0]*9
        regions={OBJ:bytes(obj),A:pack(a),B:pack(b),OUT:bytes([0xa7])*36}
        args=[OBJ,A,B,0,0,0,0,0,OUT]
        rd=span(A,36)|span(B,36)|span(OUT,36);wr=span(OUT,36)
        inputs=words(pack(a))+words(pack(b))
    else:
        pairs=[(3,4),(-5,12),(0,0),(-8,-15),(7,24),(0,-9),(6,-8),(1,1),(2,3),(0.5,-0.75),(1.25,2.5),(-2.75,4.125),(9,40),(20,-21),(-0.5,0),(0,2)]
        a=pairs[mode];b=pairs[(mode*5+3)%len(pairs)]
        for off,x in zip((0x30,0x3c,0x34,0x40),(*a,*b)):obj[off:off+4]=pack([x])
        regions={OBJ:bytes(obj),OUT:bytes([0xa7])*8}
        args=[OBJ,0,0,0,0,0,0,0,OUT]
        rd=set().union(*(span(OBJ+off,4) for off in (0x30,0x3c,0x34,0x40)));wr=span(OUT,8)
        inputs=words(pack((*a,*b)))
    closure={v:raw[v] for v in d["closure"]};slots={};bindings={}
    for off,target in GRAPH[va].items():
        rec=s["edges"][va+off];at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec;slots[rec["slot_va"]]=target
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and tls==list(range(0x28,0x30)) and reads==sorted(rd) and writes==sorted(wr)
    assert fpsr in (0,16) and (va!=WORLD or fpsr==0)
    assert not set(trace)&set(d["excluded_sites"])
    assert all(trace.count(v)==(2 if va==LOCAL else 1) for v in d["closure"])
    assert slot_reads==sorted({r["slot_va"]+i for r in bindings.values() for i in range(8)})
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:
                assert s["edges"][pc]["branch_va"]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    for at,blob in regions.items():
        if at!=OUT:assert bytes(u.mem_read(at,len(blob)))==blob
    out=words(bytes(u.mem_read(OUT,len(regions[OUT]))))
    return [va,seed,d["kind"],*inputs,*out],dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,fpsr=fpsr,inputs=inputs,result=out)

def tree_inspection(elf,data,inspection):
    # Direct non-dynamic target; independently locate the exact FDE, never
    # assume a Ghidra body or grant dynamic coverage to the dependency.
    target=0x17a7620;image=gi.Image(data);text,symbols=mc.lift.read_elf(data)
    assert digest(data)==mc.lift.SHA and not image.textrel and target not in symbols
    caller,=[r for r in inspection["bodies"] if r["va"]==0xfcf4ec]
    raw=image.file_bytes(caller["va"],caller["size"]);assert digest(raw)==caller["body_sha256"]
    e,=[e for e in caller["edges"] if e["target"]==target and e["binding"] is None]
    w,=struct.unpack_from("<I",raw,e["offset"])
    assert w&0xfc000000==0x94000000 and e["site"]+4*mc.lift.sign_value(w&0x3ffffff,26)==target
    frames=subprocess.check_output(["readelf","--debug-dump=frames",str(elf)],text=True)
    records=[(int(a,16),int(b,16)) for a,b in re.findall(r"FDE[^\n]*pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)",frames)]
    matches=[(a,b) for a,b in records if a<=target<b]
    assert len(matches)==1 and matches[0][0]==target,matches
    start,end=matches[0]
    assert 4<=end-start<=4096 and start%4==end%4==0 and text[3]<=start<end<=text[3]+text[5]
    assert not any(start<b and a<end for a,b in records if (a,b)!=(start,end))
    assert not any(v<end and start<v+n for v,entries in symbols.items() for n,_ in entries if n)
    body=image.file_bytes(start,end-start)
    asm=[dict(offset=i.address-start,mnemonic=i.mnemonic,operands=i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(body,start)]
    assert len(asm)*4==len(body)
    edges=[]
    for i,(w,) in enumerate(struct.iter_unpack("<I",body)):
        pc=start+i*4
        if w&0x7c000000==0x14000000:
            dest=pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if not start<=dest<end:edges.append(dict(site=pc,target=dest,binding=mc.STUBS.get(dest)))
        elif w&0xfffffc1f in (0xd61f0000,0xd63f0000):edges.append(dict(site=pc,indirect=True,register=(w>>5)&31))
    return dict(va=target,extent=[start,end],extent_source="unique_eh_frame_FDE",body_sha256=digest(body),words=[f"{v:08x}" for v in words(body)],asm=asm,caller=e,external_edges=edges,coverage_credit=0)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    inspection=tc.af.load_json(a.game/"game-render-state-inspection.json",gm.INSPECT_SHA)
    desc,raw,rows,shared=derive(data,rank,hd.current170(a.catalog),latest(a.latest),inspection)
    a.out.mkdir();models=[];rejected=[]
    try:tree=tree_inspection(a.elf,data,inspection)
    except Exception:tree=dict(va=0x17a7620,coverage_credit=0,diagnostic=traceback.format_exc())
    (a.out/"avatar-rb-tree-inspection.json").write_text(json.dumps(tree,separators=(",",":"))+"\n")
    with (a.out/"avatar-transform-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-transform-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="AvatarTransformModel::"+("GetWorldTransform","GetLocalScale")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,game_inspection_artifact=16660023881,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"avatar-transform-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected),tree_extent=tree.get("extent"),tree_rejection=tree.get("diagnostic"))))
    assert len(models)==2 and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","latest","inspection","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
