#!/usr/bin/env python3
"""Original particle settings/emitter destructor with nonterminal shared retains.
Positive surviving external owners; original delete wrappers, ordered external
free responses only; no disposal, arbitrary virtual calls or live heap claims.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
from type_layout import relocation
CASES=32
CATALOG=16544917879
INSPECTION=16542117684
ROOTS={0xf1bb10:("DestroySettingsNonterminal",0),0xf1bce4:("DestroyEmitterNonterminal",1)}
SETTINGS=0xf1bb10
ARRAY_DELETE=0x1776dcc
DELETE=0x1776dc8
SETTINGS_PLT=0x99cbb0
ARRAY_PLT=0x9a3450
DELETE_PLT=0x96c880
FREE_PLT=0x94dac0
GOT=0x1dfad80
VECTORS=(0x700100,0x800100)
CTRLS=(0x900100,0xa00100,0xb00100)
ARRAY=0xc00100
span,put,get=gs.span,gs.put,gs.get
def selector_proof(image):
    r=relocation(image,GOT);assert r and r.kind==1025 and r.addend==0
    s=image.symbols[r.symbol];assert s["name"]=="pthread_create" and s["section"]==0 and s["va"]==0
    return dict(relocation=gs.asdict(r),symbol=s,domain="synthetic_nonzero_or_zero_uninvoked_selector")
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    ob=bytearray((i*13+seed*17)&255 for i in range(0x288 if kind else 0x1c0))
    settings=0xa0 if kind else 0
    counts=[9+seed,17+seed*3,0x7ffffffe-seed]
    lens=[seed%4,(seed//4)%4]
    ptrs=[VECTORS[i] if lens[i] or (seed>>(i+3))&1 else 0 for i in range(2)]
    # First destruction order is +0x1a8 then +0x190.
    indices=[[((seed+i+j*2)%4) for i in range(3)] for j in range(2)]
    array=ARRAY if kind and seed%3!=0 else 0
    regions={};expected={};rd=set();wr=set();closure={};bindings={};slots={};plan=[];endpoints={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def body(va,size,digest):
        b=image.file_bytes(va,size);assert hashlib.sha256(b).hexdigest()==digest
        assert {n for n,_ in mc.IMAGE_SYMBOLS[1][va]}=={size}
        if va!=root:closure[va]=b
    def stub(va,name,target,external=False):
        rec=mc.STUBS[va];assert rec["symbol"]==name and rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target)
        slots[rec["slot_va"]]=target;bindings[va]=rec;closure[va]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
    def edge(at,dest,call):
        w,=struct.unpack("<I",image.file_bytes(at,4));assert w&0xfc000000==(0x94000000 if call else 0x14000000) and at+4*mc.lift.sign_value(w&0x3ffffff,26)==dest
    def free_plan(ptr,ret):
        body(DELETE,4,"3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab")
        stub(DELETE_PLT,"_ZdlPv",DELETE);stub(FREE_PLT,"free",0x21000000+FREE_PLT,True)
        edge(DELETE,FREE_PLT,False)
        plan.append((DELETE,DELETE,FREE_PLT,ret,ptr,None))
    body(SETTINGS,468,"f538ab44f1845ccbde3a91f0b9caad24d0b1175e6d3c2b059e1a3f935783e9ce")
    if kind:
        put(ob,0xf8,array,8);rd|=span(gs.OBJ+0xf8,8)
        stub(SETTINGS_PLT,"_ZN16ParticleSettingsD2Ev",SETTINGS);edge(0xf1bd14,SETTINGS_PLT,False)
        if array:
            region(array,bytes((i*7+seed)&255 for i in range(48)))
            body(ARRAY_DELETE,4,"113fcaa7ad631993678e1fb0e2fa92ed8d551cb33d3acf19c893a52d9a542d40")
            stub(ARRAY_PLT,"_ZdaPv",ARRAY_DELETE);edge(0xf1bd00,ARRAY_PLT,True);edge(ARRAY_DELETE,DELETE_PLT,False)
            free_plan(array,0xf1bd04);wr|=span(gs.OBJ+0xf8,8)
    for i,at in enumerate(CTRLS):
        b=bytearray((j*19+seed*11+i)&255 for j in range(32));put(b,8,counts[i]);put(b,12,1+seed%7);region(at,b)
    for j,off in enumerate((0x1a8,0x190)):
        p=ptrs[j];n=lens[j];off+=settings
        put(ob,off,p,8);put(ob,off+8,p+16*n,8);put(ob,off+16,p+48 if p else 0,8)
        rd|=span(gs.OBJ+off,16)
        if p:
            b=bytearray((i*31+seed*7)&255 for i in range(48))
            for i in range(3):
                idx=indices[j][i];put(b,16*i,0x1234567800+i*0x100,8);put(b,16*i+8,CTRLS[idx-1] if idx else 0,8)
            region(p,b)
            if n:
                rd|=span(bias+GOT,8)
                for i in range(n):
                    rd|=span(p+16*i+8,8);idx=indices[j][i]
                    if idx:
                        at=CTRLS[idx-1];rd|=span(at+8,4);wr|=span(at+8,4)
                        c=get(expected[at],8);assert c>1;put(expected[at],8,c-1)
            site=0xf1bbf0 if j==0 else 0xf1bccc
            edge(site,DELETE_PLT,j==0);free_plan(p,0xf1bbf4 if j==0 else mc.STOP-bias)
    region(gs.OBJ,ob)
    if array:put(expected[gs.OBJ],0xf8,0,8)
    if any(lens):
        region(bias+GOT,((bias+0x25000000) if seed&1 else 0).to_bytes(8,"little"))
    selector=selector_proof(image)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[gs.OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert not imm and not tls and fpsr==0
    for at,blob in expected.items():assert bytes(u.mem_read(at,len(blob)))==blob,(hex(root),seed,at)
    bodies={root:raw,**closure};code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    assert trace[0]==root and set(bodies)<=set(trace)
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    freed=[e["argument"] for e in events]
    assert freed==([array] if array else [])+[p for p in ptrs if p]
    result=[get(bytes(u.mem_read(at+8,4)),0) for at in CTRLS]+[len(freed),*freed,*([0]*(3-len(freed))),get(bytes(u.mem_read(gs.OBJ+0xf8,8)),0,8) if kind else 0]
    vals=[root,seed,kind,*counts,lens[0],0,lens[1],array,ptrs[0],0,ptrs[1],0,*indices[0],*indices[1]]
    assert len(vals)==20 and len(result)==8
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
      bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,selector=selector,inputs=vals,result=result,
      closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())])

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23659
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-handle-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-ownership-fixtures.txt").open("w") as f:
        f.write("gt403-particle-ownership-v1\n")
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
            accepted.append(dict(**r,model="ParticleOwnershipModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized particle settings two vectors up to three entries each, nonterminal shared control releases, optional emitter array deletion, ordered external free only, no arbitrary virtual destruction")
    (a.out/"particle-ownership-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
