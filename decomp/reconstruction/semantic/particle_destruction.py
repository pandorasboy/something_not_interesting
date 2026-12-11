#!/usr/bin/env python3
"""Exact bounded ParticleV2 and ParticleSystem destruction.
Original reverse array loops, original derived/base/settings destructors,
nonterminal shared references, ordered synthetic free only. No actual live
allocator, terminal virtual disposal, arbitrary receiver or concurrency.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_ownership as po
from type_layout import unique_defined,exact_pointer,raw as original_data
CASES=32
CATALOG=16548351307
INSPECTION=16549136148
ROOTS={0xfbb394:("DestroyParticleV2Bounded",0),0xbaab64:("DestroyParticleSystemBounded",1)}
V2=0xfbb394
SYSTEM=0xbaab64
BASE=0xb903a4
GOT=0x1dffd58
COOKIES=(0x700100,0x800100,0x900100)
CTRLS=(0xa00100,0xb00100,0xc00100)
STRIDES=(0x68,0x280,0x288)
PTR_OFF=(0x80,0x98,0xb0,0xe8,0xc0)
span,put,get=gs.span,gs.put,gs.get
def vtable_proof(image):
    vt=unique_defined(image,"_ZTV");name="_ZTV10ParticleV2"
    ptr=exact_pointer(image,GOT,{name:vt[name]});assert ptr is not None
    va=vt[name]["va"];assert original_data(image,va,8)==bytes(8)
    ti=unique_defined(image,"_ZTI");n="_ZTI10ParticleV2"
    header=exact_pointer(image,va+8,{n:ti[n]});assert header is not None
    assert va+8==30602216
    return dict(binding=ptr,header=header,va=va)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    meta=vtable_proof(image);vptr=bias+meta["va"]+16
    selector=po.selector_proof(image)
    counts=[(seed+i)%3 for i in range(3)] if kind else [0,0,0]
    cookies=[COOKIES[i] if kind and (counts[i] or (seed>>(i+1))&1) else 0 for i in range(3)]
    strong=[100+seed,200+seed,0x7ffffffe-seed]
    regions={};expected={};rd=set();wr=set();closure={};bindings={};slots={};plan=[];endpoints={};visits=[]
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def locate(at,n):
        choices=[base for base,b in expected.items() if base<=at and at+n<=base+len(b)]
        assert len(choices)==1;return choices[0],at-choices[0]
    def read(at,n):rd.update(span(at,n))
    def value(at,n):base,o=locate(at,n);return get(expected[base],o,n)
    def write(at,v,n):base,o=locate(at,n);put(expected[base],o,v,n);wr.update(span(at,n))
    def body(va):
        if va==root:return
        n,=set(n for n,_ in mc.IMAGE_SYMBOLS[1][va]);assert 4<=n<=468 and va+n<=mc.NEXT_START.get(va,va+n)
        b=image.file_bytes(va,n);assert b is not None
        closure[va]=b
    def stub(plt,name,target,external=False):
        rec=mc.STUBS[plt];assert rec["symbol"]==name and rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target)
        slots[rec["slot_va"]]=target;bindings[plt]=rec;closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
        else:body(target)
    def edge(at,dest,call):
        w,=struct.unpack("<I",image.file_bytes(at,4));assert w&0xfc000000==(0x94000000 if call else 0x14000000) and at+4*mc.lift.sign_value(w&0x3ffffff,26)==dest
    def free(ptr,ret,array=False):
        assert ptr in regions
        if array:stub(0x9a3450,"_ZdaPv",po.ARRAY_DELETE);edge(po.ARRAY_DELETE,po.DELETE_PLT,False)
        stub(po.DELETE_PLT,"_ZdlPv",po.DELETE);stub(po.FREE_PLT,"free",0x21000000+po.FREE_PLT,True)
        edge(po.DELETE,po.FREE_PLT,False)
        plan.append((po.DELETE,po.DELETE,po.FREE_PLT,ret,ptr,None))
    ob=bytearray((i*13+seed*17)&255 for i in range(0x280 if not kind else 0x40))
    if kind:
        for i,o in enumerate((8,0x18,0x20)):put(ob,o,cookies[i]+8 if cookies[i] else 0,8)
    region(gs.OBJ,ob)
    for i,at in enumerate(CTRLS):
        b=bytearray((j*19+seed+i)&255 for j in range(32));put(b,8,strong[i]);put(b,12,7);region(at,b)
    for i,c in enumerate(cookies):
        if c:
            b=bytearray((j*11+seed*7)&255 for j in range(8+counts[i]*STRIDES[i]));put(b,0,counts[i],8);region(c,b)
    elements=[]
    # initialize before replay, keeping array cookies and elements in the same
    # region so original delete[] relinquishes the actual entire array.
    for i in range(4):
        k=i//2
        present=(not kind and i==0) or (kind and i%2<counts[k+1])
        if not present:elements.append([0,k,0,*([0]*15)]);continue
        at=gs.OBJ if not kind else cookies[k+1]+8+(i%2)*STRIDES[k+1]
        base,o=locate(at,STRIDES[k+1]);b=expected[base]
        oldvt=0x123456780000+i*0x100+seed;put(b,o,oldvt,8)
        own=[]
        for j,off in enumerate(PTR_OFF if k==0 else (0xf8,)):
            p=0x2000100+i*0x100000+j*0x10000 if (seed+i+j)%3 else 0
            put(b,o+off,p,8);own.append(p)
            if p:region(p,bytes((l*7+seed)&255 for l in range(48)))
        own+=([0]*(5-len(own)))
        vec=[];lens=[];ctrl=[];settings=0x68 if k==0 else 0xa0
        for j,off in enumerate((0x1a8,0x190)):
            n=(seed+i+j)%4;p=0x3000100+i*0x100000+j*0x10000 if n or seed&1 else 0
            put(b,o+settings+off,p,8);put(b,o+settings+off+8,p+16*n,8);put(b,o+settings+off+16,p+48 if p else 0,8)
            vec.append(p);lens.append(n);indices=[(seed+i+j+l)%4 for l in range(3)];ctrl.extend(indices)
            if p:
                d=bytearray(48)
                for l,idx in enumerate(indices):put(d,l*16,0x12340000+l,8);put(d,l*16+8,CTRLS[idx-1] if idx else 0,8)
                region(p,d)
        elements.append([at,k,oldvt,*own,*vec,*lens,*ctrl])
    # Commit fixture construction as initial bytes.
    regions={at:bytes(b) for at,b in expected.items()}
    if any(e[0] and e[1]==0 for e in elements):region(bias+GOT,struct.pack("<Q",bias+meta["va"]))
    if any(e[0] and any(e[10:12]) for e in elements):region(bias+po.GOT,struct.pack("<Q",bias+0x25000000 if seed&1 else 0))
    def destroy(i,ret):
        e=elements[i];at,k,oldvt=e[:3];own=e[3:8];vec=e[8:10];lens=e[10:12];ctrl=e[12:]
        visits.append(at)
        if k==0:
            read(bias+GOT,8);write(at,vptr,8)
            for j,(p,off,site) in enumerate(zip(own,PTR_OFF,(0xfbb3bc,0xfbb3cc,0xfbb3dc,0xfbb3f0,0xfbb400))):
                read(at+off,8)
                if p:edge(site,0x9a3450,True);free(p,site+4,True);write(at+off,0,8)
            stub(0x99cbb0,"_ZN16ParticleSettingsD2Ev",po.SETTINGS);edge(0xfbb40c,0x99cbb0,True)
            stub(0x992770,"_ZN8ParticleD2Ev",BASE);edge(0xfbb41c,0x992770,False)
            settings=at+0x68;settings_ret=0xfbb410
        else:
            read(at+0xf8,8)
            if own[0]:edge(0xf1bd00,0x9a3450,True);free(own[0],0xf1bd04,True);write(at+0xf8,0,8)
            stub(0x99cbb0,"_ZN16ParticleSettingsD2Ev",po.SETTINGS);edge(0xf1bd14,0x99cbb0,False)
            settings=at+0xa0;settings_ret=ret
        for j,off in enumerate((0x1a8,0x190)):
            read(settings+off,16);p=vec[j];n=lens[j]
            if n:read(bias+po.GOT,8)
            for l in range(n):
                read(p+16*l+8,8);idx=ctrl[3*j+l]
                if idx:
                    c=CTRLS[idx-1]+8;read(c,4);v=value(c,4);assert v>1;write(c,v-1,4)
            if p:
                site=0xf1bbf0 if j==0 else 0xf1bccc
                edge(site,po.DELETE_PLT,j==0);free(p,site+4 if j==0 else settings_ret)
    if not kind:destroy(0,mc.STOP-bias)
    else:
        for a,off in enumerate((8,0x18,0x20)):
            read(gs.OBJ+off,8)
            if not cookies[a]:continue
            read(cookies[a],8)
            callsite=(0xbaab9c,0xbaabd8,0xbaac14)[a];free_site=(0xbaabac,0xbaabe8,0xbaac24)[a]
            if counts[a]:
                plt,name,target=((0x946b20,"_ZN8ParticleD1Ev",BASE),(0x935b50,"_ZN10ParticleV2D1Ev",V2),(0x9850d0,"_ZN15ParticleEmitterD1Ev",0xf1bce4))[a]
                stub(plt,name,target);edge(callsite,plt,True)
                if a:
                    for j in reversed(range(counts[a])):destroy((a-1)*2+j,callsite+4)
            edge(free_site,0x9a3450,True);free(cookies[a],free_site+4,True);write(gs.OBJ+off,0,8)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[gs.OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert not imm and not tls and fpsr==0
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    if kind:assert trace.count(V2)==counts[1] and trace.count(0xf1bce4)==counts[2] and trace.count(BASE)==counts[0]+counts[1]
    freed=[e["argument"] for e in events];assert freed==[p[4] for p in plan] and len(freed)<=35
    actual=[get(bytes(u.mem_read(gs.OBJ+o,8)),0,8) if kind else 0 for o in (8,0x18,0x20)]
    actual += [get(bytes(u.mem_read(at+8,4)),0) for at in CTRLS]
    for e in elements:
        at,k=e[:2]
        actual += ([get(bytes(u.mem_read(at,8)),0,8)]+[get(bytes(u.mem_read(at+o,8)),0,8) for o in (PTR_OFF if k==0 else (0xf8,))]+([0]*4 if k else [])) if at else [0]*6
    actual += [len(freed),*freed,*([0]*(35-len(freed)))]
    vals=[root,seed,kind,vptr,*cookies,*counts,*strong,*[v for e in elements for v in e]]
    assert len(vals)==13+4*18 and len(actual)==66
    return vals+actual,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,selector=selector,vtable=meta,inputs=vals,result=actual,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23665
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-destruction-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==10
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-destruction-fixtures.txt").open("w") as f:
        f.write("gt403-particle-destruction-v1\n")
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
            accepted.append(dict(**r,model="ParticleDestructionModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded ParticleV2 and ParticleSystem destruction with reverse array cookies, exact vtable and original nested destructors, surviving shared owners, ordered synthetic free only")
    (a.out/"particle-destruction-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
