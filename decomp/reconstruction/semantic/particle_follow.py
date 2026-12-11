#!/usr/bin/env python3
"""Exact particle-follow callable construction with fresh capture allocation.
Original constructor/new/PLT instructions execute; only malloc response is
synthetic. FDE identities prove stored code addresses, not callable lifetime
or manager/invoker behavior. All captured words and untouched bytes checked.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import world_list_removal as wl
CASES=32
CATALOG=16544917879
INSPECTION=16542117684
ROOTS={0xfb80c8:("FollowPlayerPunchingCapture",0),0xfb8158:("FollowPlayerCapture",1),0xfb81dc:("FollowOwnerCapture",2)}
SPECS=((0xfbac88,0xfbac2c,0xfb811c,40),(0xfbad9c,0xfbad50,0xfb81a4,32),(0xfbaeb8,0xfbae54,0xfb8228,32))
NEW=0x1778ac4
NEW_PLT=0x967e70
MALLOC_PLT=0x954260
OUT=0x700100
POINT=0x800100
FRESH=0x900100
span,put,get=gs.span,gs.put,gs.get
_cache=None
def code_pointer_proof(image):
    global _cache
    if _cache is not None and _cache[0] is image:return _cache[1]
    text,symbols=mc.IMAGE_SYMBOLS
    ranges,_=wl.ind.eh_frame_ranges(image.data,wl.ind.elf_sections(image.data))
    proof={}
    for kind,(manager,invoker,site,size) in enumerate(SPECS):
        root=list(ROOTS)[kind]
        n,=set(n for n,_ in symbols[root])
        assert root<=site<site+24<=root+n
        words=struct.unpack("<5I",image.file_bytes(site+4,20))
        for j,target in enumerate((invoker,manager)):
            at=site+4+4*j;adr=words[j];add=words[j+2];reg=8+j
            assert adr&0x9f00001f==0x90000000|reg
            assert add&0xffc003ff==0x91000000|(reg<<5)|reg
            delta=mc.lift.sign_value(((adr>>5)&0x7ffff)<<2|((adr>>29)&3),21)
            assert (at&-4096)+(delta<<12)+((add>>10)&0xfff)==target
        for target in (manager,invoker):
            records=[x for x in ranges if x["start_va"]==target]
            assert records and len({(x["size"],x["pointer_encoding"],x["augmentation"]) for x in records})==1
            n=records[0]["size"];assert 4<=n<=4096 and n%4==target%4==0
            assert text[3]<=target<target+n<=text[3]+text[5]
            assert not any(v<target+n and target<v+max(1,s) for v,entries in symbols.items() for s,_ in entries)
            assert not any(x["start_va"]!=target and x["start_va"]<target+n and target<x["start_va"]+x["size"] for x in ranges)
            blob=image.file_bytes(target,n);seg=image.segment(target,n)
            assert blob is not None and seg is not None and seg not in image.unknown_relocation_segments and not image.overlaps_reloc(target,n)
            proof[target]=dict(start_va=target,size=n,body_sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)],fde_records=len(records),pointer_encoding=records[0]["pointer_encoding"],augmentation=records[0]["augmentation"])
    _cache=(image,proof);return proof
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);manager,invoker,site,size=SPECS[kind]
    proof=code_pointer_proof(image)
    avatar=bytearray((i*13+seed*17)&255 for i in range(0x2600))
    ident=[0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe][seed%8]
    flip=[0,1,2,255][seed//2%4]
    # Captured float/vector bytes are copied, never numerically transformed.
    scale=(0x3f800000+seed*0x10000)|((0xbf800000+seed*0x20000)<<32)
    pos=(0x80000000 if seed&1 else 0x7fc12345)|((0x40000000+seed*313)<<32)
    offset=(0x3e800000+seed*0x1000)|((0x80000000 if seed&2 else 0)<<32)
    target=(0xff800000 if seed&4 else 0)|((0x3f000000+seed*0x10000)<<32)
    put(avatar,0x1c7e,flip,1);put(avatar,0x2500,ident);put(avatar,0x223c,scale,8);put(avatar,0x1c48,pos,8);put(avatar,0x1dec,target,8)
    out=struct.pack("<4Q",*[0x123456789abcdef0+seed*17+i*0x101010101010101 for i in range(4)])
    fresh=FRESH+seed*0x1000
    capture=bytes((i*19+seed*11)&255 for i in range(size))
    regions={gs.OBJ:bytes(avatar),POINT:offset.to_bytes(8,"little"),OUT:out,fresh:capture}
    expected=dict(regions);expected[OUT]=struct.pack("<4Q",fresh,get(out,8,8),bias+manager,bias+invoker)
    packed=((0xffffffff00000000 if flip else 0x100000000)|ident)
    words=[packed,scale,pos,offset]+([target] if kind==0 else [])
    expected[fresh]=struct.pack("<"+"Q"*len(words),*words)
    read=span(gs.OBJ+0x1c7e,1)|span(gs.OBJ+0x2500,4)|span(gs.OBJ+0x223c,8)|span(gs.OBJ+0x1c48,8)|span(POINT,8)
    if kind==0:read|=span(gs.OBJ+0x1dec,8)
    write=span(fresh,size)|span(OUT,8)|span(OUT+16,16)
    d=mc.STUBS[NEW_PLT];m=mc.STUBS[MALLOC_PLT]
    assert d["kind"]=="defined_plt" and d["target_va"]==NEW and d["symbol"]=="_Znwm"
    assert m["kind"]=="import_plt" and m["target_va"]==0 and m["symbol"]=="malloc"
    new=image.file_bytes(NEW,112);assert {n for n,_ in mc.IMAGE_SYMBOLS[1][NEW]}=={112}
    assert hashlib.sha256(new).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
    for at,dest in ((site,NEW_PLT),(0x1778adc,MALLOC_PLT)):
        w,=struct.unpack("<I",image.file_bytes(at,4))
        assert w&0xfc000000==0x94000000 and at+4*mc.lift.sign_value(w&0x3ffffff,26)==dest
    ep=0x21000000+MALLOC_PLT;assert image.segment(ep,4) is None
    bindings={NEW_PLT:d,MALLOC_PLT:m}
    slots={d["slot_va"]:NEW,m["slot_va"]:ep}
    closure={NEW:new,**{v:b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]) for v,rec in bindings.items()}}
    plan=[(NEW,0x1778adc,MALLOC_PLT,0x1778ae0,size,fresh)]
    args=[gs.OBJ,POINT,0,0,0,0,0,0,OUT]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,args,regions,read,read,write,write,{},closure,slots,qargs={},heap_boundary=({ep:m},plan))
    assert not imm and not tls and fpsr==0
    bodies={root:raw,**closure}
    code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP]
    assert trace[0]==root and set(bodies)<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            assert owner in bindings and pc==owner+12 and nxt==(ep if owner==MALLOC_PLT else NEW)
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and len(events)==1 and events[0]["argument"]==size and events[0]["response"]==fresh
    assert not {manager,invoker}&set(trace)
    for at,blob in expected.items():assert bytes(u.mem_read(at,len(blob)))==blob,(hex(root),seed,at)
    result=list(struct.unpack("<4Q",bytes(u.mem_read(OUT,32))))+list(struct.unpack("<"+"Q"*(size//8),bytes(u.mem_read(fresh,size))))
    pad=0x123456789abcdef0+seed
    if kind!=0:result.append(pad)
    result.append(events[0]["argument"])
    vals=[root,seed,kind,fresh,ident,flip,scale,pos,offset,target,bias,get(out,8,8),pad,get(out,0,8),get(out,16,8)]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        inputs=vals,result=result,heap_import_events=events,bindings=[bindings[v] for v in sorted(bindings)],
        fde_dependencies=[proof[manager],proof[invoker]],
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
    with (a.out/"particle-follow-fixtures.txt").open("w") as f:
        f.write("gt403-particle-follow-v1\n")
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
            accepted.append(dict(**r,model="ParticleFollowModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact follow callable captures, original new wrapper with successful synthetic malloc response, FDE-proven stored code pointers not invoked, no callback lifetime or allocator internals")
    (a.out/"particle-follow-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    for at,p in code_pointer_proof(image).items():
        blob=image.file_bytes(at,p["size"]);ins=list(dis.disasm(blob,at));assert sum(i.size for i in ins)==p["size"]
        (a.out/f"{at:08x}.asm").write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
