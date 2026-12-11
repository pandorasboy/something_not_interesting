#!/usr/bin/env python3
"""Two exact DronesPunch closure invocation models, with explicit captured pointers.

The relocated image address is a writable, relocation-free table pointer.
The table contents and all capture targets are initialized synthetic storage,
not original immutable constants or a reconstructed general std::function ABI.
"""
import argparse,csv,hashlib,json,pathlib,struct
import matrix_closure as mc
import game_state as gs
CASES=32
CATALOG=16520293223
INSPECTION=16517756256
GLOBAL=0x1f1c9b8
ROOTS={0x11ebdd8:("StartPunchParticleInvocation",0),0x11ebf00:("UpdatePunchParticleInvocation",1)}
def static_proof(image):
    seg=image.segment(GLOBAL,8);sec=image.section(GLOBAL,8)
    assert seg is not None and seg[4]&2 and not seg[4]&1
    assert sec is not None and image.sections[sec][2]&3==3 and not image.sections[sec][2]&4
    assert not image.overlaps_reloc(GLOBAL,8) and seg not in image.unknown_relocation_segments
    return dict(va=GLOBAL,size=8,segment=seg,section=image.names[sec],
        classification="synthetic_initialized_writable_table_pointer")
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    anydata=0x300100;capture=0x400100;out=0x500100;obj=0x600100
    base=0x700100;idx=0x800100;scale=0x900100;mul=0xa00100;extra=0xb00100
    first=0xc00100;second=0xd00100;table=0xe00100
    index=seed%8;count=[-17,-4,-1,0,1,3,7,123][seed//4%8]
    dyadic=lambda i: ((seed*7+i*13)%37-18)*0.125
    values=[gs.fbits(dyadic(i)) for i in range(10)]
    x,y,bx,by,mx,my,ex,ey,tx,ty=values
    words=[(seed*0x1020304+i*0x81234567)&gs.MASK for i in range(4)]
    olds=[(seed*0x20103+i*0xf1000101)&gs.MASK for i in range(4)]
    pack=lambda xs: b"".join(int(v).to_bytes(4,"little") for v in xs)
    ptrs=[first,second,obj,base,idx,mul,scale,extra] if kind==0 else [obj,base,idx,mul,scale,extra]
    body=bytearray(0x90);gs.put(body,0x3c,x);gs.put(body,0x40,y)
    target=bytearray((seed*11+i*17)&255 for i in range(0xa0))
    for off,v in zip((0x4c,0x50,0x7c,0x80),olds):gs.put(target,off,v)
    data=bytearray(pack([gs.fbits(dyadic(i+10)) for i in range(16)]))
    data[index*8:index*8+8]=pack([tx,ty])
    regions={anydata:capture.to_bytes(8,"little"),capture:b"".join(p.to_bytes(8,"little") for p in ptrs),
             out:bytes(target),obj:bytes(body),base:pack([bx,by]),idx:pack([index]),scale:pack([count&gs.MASK]),
             mul:pack([mx,my]),extra:pack([ex,ey]),bias+GLOBAL:table.to_bytes(8,"little"),table:bytes(data)}
    read=gs.span(anydata,8)|gs.span(capture,len(ptrs)*8)|gs.span(obj+0x3c,8)|gs.span(base,8)|gs.span(idx,4)|gs.span(scale,4)|gs.span(mul,8)|gs.span(extra,8)|gs.span(bias+GLOBAL,8)|gs.span(table+index*8,8)
    write=gs.span(out,8)
    if kind==0:
        regions[first]=pack(words[:2]);regions[second]=pack(words[2:])
        read|=gs.span(first,8)|gs.span(second,8)
        for off,v in zip((0x4c,0x50,0x7c,0x80),words):
            gs.put(target,off,v);write|=gs.span(out+off,4)
    rnd=lambda v:gs.fval(gs.fbits(v))
    fx,fy,fbx,fby,fmx,fmy,fex,fey,ftx,fty=map(gs.fval,values)
    px=rnd(rnd(rnd(fmx*ftx)+fbx)+rnd(fex*rnd(fx*count)))
    py=rnd(rnd(rnd(fmy*fty)+fby)+rnd(fey*fy))
    gs.put(target,0,gs.fbits(px));gs.put(target,4,gs.fbits(py))
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[anydata,out],regions,read,read,write,write,qargs={})
    assert not immutable and not tls and not slots and not proof["closure"] and not proof["bindings"]
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==(target if at==out else blob)
    result=[gs.get(target,o) for o in (0,4,0x4c,0x50,0x7c,0x80)]
    vals=[root,seed,kind,index,count&gs.MASK,*values,*words,*olds]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,
        metadata=[binding],inputs=vals,result=result,**proof)
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=static_proof(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23559
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspection=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text())
    assert inspection["elf_sha256"]==mc.lift.SHA and len(inspection["roots"])==64
    rows={r["va"]:r for r in inspection["roots"]}
    a.out.mkdir();accepted=[]
    with (a.out/"drones-captures-fixtures.txt").open("w") as f:
        f.write("gt403-drones-captures-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=rows[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="DronesCaptureModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,table_binding=binding,models=accepted,rejected=[],
        native_cases=len(accepted)*CASES,domain="finite dyadic values, signed bounded scale and valid index 0..7; nonaliasing initialized capture pointers and synthetic writable table; FPCR 0")
    (a.out/"drones-captures-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
