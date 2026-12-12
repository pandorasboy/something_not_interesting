#!/usr/bin/env python3
"""Exact File_Default::ReadFile and seven fixed-size LoadFromFile wrappers.
Concrete initialized File_Default receiver, explicit bounded synthetic fread
delivery and item count. Null, zero-byte, partial and full read paths;
no real file I/O, arbitrary subclass dispatch, or libc reconstruction."""
import argparse,csv,hashlib,json,pathlib,struct,sys,traceback
import game_state as gs
import matrix_closure as mc
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"virtual"))
import lift_virtual as virt
from type_layout import relocation,typeinfo_records
CASES=32
CATALOG=16600597869
INSPECTION=16601095785
INSPECT_SHA="57413011586bfb57a18228837bdd420bf90b9f005d0aac0f487fdfc6721f2293"
READ=0xabba58
WIDTHS=dict(zip(range(0xa63d48,0xa63e69,0x30),(4,4,1,4,8,12,16)))
ROOTS={READ:("ReadFile",0),**{v:(f"Load_{v:x}",n) for v,n in WIDTHS.items()}}
FILE=gs.OBJ
DEST=0x500100
PLT=0x96b7d0
EP=0x23000000+PLT
def proof(image,symbols,report):
    tables,_=virt.primary_tables(image,set(symbols));t=tables["File_Default"]
    slot=t["slots"][40]
    assert t["rtti_evidence"]!="null_rtti" and t["vtable_symbol"]=="_ZTV12File_Default"
    assert slot["target_va"]==READ and slot["relocation_symbol"]=="_ZN12File_Default8ReadFileEPvm"
    assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==READ
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    chain=[types["_ZTI12File_Default"],types["_ZTI5IFile"]]
    assert chain[0]["kind"]=="single" and chain[0]["bases"][0]["typeinfo"]["symbol"]=="_ZTI5IFile"
    p=dict(owner="File_Default",vtable_symbol=t["vtable_symbol"],address_point=t["address_point"],rtti_chain=chain,observed_offset_slots=[slot])
    assert p==next(b for b in report["owner_bindings"] if b["owner"]=="File_Default")
    return p
def fixture(image,va,raw,width,seed,binding,read_raw):
    bias=0x40000000+((seed&1)<<32)
    n=width or 1+(seed//2)%16
    mode=(seed//2)%4
    handle=0 if mode==0 else 0x700100+0x1000*(seed//8)
    delivered=0 if mode<=1 else (n-1 if mode==2 else n)
    source=bytes((seed*19+i*31+7)&255 for i in range(16))
    file=bytearray((seed*7+i*13)&255 for i in range(32))
    gs.put(file,0,bias+binding["address_point"],8);gs.put(file,8,handle,8)
    dest=bytes((seed*11+i*23+5)&255 for i in range(32))
    expected=source[:delivered]+dest[delivered:]
    regions={FILE:bytes(file),DEST:dest}
    rd=gs.span(FILE+8,8);wr=gs.span(DEST,delivered);closure={};slots={};bindings={};endpoints={};plan=[]
    if width:
        rd|=gs.span(FILE,8);closure[READ]=read_raw
        slot=binding["observed_offset_slots"][0];slots[slot["slot_va"]]=READ
    if handle:
        rec=mc.STUBS[PLT]
        assert rec["kind"]=="import_plt" and rec["symbol"]=="fread" and rec["slot_va"]==31305656 and rec["target_va"]==0
        assert image.segment(EP,4) is None
        closure[PLT]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=EP;bindings[PLT]=rec;endpoints[EP]=rec
        plan=[(READ,READ+24,PLT,va+36 if width else mc.STOP-bias,DEST,int(delivered==n))]
    args=[DEST,FILE] if width else [FILE,DEST,n]
    result=mc.execute(va,raw,seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},
        heap_boundary=(endpoints,plan) if handle else None,file_read=(FILE,n,handle,source[:delivered]) if handle else None)
    events=result[-1] if handle else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if handle else result
    ret=int(bool(width) or bool(handle and delivered==n))
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==ret
    assert bytes(u.mem_read(FILE,len(file)))==file and bytes(u.mem_read(DEST,len(dest)))==expected
    assert fpsr==0 and not imm and not tls
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert len(events)==int(bool(handle))
    if events:
        e=events[0];assert e["response"]==int(delivered==n) and e["length"]==n and e["count"]==1 and e["handle"]==handle and e["delivered"]==list(source[:delivered])
    child=list(range(READ,READ+28,4))+list(range(PLT,PLT+16,4))+[EP] if handle else [READ,READ+4,READ+8,READ+28,READ+32]
    want=list(range(va,va+36,4))+child+list(range(va+36,va+48,4)) if width else child
    assert trace==want,(hex(va),seed,trace,want)
    vals=[va,seed,width,n,handle,delivered,*source,*dest]
    output=[ret,*expected]
    return vals+output,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        bindings=list(bindings.values()),file_import_events=events,inputs=vals,result=output,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def setup(data):
    assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    return image,text,symbols
def derive(image,text,symbols,report):
    assert report["elf_sha256"]==mc.lift.SHA and report["coverage_credit"]==0
    binding=proof(image,symbols,report)
    rows={r["va"]:r for r in report["roots"]+[report["file_read_target"]]}
    raws={}
    for va in ROOTS:
        r=rows[va];size=r["size"]
        assert {n for n,_ in symbols[va]}=={size} and size==(36 if va==READ else 48)
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        raws[va]=raw
    assert rows[READ]["edges"]==[dict(site=READ+24,target=PLT,kind="tail",binding=mc.STUBS[PLT],aliases=[])]
    return binding,rows,raws
def generate(a):
    image,text,symbols=setup(a.elf.read_bytes())
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    data=(a.inspection/"short-dispatch-evidence.json").read_bytes();assert hashlib.sha256(data).hexdigest()==INSPECT_SHA
    binding,rows,raws=derive(image,text,symbols,json.loads(data))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"file-read-fixtures.txt").open("w") as f:
        f.write("gt403-file-read-v1\n")
        for va,(name,width) in sorted(ROOTS.items()):
            r=rows[va];n=native[va]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            try:cases=[fixture(image,va,raws[va],width,seed,binding,raws[READ]) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=va,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(**r,model="FileReadModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,receiver_binding=binding,
        models=models,rejected=rejected,native_cases=len(models)*CASES,domain="initialized concrete File_Default with null or synthetic nonnull handle; 1..16 bytes, explicit zero, partial or full fread delivery and item-count response; wrapper always returns true; no real file I/O or generic subclass")
    (a.out/"file-read-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==8 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
