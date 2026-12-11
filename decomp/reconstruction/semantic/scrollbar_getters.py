#!/usr/bin/env python3
"""Bounded position/size getter dispatch on the two original factory receiver types.

Only initialized, nonaliasing synthetic storage and exact locally bound
primary vtable slots are modeled. Factory/constructor identities are proved
from the original ELF but neither allocation nor construction is executed.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys
import game_state as gs
import matrix_closure as mc
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"virtual"))
from lift_virtual import primary_tables
from type_layout import typeinfo_records,relocation,exact_pointer,unique_defined
CASES=32
CATALOG=16520293223
INSPECTION=16520492651
ROOTS={0xa296a8:("GetPosition",0),0xa296e0:("GetSize",1)}
ORIGINAL={
 0xa295a4:(220,"084323d2a0d52f7e0f9a51e876939b7876e843d1d6eaadaec27d785d6b439b6d"),
 0xa2971c:(136,"77edada7aed1089adff5615c1b39190fbd42482b5748e7e3e503aebc537250d1"),
 0xa29bf8:(68,"7e7f14e6ae78b38b938c3c6d863f4fd8ef2f68dae1667ebdc88c343aa686fe18"),
 0xa38378:(124,"4d499963f2418d56138d1c55ec3bd748a48ba40587f4d72efe9de347ba2d2d1d"),
 0xaf5828:(464,"8f43bdec2d2ed55c668792c1769100ff025f521362d02cb4a5f65655695d633a"),
 0xa38bec:(8,"842845b7b2455107a55e57433114db63054dde0c1ca78ef3226504dd9f0e9cd5"),
 0xaf8e7c:(8,"8e5c58c450a9fdd27207543e29aba38ecc04834ada5806bd34dc1f54b73c7aa5"),
}
def receiver_proof(image):
    _,symbols=mc.IMAGE_SYMBOLS
    for va,(n,h) in ORIGINAL.items():
        assert {s for s,_ in symbols[va]}=={n} and va+n<=mc.NEXT_START.get(va,va+n)
        assert hashlib.sha256(image.file_bytes(va,n)).hexdigest()==h
    def words(va,n):return list(struct.unpack("<"+"I"*n,image.file_bytes(va,4*n)))
    assert words(0xa295c0,6)==[0xaa0003f3,0xf90007e8,0xf9400268,0xf9401108,0xd63f0100,0xf900b660]
    tables,_=primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    vt=unique_defined(image,"_ZTV")
    def slot(owner,target):
        t=tables[owner];s=t["slots"][32]
        r=relocation(image,s["slot_va"]);assert r is not None
        assert s["target_va"]==target and image.defined_function(r,set(symbols))[0]==target
        return dict(owner=owner,address_point=t["address_point"],slot=s,relocation=gs.asdict(r))
    def call(site,target):
        w=words(site,1)[0];assert w&0xfc000000==0x94000000
        stub=site+4*mc.lift.sign_value(w&0x3ffffff,26)
        s=mc.STUBS[stub];assert s["kind"]=="defined_plt" and s["target_va"]==target
        return s
    out=[]
    for owner,component,factory,constructor,site,got,target,offset in [
        ("ScrollBar","ScrollBarRenderComponent",0xa2971c,0xaf5828,0xa29760,0x1dfc630,0xaf8e7c,0x114),
        ("HorizontalScrollBar","HorizontalScrollBarComponent",0xa29bf8,0xa38378,0xa29c14,0x1dfc1b8,0xa38bec,0x15c)]:
        f=slot(owner,factory);c=slot(component,target)
        symbol=tables[component]["vtable_symbol"];vptr=exact_pointer(image,got,{symbol:vt[symbol]})
        assert vptr is not None and vptr["binding"] in ("defined_symbol","relative_exact_address")
        assert vt[symbol]["va"]+16==c["address_point"]
        if factory==0xa2971c:
            assert words(0xa29754,4)[:3]==[0xaa0003f3,0xfd0003e0,0x910003e2]
            assert words(0xa29774,1)==[0xaa1303e0]
            assert words(0xaf5858,7)==[0xf0009828,0xf9431908,0x9102c260,0x52800c22,0x2a1f03e1,0x91004108,0xf9000268]
        else:
            assert words(0xa29c0c,2)==[0xaa0003f3,0x2a1f03e1] and words(0xa29c1c,1)==[0xaa1303e0]
            assert words(0xa383b0,6)==[0x90009e28,0xf940dd08,0x91057269,0x9105926a,0x91004108,0xf9000268]
        assert words(target,2)==[0x91000000|(offset<<10),0xd65f03c0]
        chain=[];name="_ZTI"+symbol[4:]
        while True:
            rec=types[name];chain.append(rec)
            if name=="_ZTI15EntityComponent":break
            assert len(chain)<4 and rec["kind"]=="single" and len(rec["bases"])==1
            name=rec["bases"][0]["typeinfo"]["symbol"]
        out.append(dict(factory=f,component=c,constructor=constructor,constructor_call=call(site,constructor),constructor_vptr=vptr,rectangle_offset=offset,rtti_chain=chain,
                        base_constructor_call=call(0xa383ac,0xaf5828) if factory==0xa29bf8 else call(0xaf5854,0xa1d4dc)))
    return out
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);obj=0x300100;child=0x500100;out=0x700100
    mode=seed//2%4;present=mode!=0;selected=(mode-1)%2
    coords=[gs.fbits(((seed*7+i*13)%37-18)*0.125) for i in range(4)]
    old=[(seed*0x1020304+0x12345678)&gs.MASK,(seed*0x1020304+0x87654321)&gs.MASK]
    pack=lambda x:struct.pack("<"+"I"*len(x),*x)
    a=bytearray((i*13+seed*11)&255 for i in range(0x180));gs.put(a,0x168,child if present else 0,8)
    c=bytearray((i*17+seed*5)&255 for i in range(0x170));before=pack(old)+bytes(range(16))
    regions={obj:bytes(a),out:before};read=gs.span(obj+0x168,8);write=set();virt={};meta=[]
    result=old
    if present:
        rec=binding[selected];s=rec["component"];off=rec["rectangle_offset"];target=s["slot"]["target_va"]
        gs.put(c,0,bias+s["address_point"],8);c[off:off+16]=pack(coords)
        regions[child]=bytes(c);at=bias+s["slot"]["slot_va"];regions[at]=(bias+target).to_bytes(8,"little")
        read|=gs.span(child,8)|gs.span(at,8)|gs.span(child+off,8 if kind==0 else 16)
        write=gs.span(out,8);virt={root+0x20:target};meta=[rec]
        result=coords[:2] if kind==0 else [gs.fbits(gs.fval(coords[2+i])-gs.fval(coords[i])) for i in range(2)]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[obj,out],regions,read,read,write,write,virtual_sites=virt)
    assert not immutable and not tls and not slots and not proof["bindings"]
    for at,b in regions.items():assert bytes(u.mem_read(at,len(b)))==(pack(result)+before[8:] if at==out else b)
    vals=[root,seed,kind,int(present),selected,*coords,*old]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,metadata=meta,inputs=vals,result=result,**proof)
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=receiver_proof(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23559
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"scrollbar-receiver-evidence.json").read_text());assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==20
    rows={r["va"]:r for r in inspected["roots"]};a.out.mkdir();accepted=[]
    with (a.out/"scrollbar-getters-fixtures.txt").open("w") as f:
        f.write("gt403-scrollbar-getters-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=rows[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ScrollbarGetterModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,receiver_binding=binding,models=accepted,rejected=[],native_cases=len(accepted)*CASES,domain="initialized null or two exact factory receiver types, finite disjoint rectangle and output storage")
    (a.out/"scrollbar-getters-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
