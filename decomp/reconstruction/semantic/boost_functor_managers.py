#!/usr/bin/env python3
"""88 exact Boost small-object functor managers. Complete bounded operation
set: copy/clone, destroy no-op, target RTTI (including unsigned operation >=4), target address query.
Original GOT/RTTI/name identity plus explicit synthetic C-string comparison.
No invocation, object lifetime, arbitrary type-info ABI or libc claim."""
import argparse,collections,csv,hashlib,json,pathlib,struct,traceback
import scale_family_evidence as sc
import scalar_state_dispose as sd
from scalar_state_dispose import mc
from type_layout import relocation,exact_pointer,unique_defined
from unicorn import arm64_const as ac
CATALOG=sc.CATALOG
INSPECTION=16609809024
INSPECT_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
SKELETON="ab467ce3699024d1cef93dd30dd75a83131c0004d6dd477e3f6599969d4678d4"
CASES=24
SRC=0x900100
QUERY=0xa00100
NAME=0xb00100
COMPARE=0x936410
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,report):
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==CATALOG and report["coverage_credit"]==0
    g,=[g for g in report["groups"] if g["skeleton_sha256"]==SKELETON]
    assert g["count"]==len(g["members"])==88
    ti=unique_defined(image,"_ZTI");ts=unique_defined(image,"_ZTS")
    descriptors={};raws={};rows={}
    for r in g["members"]:
        va=r["va"];assert r["size"]==168 and {n for n,_ in symbols[va]}=={168} and r["aliases"]==sorted(n for _,n in symbols[va])
        assert r["name"].startswith("boost::detail::function::functor_manager<") and ">::manage(" in r["name"]
        assert text[3]<=va<va+168<=text[3]+text[5] and va+168<=mc.NEXT_START.get(va,va+168)
        raw=image.file_bytes(va,168);assert digest(raw)==r["body_sha256"]
        words=list(struct.unpack("<42I",raw));norm=words[:]
        edge,=r["edges"];rec=edge["binding"];assert edge["offset"]==140 and rec==mc.STUBS[COMPARE] and rec["kind"]=="import_plt" and rec["symbol"]=="strcmp" and rec["target_va"]==0
        w=words[35];assert w&0xfc000000==0x94000000 and va+140+4*mc.lift.sign_value(w&0x3ffffff,26)==COMPARE;norm[35]&=0xfc000000
        refs=r["candidate_relocated_adrp_ldr_references"];assert len(refs)==3
        bindings=[]
        for ref,ao,lo,reg in zip(refs,(28,116,132),(32,120,136),(8,8,1)):
            aw,lw=words[ao//4],words[lo//4]
            assert ref["adrp_offset"]==ao and ref["load_offset"]==lo and aw&0x9f00001f==0x90000000|reg and lw&0xffc003ff==0xf9400000|(reg<<5)|reg
            imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((va+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert slot==ref["slot"]
            rel=relocation(image,slot);assert rel and rel.kind==1025 and rel.addend==0 and rel.symbol==ref["symbol_index"]
            sym=image.symbols[rel.symbol];assert sym["name"]==ref["symbol"] and sym["va"]==ref["symbol_va"] and sym["section"]!=0
            bindings.append(dict(slot=slot,symbol=sym["name"],va=sym["va"],relocation=sd.gs.asdict(rel)))
            norm[ao//4]&=0x9f00001f;norm[lo//4]&=0xffc003ff
        assert digest(struct.pack("<42I",*norm))==SKELETON
        a,b,c=bindings;assert b==c and a["symbol"].startswith("_ZTI") and b["symbol"]=="_ZTS"+a["symbol"][4:]
        t=ti[a["symbol"]];n=ts[b["symbol"]]
        assert t["va"]==a["va"] and t["size"]>=16 and n["va"]==b["va"]
        name_ref=exact_pointer(image,t["va"]+8,{b["symbol"]:n});assert name_ref and name_ref["binding"]!="external_symbol_identity"
        tag=image.immutable(n["va"],n["size"]);assert tag==b["symbol"][4:].encode()+b"\0" and 0<len(tag)<=255
        descriptors[va]=dict(typeinfo=a,tag=b,name_ref=name_ref,tag_bytes=list(tag),tag_sha256=digest(tag),compare=rec)
        rows[va]=r;raws[va]=raw
    assert len(rows)==88
    return descriptors,raws,rows
def fixture(image,va,raw,d,seed):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ
    src=bytes((i*13+seed*17)&255 for i in range(32));dst=bytearray((i*7+seed*11)&255 for i in range(32));query=bytearray((i*5+seed*19)&255 for i in range(32))
    tag=bytes(d["tag_bytes"]);tag_at=bias+d["tag"]["va"];type_at=bias+d["typeinfo"]["va"]
    mode=seed//2;op=(0,1,2,4,3,3,3,3,3,3,5,0xffffffff)[mode]
    name=(tag,tag,tag,tag,tag,tag,b"*"+tag,b"*A\0",b"\0",b"z"+tag,tag,tag)[mode]
    name_at=tag_at if mode==4 else NAME
    if op==3:sd.put(dst,0,QUERY,8);sd.put(query,8,name_at,8)
    expected=bytearray(dst)
    regions={SRC:src,base:bytes(dst),QUERY:bytes(query)}
    rd=set();wr=set();slots={};extra={};closure={};cmp=None;endpoint=None
    if op in (0,1):
        rd|=sd.span(SRC,24);wr|=sd.span(base,24);expected[:24]=src[:24]
    elif op>=4:
        slots[d["typeinfo"]["slot"]]=d["typeinfo"]["va"];wr|=sd.span(base,10);sd.put(expected,0,type_at,8);sd.put(expected,8,0,2)
    elif op==3:
        rd|=sd.span(base,8)|sd.span(QUERY+8,8);wr|=sd.span(base,8)
        extra[tag_at]=tag;slots[d["tag"]["slot"]]=d["tag"]["va"]
        if name_at==NAME:regions[NAME]=name;rd|=sd.span(NAME,1)
        adjusted=name_at+int(name[:1]==b"*");normalized=name[int(name[:1]==b"*"):]
        if adjusted!=tag_at:
            rec=d["compare"];endpoint=0x23000000+COMPARE;assert image.segment(endpoint,4) is None
            closure[COMPARE]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=endpoint
            cmp=(rec,tag_at,adjusted,tag,normalized)
        sd.put(expected,0,SRC if adjusted==tag_at or normalized==tag else 0,8)
    result=mc.execute(va,raw,seed,[SRC,base,op],regions,rd,rd,wr,wr,extra,closure,slots,qargs={},deleter_compare=cmp)
    events=result[-1] if cmp else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if cmp else result
    assert fpsr==0 and not tls and imm==([(d["tag"]["va"],tag[0])] if mode==4 else [])
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and bytes(u.mem_read(base,32))==expected
    for p,b in regions.items():
        if p!=base:assert bytes(u.mem_read(p,len(b)))==b
    assert len(events)==bool(cmp) and trace.count(va+140)==bool(cmp)
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    if endpoint:code[endpoint]=(endpoint,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner==COMPARE and pc==COMPARE+12 and nxt==endpoint
        else:
            o=mc.lift.decode(w)
            if o and o[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*o[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,op,SRC,QUERY,name_at,tag_at,type_at,len(tag),*tag,len(name),*name,*src,*dst,*query]
    output=list(expected)
    return vals+output,dict(seed=seed,bias=bias,op=op,mode=mode,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,compare_events=events,inputs=vals,result=output)
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==sc.INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"scale-family-evidence.json").read_bytes();assert digest(p)==INSPECT_SHA
    descriptors,raws,rows=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"boost-functor-managers-fixtures.txt").open("w") as f:
        f.write("gt403-boost-functor-managers-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=n["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),body_sha256=digest(raws[va]),model="BoostFunctorManagersModel::ManageSmallFunctor",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="bounded initialized disjoint 32-byte buffers and query type_info name pointer; exact 24-byte copy, no-op, concrete typeinfo store for unsigned operations >=4, target name identity or bounded synthetic strcmp with optional marker stripping; no callable invocation, object lifetime, libc or general RTTI ABI")
    (a.out/"boost-functor-managers-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected[:10]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==88 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
