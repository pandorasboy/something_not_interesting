#!/usr/bin/env python3
"""Renderer hash-node/bucket destruction and embedded AnimationCurve D0.
Bounded initialized, disjoint storage; original base/tree closure, exact
relocation-backed vptrs and ordered synthetic free/zero-fill. No lifetime claim.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import avatar_deleting_families as av
from avatar_deleting_families import sd,mc,ed,exact_pointer,unique_defined,relocation,typeinfo_records,GEN,BASE,TREE,NODE
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
GROUPS=(
 ("a2bd69ecf71aa2f00f3e0be1f5ae5ba9d305932d9cb9fe863bdf983be649d165",0,True,5,136),
 ("3eb7d21e7981abd1950f73f60ea71aa249887792c9c7180e0c0ffc66e1e95996",0,False,5,128),
 ("179d0aa8366aec96daf83b92f461a3faa5f069a4a9a0557128ea7c85e0be9cea",1,True,5,136),
 ("325e65fd4aec93e72ffafad60cbaa1a47780e083440ccd45c058208677f892bd",1,False,5,128),
 ("dd9ad4f561e5099c76523ee5d3136efee6814612abb723f4b3028671f7c58053",2,True,4,92),
)
ROOTS={0:{0x10271f0,0x1033920,0x1056590,0x1056ddc,0x110ddd4,0x1027170,0x10338a0,0x1056510,0x1056d5c,0x110dd54},
       1:{0x1031ff4,0x10419a8,0x1049d74,0x1112e60,0x12007b0,0x1031f74,0x1041928,0x1049cf4,0x1112de0,0x1200730},
       2:{0x1120464,0x1155db4,0x118c110,0x11f69d8}}
CATALOG=16760067238
DELTA=16793355911
INVENTORY_SHA="a49de8ed4aead4911e4a6a1d5f0822eade84b1cd2c0990d7615d0554d08e2235"
LEDGER_SHA="767926af9eb0e0cc0cd24ce51235ef54939c83afa9d611e645158cc0338167fb"
SUMMARY_SHA="f317c793cfa1475ef0a9637fb42f40044527edb197b1e673b4beb36021c516d4"
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
CASES=32
OBJ=0x1100100
SIZE=0x280
def digest(b):return hashlib.sha256(b).hexdigest()
def read(i):
    native={int(r["elf_va"],16):r for r in csv.DictReader(pinned(i/"catalog"/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    summary=json.loads(pinned(i/"delta"/"verified-delta-summary.json",SUMMARY_SHA))
    rows=list(csv.DictReader(pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    defined={v for v,r in native.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if native[v]["machine_lift"] or native[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(rows)==len(ledger)==244 and set(ledger)<=defined and not base&set(ledger)
    assert summary["elf_sha256"]==mc.lift.SHA and summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30191 and summary["parent_catalog_artifact"]==CATALOG
    assert sum(int(r["native_compiled_cases"]) for r in rows)==7904
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    assert rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0 and rank["source_catalog_artifact"]==16748304170 and rank["source_delta_artifact"]==16749727666
    old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",av.INSPECT_SHA))
    return native,defined,base,ledger,rank,old
def derive(data,native,defined,base,ledger,rank,old,kind):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    assert defined<=set(symbols)
    _,raws,_,common,_=av.derive(image,text,symbols,old)
    tables,_=ed.virt.primary_tables(image,set(symbols))
    vt=unique_defined(image,"_ZTV");ti=unique_defined(image,"_ZTI")
    types={x["symbol"]:x for x in typeinfo_records(image)[0]}
    def chain(n,goal,seen=frozenset()):
        if n==goal:return [[n]]
        if n in seen:return []
        out=[]
        for b in types.get(n,{}).get("bases",[]):
            if b.get("inheritance")=="single_base_typeinfo_pointer" or (not b.get("virtual") and b.get("encoded_offset")==0):
                out.extend([[n,*p] for p in chain(b["typeinfo"]["symbol"],goal,seen|{n})])
        return out
    def got(v,b,ref,symbol):
        ao,lo=ref["adrp_offset"],ref["load_offset"]
        aw,lw=struct.unpack_from("<I",b,ao)[0],struct.unpack_from("<I",b,lo)[0]
        assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and ((lw>>5)&31)==(aw&31)
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        p=exact_pointer(image,slot,vt);assert slot==ref["slot"] and p and p["symbol"]==ref["symbol"]==symbol and p["binding"]!="external_symbol_identity"
        assert p["relocation_type"]==ref["relocation_type"] and p["symbol_index"]==ref["symbol_index"] and p["addend"]==0
        sym=vt[symbol];at=sym["va"];assert at==ref["symbol_va"] and sym["size"]>=24 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        ts="_ZTI"+symbol[4:];assert ts in types and ts in ti
        info=exact_pointer(image,at+8,{ts:ti[ts]});assert info and info["symbol"]==ts and info["binding"]!="external_symbol_identity"
        return dict(got=slot,table_va=at,point=at+16,relocation=p,rtti=info)
    ds={};rows={}
    for sha,lane,deleting,count,size in GROUPS:
        if lane!=kind:continue
        g,=[g for g in rank["groups"] if g["skeleton_sha256"]==sha]
        assert g["count"]==len(g["members"])==count and g["size"]==size
        for r in g["members"]:
            v=r["va"];assert v in defined and v not in base and v not in ledger and v not in ds and native[v]["name"]==r["name"] and not r["indirect_sites"]
            assert {n for n,_ in symbols[v]}=={size} and sorted(n for _,n in symbols[v])==r["aliases"]
            assert all(n.endswith("D0Ev") if deleting else n.endswith(("D1Ev","D2Ev")) for n in r["aliases"])
            assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
            b=image.file_bytes(v,size);assert digest(b)==r["body_sha256"]
            es={e["offset"]:e["binding"] for e in r["edges"]}
            sites=[56,72,88] if kind==2 else [52,76,104,112,132] if deleting else [52,76,104,124]
            assert sorted(es)==sites
            for off in sites:
                w,=struct.unpack_from("<I",b,off);rec=es[off]
                assert w&0xfc000000==(0x14000000 if off==sites[-1] else 0x94000000)
                assert v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]]
                assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            owner=r["name"].rsplit("::~",1)[0];t=tables[owner];assert t["rtti_evidence"]!="null_rtti"
            primary=t["slots"][8 if deleting else 0]
            assert image.defined_function(relocation(image,primary["slot_va"]),set(symbols))[0]==primary["target_va"]==v
            refs=r["candidate_relocated_adrp_ldr_references"]
            assert [(x["adrp_offset"],x["load_offset"]) for x in refs]==([(12,16),(36,40)] if kind==2 else [(20,28)])
            concrete=got(v,b,refs[0],t["vtable_symbol"])
            assert concrete["point"]==t["address_point"] and concrete["table_va"]==t["vtable_va"]
            d=dict(kind=kind,deleting=deleting,owner=owner,primary=primary,concrete=concrete,edges=es)
            if kind==2:
                assert all(x==common["delete"] for x in es.values())
                curve_type="_ZTV14AnimationCurveI7CL_Vec2IiEE" if v==0x1155db4 else "_ZTV14AnimationCurveIfE"
                assert refs[1]["symbol"]==curve_type
                d["curve"]=got(v,b,refs[1],curve_type)
            else:
                assert es[52]==es[104]==common["delete"] and (not deleting or es[132]==common["delete"])
                call=es[112 if deleting else 124]
                assert call["target_va"]==GEN and call["symbol"]=="_ZN25GenericAvatarRenderObjectD2Ev"
                m=es[76];assert m["kind"]=="import_plt" and m["symbol"]=="memset" and m["branch_va"]==0x94fbd0 and m["target_va"]==0
                path=chain("_ZTI"+t["vtable_symbol"][4:],common["GenericAvatarRenderObject"]["rtti"]);assert len(path)==1
                d.update(rtti_path=path[0],base=call,bucket_offset=0x128+8*kind)
            ds[v]=d;rows[v]=r;raws[v]=b
    assert set(ds)==ROOTS[kind]
    return image,ds,raws,rows,common
def replay(image,va,raw,seed,regions,rd,wr,closure,slots,bindings,endpoints,plan):
    # Separate runner: do not relax matrix_closure's existing constructor-only
    # memset boundary. Only derived exact roots enter here.
    bias=0x40000000+((seed&1)<<32);u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    allcode={va:raw,**closure}
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True;code={}
    for at,blob in allcode.items():
        put(bias+at,blob)
        ins=list(cs.disasm(blob,at));assert len(ins)*4==len(blob)
        for x in ins:
            assert x.address not in code;code[x.address]=(at,x)
    for ep in endpoints:
        assert ep not in code and image.segment(ep,4) is None
        b=struct.pack("<I",0xd65f03c0);put(bias+ep,b);code[ep]=(ep,next(cs.disasm(b,ep)))
    for at,p in slots.items():put(bias+at,struct.pack("<Q",bias+p))
    slotbytes={bias+at+j for at in slots for j in range(8)}
    allocated=set()
    for at,b in regions.items():
        span=sd.span(at-16,len(b)+32);assert not span&allocated;allocated|=span
        put(at-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    sp=0x710000;stop=0x600000;put(sp-4096,bytes([0x69])*4096)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[0x1234567800000000+seed*32+i for i in range(30)]+[stop];initial[0]=OBJ
    for reg,value in zip(regs,initial):u.reg_write(reg,value)
    for j in range(32):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{j}"),(j+1)*0x100000001+seed)
    u.reg_write(ac.UC_ARM64_REG_SP,sp);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    reads=set();writes=set();sr=set();stack=set();freed=set();trace=[];events=[]
    def access(uc,k,at,n,value,_):
        span=set(range(at,at+n));assert not span&freed,("after free",at,n)
        if sp-4096<=at<at+n<=sp:
            if k==UC_MEM_WRITE:stack.update(span)
            else:assert span<=stack,("uninitialized stack",at,n)
        elif k!=UC_MEM_WRITE and span<=slotbytes:sr.update(span)
        else:
            assert span<=(wr if k==UC_MEM_WRITE else rd),("unexpected memory",hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias),hex(at),n,k)
            (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,n,_):
        pc=at-bias;assert n==4 and pc in code,("unexpected pc",hex(pc))
        if pc in endpoints:
            rec=endpoints[pc];assert len(events)<len(plan)
            name,ret,arg,length=plan[len(events)];actual=uc.reg_read(ac.UC_ARM64_REG_X0)
            plt=rec["branch_va"]
            assert name==rec["symbol"] and actual==arg and uc.reg_read(ac.UC_ARM64_REG_LR)==bias+ret
            assert uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rec["slot_va"] and uc.reg_read(ac.UC_ARM64_REG_X17)==at and trace[-4:]==list(range(plt,plt+16,4))
            if name=="free":
                assert plt==0x94dac0 and length==0 and actual in regions
                span=sd.span(actual,len(regions[actual]));assert not span&freed;freed.update(span)
            else:
                assert name=="memset" and plt==0x94fbd0 and ret==va+80 and va in ROOTS[0]|ROOTS[1]
                assert 8<=length<=40 and length%8==0 and uc.reg_read(ac.UC_ARM64_REG_X1)==0 and uc.reg_read(ac.UC_ARM64_REG_X2)==length
                span=sd.span(actual,length);assert span<=wr and not span&freed
                assert len([p for p,b in regions.items() if p<=actual and actual+length<=p+len(b)])==1
                uc.mem_write(actual,bytes(length));writes.update(span)
            events.append(dict(symbol=name,argument=actual,length=length,return_site=ret,plt=plt))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(bias+va,stop,count=16384)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert all(u.reg_read(regs[j])==initial[j] for j in range(19,31))
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&((1<<64)-1)==(j+1)*0x100000001+seed for j in range(8,16))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and sr==slotbytes and len(events)==len(plan),(reads^rd,writes^wr,sr^slotbytes)
    links=[stop-bias]
    for pc,nxt in zip(trace,trace[1:]+[stop-bias]):
        owner,x=code[pc];m=x.mnemonic
        if m in ("b","bl"):
            assert nxt==x.operands[0].imm
            if m=="bl":links.append(pc+4)
        elif m=="ret":assert links and nxt==links.pop()
        elif m=="br":assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        elif m.startswith("b.") or m in ("cbz","cbnz","tbz","tbnz"):
            assert nxt in (pc+4,x.operands[-1].imm)
        else:assert nxt==pc+4
    assert not links
    for at,p in slots.items():assert bytes(u.mem_read(bias+at,8))==struct.pack("<Q",bias+p)
    result={}
    for at,b in regions.items():
        assert bytes(u.mem_read(at-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(at+len(b),16))==bytes([0x5a])*16
        result[at]=bytes(u.mem_read(at,len(b)))
    return result,events,dict(trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(a-bias for a in sr))
def fixture(image,va,raw,d,seed,raws,common):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];deleting=d["deleting"];mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));sd.put(obj,0,bias+d["concrete"]["point"],8)
    regions={};rd=set();wr=sd.span(OBJ,8);closure={};slots={d["concrete"]["got"]:d["concrete"]["table_va"]};bindings={};endpoints={};plan=[]
    def stub(rec,target):
        at=rec["branch_va"];b=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert image.file_bytes(at,16)==b;closure[at]=b;slots[rec["slot_va"]]=target;bindings[at]=rec
    def release(p,ret):plan.append(("free",ret,p,0))
    def payload(p):regions[p]=bytes((j*7+seed)&255 for j in range(32))
    curve=0;final=bias+d["concrete"]["point"]
    if kind==2:
        c=d["curve"];curve=bias+c["point"];slots[c["got"]]=c["table_va"]
        for i,(off,ret) in enumerate(((0x70,va+60),(0x40,va+76))):
            p=0x1400100+i*0x1000 if mode&(1<<i) else 0
            sd.put(obj,off,p,8);rd|=sd.span(OBJ+off,8);wr|=sd.span(OBJ+off-16,8)
            if p:payload(p);release(p,ret)
    else:
        off=d["bucket_offset"];inline=bool(mode&1);n=(mode>>1)&3
        buckets=OBJ+off+48 if inline else 0x1500100
        count=1 if inline else 2+(mode%4)
        chain=[0x1600100+j*0x1000 for j in range(n)]
        for j,p in enumerate(chain):
            b=bytearray((k*11+seed)&255 for k in range(32));sd.put(b,0,chain[j+1] if j+1<n else 0,8)
            regions[p]=bytes(b);rd|=sd.span(p,8);release(p,va+56)
        bb=bytearray(count*8)
        if n:sd.put(bb,0,OBJ+off+16,8)
        if inline:obj[off+48:off+56]=bb
        else:regions[buckets]=bytes(bb)
        for j,p in enumerate((buckets,count,chain[0] if n else 0,n)):sd.put(obj,off+8*j,p,8)
        rd|=sd.span(OBJ+off,24);wr|=sd.span(OBJ+off+16,16)|sd.span(buckets,8*count)
        m=d["edges"][76];ep=0x21000000+m["branch_va"];stub(m,ep);endpoints[ep]=m;plan.append(("memset",va+80,buckets,8*count))
        if not inline:release(buckets,va+108)
        stub(d["base"],GEN);closure[GEN]=raws[GEN]
        for j,off2 in enumerate((0xe8,0xd0)):
            p=0xc00100+j*0x1000 if (mode>>(j+2))&1 else 0
            sd.put(obj,off2,p,8);rd|=sd.span(OBJ+off2,8)
            if p:payload(p);release(p,GEN+44+j*12)
        nodes={};root=0
        if mode&2:
            root=NODE;nodes[root]=(NODE+0x1000 if mode&4 else 0,NODE+0x2000 if mode&8 else 0)
            for p in nodes[root]:
                if p:nodes[p]=(0,0)
        def erase(p):
            if p:
                l,r=nodes[p];erase(r);release(p,TREE+52);erase(l)
        for p,(l,r) in sorted(nodes.items()):
            b=bytearray((j*7+seed)&255 for j in range(64));sd.put(b,16,l,8);sd.put(b,24,r,8);regions[p]=bytes(b);rd|=sd.span(p+16,16)
        erase(root);sd.put(obj,0xb0,root,8);rd|=sd.span(OBJ+0xb0,8)
        for owner in ("AvatarRenderObject","GenericAvatarRenderObject"):
            t=common[owner];slots[t["got"]]=t["table_va"]
        stub(common["base"],BASE);closure[BASE]=raws[BASE];stub(common["tree"],TREE);closure[TREE]=raws[TREE]
        final=bias+common["AvatarRenderObject"]["point"]
    if deleting:release(OBJ,0x600000-bias)
    if any(p[0]=="free" for p in plan):
        stub(common["delete"],sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+fr["branch_va"];stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[OBJ]=bytes(obj)
    result,events,e=replay(image,va,raw,seed,regions,rd,wr,closure,slots,bindings,endpoints,plan)
    if kind!=2:assert e["trace"].count(GEN)==e["trace"].count(BASE)==1 and common["unwind_site"] not in e["trace"] and e["trace"].count(va+76)==1
    assert int.from_bytes(result[OBJ][:8],"little")==final
    vals=[va,seed,kind,int(deleting),OBJ,final,curve,len(regions)]
    for p,b in sorted(regions.items()):vals.extend([p,len(b),*b])
    out=[]
    for p,b in sorted(result.items()):out.extend([p,len(b),*b])
    out.append(len(events))
    for event in events:out.extend([int(event["symbol"]=="memset"),event["argument"],event["length"]])
    return vals+out,dict(seed=seed,inputs=vals,result=out,events=events,**e)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--kind",type=int,choices=(0,1,2),required=True);a=p.parse_args()
    native,defined,base,ledger,rank,old=read(a.inputs)
    image,ds,raws,rows,common=derive((a.inputs/"libgrowtopia.so").read_bytes(),native,defined,base,ledger,rank,old,a.kind)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"renderer_bucket_curve_fixtures.txt").open("w") as f:
        f.write("gt403-renderer-bucket-curve-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(image,va,raws[va],d,s,raws,common) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],descriptor=d,body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],native_cases=CASES,case_evidence=[e for _,e in cases],model="RendererBucketCurveModel::Destroy"))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,kind=a.kind,models=models,rejected=rejected,native_cases=len(models)*CASES,common=common,domain=__doc__)
    (a.out/"renderer_bucket_curve_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={32*len(models)} rejected={len(rejected)}")
    assert len(models)==len(ROOTS[a.kind]) and not rejected
if __name__=="__main__":main()
