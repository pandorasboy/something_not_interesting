#!/usr/bin/env python3
"""Frontier188ad L_DroppingEffect copy constructor with actual L_ParticleEffect base copy. Disjoint initialized concrete storage, count 0..10; exact byte copies and self-linked fields, no resource ownership or arbitrary object lifetime claim."""
import argparse,csv,json,pathlib,re,struct,subprocess,traceback
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16885785508
INV_SHA="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
SUMMARY_SHA="d44537b90be73d1a9073a824afa61d5563f479281abf405c5ba66f3efc53d60a"
TRANSITION_SHA="8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUP="737c11e5d2e160703b50ea37308cb99730292311272afc780ce9e6e16da7b13b"
ROOTS={0xb2aa8c}
PARENT=16906414026
PARENT_SHA="022246f63b4ae64512fd0bfa235b2e57c28f9d2c9f6119b480d67a91f5598fe4"
PARENT_SUMMARY="8af4345e922ed5e78a7bf278fc0807684ace2338aba1cdb7399d254311c1c373"
EXCLUDED={0x1777564,0x177758c}
BUF=0x710100;OBJ=0x720100;ARG=0x730100;MASK=(1<<64)-1
def read(i):
    raw=pinned(i/"catalog"/"native-functions.tsv",INV_SHA)
    entries=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in entries}
    assert len(entries)==len(current)==57572
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA));t=json.loads(pinned(i/"catalog"/"catalog188-transition.json",TRANSITION_SHA))
    assert len(defined)==s["defined_dynamic_starts"]==t["defined_starts"]==48120 and len(base)==s["unique_modeled_dynamic_starts"]==t["new_modeled"]==30855
    assert s["elf_sha256"]==t["elf_sha256"]==lift.SHA and t["result_inventory_sha256"]==INV_SHA
    assert t["exact_delta"]==307 and t["new_native_compiled_cases"]==9824 and t["lost_prior_roots"]==t["duplicate_roots"]==0 and set(t["retained_excluded_roots"])==EXCLUDED and not base&EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==254 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8128
    assert summary["verified_union_count"]==31109 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==1 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



ROOT=0xb2aa8c;PBASE=0xb2bda4;SIZE=0xe0
INSPECT=16907841530;INS_SHA="5ca15ca4234662360967b9667d255a79d23f92ef94c5e049b8e8b325767e208c"
FIELDS=((0x88,4),(0x8c,4),(0x90,4),(0xd8,8),(0x94,1),(0x98,8),(0xa0,1),(8,8),(0xa8,1),(0xac,8),(0xb4,4),(0xb8,1),(0xbc,4),(0xc0,4))
COUNTS=(0,1,2,3,4,5,6,7,8,9,10,0,1,4,8,10)
def derive(data,current,defined,base,rank,i):
    assert digest(data)==lift.SHA
    evidence=json.loads(pinned(i/"inspection"/"constructor-closure-inspection.json",INS_SHA))
    assert evidence["coverage_credit"]==0 and evidence["elf_sha256"]==lift.SHA and ROOT in evidence["roots"]
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert len(g["members"])==19
    r,=[r for r in g["members"] if r["va"]==ROOT];proof.new(r);raw=proof.exact(r)
    p=proof.deps[PBASE];pb=proof.exact(p)
    assert len(raw)==48 and len(pb)==392 and PBASE in base and not p["edges"] and not p["indirect_sites"]
    assert not image.overlaps_reloc(ROOT,48) and not image.overlaps_reloc(PBASE,392)
    assert set(r["aliases"])=={"_ZN16L_DroppingEffectC1ERKS_","_ZN16L_DroppingEffectC2ERKS_"} and p["aliases"]==["_ZN16L_ParticleEffectC2ERKS_"]
    binding=proof.binding(r,raw,16);assert binding["target_va"]==PBASE and binding["symbol"]==p["aliases"][0] and words(image.file_bytes(binding["branch_va"],16))==binding["words"]
    types=rb.unique_defined(image,"_ZTI")
    def vptr(row,b,ao,lo):
        v=row["va"];ref,=[x for x in row["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==lo]
        aw,lw=struct.unpack_from("<I",b,ao)[0],struct.unpack_from("<I",b,lo)[0]
        assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and aw&31==(lw>>5)&31
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert slot==ref["slot"]
        name=ref["symbol"];ti="_ZTI"+name[4:];rel=rb.exact_pointer(image,slot,proof.vt);assert rel and rel["symbol"]==name and rel["binding"]!="external_symbol_identity"
        vt=proof.vt[name];assert vt["va"]==ref["symbol_va"] and image.file_bytes(vt["va"],8)==bytes(8) and not image.overlaps_reloc(vt["va"],8)
        header=rb.exact_pointer(image,vt["va"]+8,{ti:types[ti]});assert header and header["symbol"]==ti
        owner=row["name"].split("::")[0];table=proof.tables[owner];assert table["vtable_symbol"]==name and table["address_point"]==vt["va"]+16
        return dict(owner=owner,got=slot,relocation=rel,table=vt,header=header,point=vt["va"]+16,rtti=ti,type_record=proof.types[ti])
    dv=vptr(r,raw,20,24);bv=vptr(p,pb,0,4);prior=evidence["descriptors"][str(ROOT)]
    assert prior["vtable"]==dv and prior["binding"]==binding and prior["parent"]==PBASE
    path=proof.path(dv["rtti"],bv["rtti"]);assert path==prior["path"]==[dv["rtti"],bv["rtti"]]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    for v,b in ((ROOT,raw),(PBASE,pb)):
        old=evidence["bodies"][str(v)]
        assert old["body_sha256"]==digest(b) and old["size"]==len(b) and old["asm"]==[[x.mnemonic,x.op_str] for x in dis.disasm(b,v)]
    return {ROOT:dict(root=ROOT,name=r["name"],words=words(raw),body_sha256=digest(raw),parent=PBASE,parent_words=words(pb),parent_sha256=digest(pb),binding=binding,derived=dv,base=bv,path=path)}
def replay(d,seed):
    bias=0x40000000+((seed&1)<<32);m=seed//2;n=COUNTS[m]
    dst=OBJ+16*(m%4);src=BUF+16*(m%4);start=dst-16;sstart=src-16
    before=bytes((seed*19+j*7)&255 for j in range(SIZE+32))
    source=bytearray((seed*31+j*13)&255 for j in range(SIZE+32))
    dp=bias+d["derived"]["point"];bp=bias+d["base"]["point"]
    struct.pack_into("<Q",source,16,dp);struct.pack_into("<I",source,16+0x88,n)
    # Source self-links are initialized, but never read by the copy.
    struct.pack_into("<QQ",source,16+0xc8,src+0xc8,src+0xc8)
    want=bytearray(before)
    struct.pack_into("<Q",want,16,dp);struct.pack_into("<QQ",want,16+0xc8,dst+0xc8,dst+0xc8)
    for off,size in [(0x10,n*8),(0x60,n*4),*FIELDS]:want[16+off:16+off+size]=source[16+off:16+off+size]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[:2]=[dst,src];args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    flags=m<<28;u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[];vptr_events=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,bytes(b))
    def body(at,ws):mem(bias+at,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    rec=d["binding"];body(ROOT,d["words"]);body(PBASE,d["parent_words"]);body(rec["branch_va"],rec["words"])
    mem(bias+rec["slot_va"],struct.pack("<Q",bias+PBASE))
    for typ in ("derived","base"):
        t=d[typ];mem(bias+t["got"],struct.pack("<Q",bias+t["table"]["va"]))
    mem(start,before);mem(sstart,source)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    saved=span(SP-32,8)|span(SP-16,16);rd=saved|span(bias+rec["slot_va"],8)|span(bias+d["base"]["got"],8)|span(bias+d["derived"]["got"],8)
    wr=saved|span(dst,8)|span(dst+0xc8,16)|span(dst+0x8c,8)|span(dst+0xbc,8)
    for off,size in [(0x10,n*8),(0x60,n*4),*FIELDS]:
        rd|=span(src+off,size);wr|=span(dst+off,size)
    expected=[]
    def tr(v,lo,hi):expected.extend(range(v+lo,v+hi+4,4))
    tr(ROOT,0,16);tr(rec["branch_va"],0,12);tr(PBASE,0,48)
    if n:
        tr(PBASE,52,56)
        if n<4:tr(PBASE,60,64)
        else:
            tr(PBASE,68,180)
            for _ in range(n//4):tr(PBASE,184,220)
            tr(PBASE,224,228)
        for _ in range(n%4 if n>=4 else n):tr(PBASE,232,280)
    tr(PBASE,284,388);tr(ROOT,20,44)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected_write",at,size))
            writes.update(s)
            if at==dst:
                if size!=8:return fail("vptr width")
                vptr_events.append(val&MASK)
        else:
            if not s<=rd:return fail(("unexpected_read",at,size))
            reads.update(s)
    def step(uc,at,size,_):
        pc=at-bias
        if size!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc==PBASE and ([u.reg_read(regs[i]) for i in (0,1,30)]!=[dst,src,bias+ROOT+20] or u.reg_read(ac.UC_ARM64_REG_SP)!=SP-32):return fail("base entry")
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+ROOT,STOP,count=512)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(seed,bad,trace)
    assert reads==rd and writes==wr and vptr_events==[bp,dp],(seed,sorted(rd-reads),sorted(wr-writes),vptr_events)
    assert bytes(u.mem_read(start,len(before)))==want and bytes(u.mem_read(sstart,len(source)))==source
    actual=[u.reg_read(r) for r in regs];assert actual[:2]==[dst,src] and actual[8]==dp and actual[19:]==args[19:]
    qwant=q.copy();qwant[0]=0
    if n>=4:
        k=n//4-1;qwant[0]=int.from_bytes(source[16+0x60+16*k:16+0x60+16*(k+1)],"little")
        qwant[1]=int.from_bytes(source[16+0x10+32*k+16:16+0x10+32*(k+1)],"little")
    assert [u.reg_read(r) for r in vectors]==qwant
    wantflags=0x60000000 if n else 0x80000000
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==wantflags
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    wantstack=bytearray(stack)
    for a,reg in ((SP-32,19),(SP-16,29),(SP-8,30)):struct.pack_into("<Q",wantstack,a-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for t in (d["derived"],d["base"]):assert bytes(u.mem_read(bias+t["got"],8))==struct.pack("<Q",bias+t["table"]["va"])
    assert bytes(u.mem_read(bias+rec["slot_va"],8))==struct.pack("<Q",bias+PBASE)
    inputs=[ROOT,seed,bias,n,dst,src,dp,bp,*before,*source]
    result=[actual[0],actual[1],actual[8],wantflags,len(reads),len(writes),*bytes(u.mem_read(start,len(before)))]
    return dict(va=ROOT,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),vptr_events=vptr_events,gp_in=args,gp_out=actual,simd_in=[str(x) for x in q],simd_out=[str(x) for x in qwant])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank,i);rejected=[];cases=[]
        with (out/"dropping_effect_copy_fixtures.txt").open("w") as f:
            f.write("gt403-dropping-effect-copy-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=INSPECT,rank_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"dropping_effect_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
