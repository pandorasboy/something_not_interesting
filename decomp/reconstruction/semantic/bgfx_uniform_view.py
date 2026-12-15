#!/usr/bin/env python3
"""Frontier188al BGFX uniform writes, shader-uniform enumeration and bounded view ordering. Original bodies, PLT chains, explicit disjoint memcpy and successful uncontended mutex boundaries; no GPU or live resource lifetime claim."""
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
GROUPS=("f10fa8998dd3f6515a116ac30521ecd5525f52df670bc0160b988954b2f505c9","d89c894dc3ecbd667f028ca3a9bcd348857df0be115d61fb1220555467df9984","a6f88fab31ecadab855c0d0ea81920b18639d16814aed59f06b67d36aa69dc08","567c48dbd591871e01fb1d7ccd54e120428e070ac78f267883e1f0afd7b0d4bd")
ROOTSETS=({0x16f0028},{0x16e3c94},{0x16c7660,0x16cdfcc},{0x16cb828,0x16cf214})
ROOTS=set().union(*ROOTSETS)
PARENT=16910979746
PARENT_SHA="e7c06fce390a5a164fd335e458ec38e774c777c239fed934302eca4d0c8edf77"
PARENT_SUMMARY="8d3cc67f02bd343fdfe4ebbbef06271195187ed753f792614740a05cecd96ff6"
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
    assert len(rows)==len(ledger)==281 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8992
    assert summary["verified_union_count"]==31136 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==6 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



LOCK=0x1770144;UNLOCK=0x1770148;COPY=0x1766240
HELPERS={LOCK:("_ZN2bx5Mutex4lockEv","pthread_mutex_lock",0x25000000),UNLOCK:("_ZN2bx5Mutex6unlockEv","pthread_mutex_unlock",0x25001000),COPY:("_ZN2bx7memCopyEPvPKvm","memcpy",0x25002000)}
OFFSETS=(0x71bd0,0x84920,0x3106200,0x313ad90)
SIZES=(36,36,188,316)
PLANS=(((32,COPY),),((32,COPY),),((44,LOCK),(128,COPY),(164,UNLOCK)),((72,COPY),))
LITERAL=0x18a0190
def derive(data,current,defined,base,rank):
    assert len(data)==31481784 and digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    seg=image.segment(SLOT,8);sec=image.section(SLOT,8)
    assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None and image.sections[sec][2]&3==3
    assert rb.relocation(image,SLOT) is None and not image.overlaps_reloc(SLOT,8)
    initial=image.file_bytes(SLOT,8);assert initial==bytes(8) or (initial is None and SLOT>=seg[1] and image.sections[sec][1]==8)
    assert image.names[sec]==".bss"
    literal=image.immutable(LITERAL,32);assert literal is not None and len(literal)==32
    # Vector lanes are original read-only image data, not fixture-supplied values.
    def edge(r,b,off,kind,target,symbol,tail):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[e["target"]] and rec["kind"]==kind and rec["target_va"]==target and rec["symbol"]==symbol
        assert e["kind"]==("tail" if tail else "call")
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x14000000 if tail else 0x94000000) and r["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"] and not image.overlaps_reloc(rec["branch_va"],16)
        return rec
    helpers={}
    for t,(name,imp,addr) in HELPERS.items():
        d=proof.deps[t];b=proof.exact(d)
        assert t in base and len(b)==4 and name in d["aliases"] and not image.overlaps_reloc(t,4) and len(d["edges"])==1
        rec=edge(d,b,0,"import_plt",0,imp,True)
        assert image.segment(addr,4) is None
        helpers[t]=dict(va=t,name=d["name"],words=words(b),body_sha256=digest(b),binding=rec,import_va=addr)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);descs={}
    for mode,key in enumerate(GROUPS):
        g=proof.groups[key];sz=SIZES[mode];plan=PLANS[mode]
        assert {r["va"] for r in g["members"]}==ROOTSETS[mode] and g["size"]==sz
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r)
            assert len(b)==sz and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            bindings={off:edge(r,b,off,"defined_plt",t,HELPERS[t][0],mode!=2) for off,t in plan}
            assert len(r["edges"])==len(plan)
            ws=list(struct.unpack("<"+"I"*(sz//4),b));expected=[]
            for x in g["representative_asm"]:
                off=x["offset"];m=x["mnemonic"];s=x["operands"]
                if off in bindings:s=f"#0x{bindings[off]['branch_va']:x}"
                elif m.startswith("b.") or m in ("b","cbz","cbnz","tbz","tbnz"):
                    old=int(s.rsplit("#",1)[1],16);s=s.rsplit("#",1)[0]+f"#0x{old+v-g['members'][0]['va']:x}"
                expected.append((m,s))
            assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
            if mode>=2:
                ao=12 if mode==2 else 0
                a=ws[ao//4];reg=8 if mode==2 else 9
                assert a&0x9f00001f==0x90000000|reg
                page=((v+ao)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
                assert page+0xa50+8==SLOT and ws[ao//4+1]==(0x91294108 if mode==2 else 0x91294129)
            descs[v]=dict(root=v,name=r["name"],mode=mode,words=words(b),body_sha256=digest(b),bindings=list(bindings.values()),helpers={t:helpers[t] for _,t in plan},data_offset=OFFSETS[mode],literal=literal.hex() if mode==3 else "")
    assert set(descs)==ROOTS
    return descs

# Four independent domains share one guarded replay engine. Source and
# destination are disjoint, initialized, and never alias context or stack.
LENGTHS=(0,1,2,7,8,15,16,17,31,32,63,64,3,33,127,128)
SHADER=((0xffff,0,0,0),(0xffff,7,9,1),(0,0,0,1),(1,7,0,1),(2,0,7,1),(3,7,3,1),(4,7,7,1),(5,7,9,1),(6,3,7,0),(7,0,7,0),(8,64,64,1),(9,64,17,1),(10,32,64,1),(11,1,1,0),(12,15,16,1),(31,31,32,1))
VIEWS=((0,0,0),(0,1,0),(7,7,0),(19,15,0),(0,16,0),(1,17,0),(5,31,0),(9,32,0),(31,63,0),(128,64,0),(250,16,0),(256,3,0),(7,0,1),(3,17,1),(240,64,1),(0,256,1))
def replay(d,seed):
    v=d["root"];mode=d["mode"];m=seed//2;bias=0x40000000+((seed&1)<<32)
    ctx=0x10000000+(m%4)*0x100000;mutex=ctx+0x1c0
    src=ARG;dst=BUF;data=bytes((seed*31+j*13)&255 for j in range(512));before=bytes((seed*19+j*7)&255 for j in range(512));after=bytearray(before)
    high=(0xabcdef0123450000 if m&1 else 0)
    regions={src-16:bytes([0xa5])*16+data+bytes([0x5a])*16,dst-16:bytes([0xa5])*16+before+bytes([0x5a])*16}
    rd=set();wr=set();ird=set();iwr=set();protected=set();value=None
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[30]=STOP
    planned=[];root_steps=[]
    def offsets(lo,hi):root_steps.extend(range(lo,hi+4,4))
    if mode<2:
        idx=(m*7)%32;count=LENGTHS[m];n=count;out=1;limit=0
        args[:4]=[ctx,high|idx,src,(0xaabbccdd00000000 if m&2 else 0)|count]
        slot=ctx+OFFSETS[mode]+8*idx
        table=bytearray((seed+j*5)&255 for j in range(32));struct.pack_into("<Q",table,8,dst);regions[slot-8]=bytes(table)
        rd|=span(slot,8);after[:n]=data[:n]
        offsets(0,32);planned=[(COPY,dst,src,n,STOP,SP)];value=dst
    elif mode==2:
        idx,count,limit,out=SHADER[m];n=2*min(count,limit) if idx!=0xffff and out else 0
        args[:3]=[high|idx,dst if out else 0,(0x12340000 if m&2 else 0)|limit]
        rd|=span(bias+SLOT,8)|span(SP-48,48);wr|=span(SP-48,48)
        regions[mutex-16]=bytes([0xa5])*16+bytes([0x33])*64+bytes([0x5a])*16
        planned=[(LOCK,mutex,0,0,bias+v+48,SP-48)]
        offsets(0,56)
        if idx==0xffff:
            offsets(60,64);value=0
        else:
            at=ctx+OFFSETS[mode]+40*idx
            record=bytearray((seed*7+j*11)&255 for j in range(40));struct.pack_into("<Q",record,0,src);struct.pack_into("<H",record,32,count)
            regions[at-16]=bytes([0xa5])*16+record+bytes([0x5a])*16
            rd|=span(at+32,2);protected|=span(at+32,2);value=count
            root_steps.append(68)
            if out:
                rd|=span(at,8);protected|=span(at,8);offsets(72,132)
                planned.append((COPY,dst,src,n,bias+v+132,SP-48));after[:n]=data[:n]
            else:offsets(136,152)
            root_steps.append(156)
        offsets(160,184);planned.append((UNLOCK,mutex,0,0,bias+v+168,SP-48))
    else:
        idx,count,out=VIEWS[m];limit=0;n=2*min(count,256-idx)
        args[:3]=[high|idx,((0x23450000 if m&2 else 0)|count),src if out else 0]
        dest=ctx+OFFSETS[mode];regions.pop(dst-16);dst=dest;regions[dst-16]=bytes([0xa5])*16+before+bytes([0x5a])*16
        rd|=span(bias+SLOT,8)
        offsets(0,36)
        if out:
            offsets(40,72);planned=[(COPY,dst+2*idx,src,n,STOP,SP)]
            after[2*idx:2*idx+n]=data[:n];value=dst+2*idx
        else:
            k=n//2
            for j in range(k):struct.pack_into("<H",after,2*(idx+j),idx+j)
            wr|=span(dst+2*idx,n);root_steps.append(76)
            if not k:root_steps.append(312)
            else:
                offsets(80,84)
                if k<16:offsets(88,92);loops=0
                else:
                    offsets(96,196);loops=k//16
                    rd|=span(bias+LITERAL,32)
                    for _ in range(loops):offsets(200,264)
                    offsets(268,272)
                if k!=16*loops:
                    offsets(276,280)
                    for _ in range(k-16*loops):offsets(284,308)
                root_steps.append(312)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();import_reads=set();import_writes=set();events=[];bad=[];held=False
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],struct.pack("<Q",bias+t))
    body(v,d["words"])
    if mode>=2:mem(bias+SLOT,struct.pack("<Q",ctx))
    if mode==3:mem(bias+LITERAL,bytes.fromhex(d["literal"]))
    bind={off:(rec,t) for (off,t),rec in zip(PLANS[mode],d["bindings"])}
    expected=[];imports={}
    for off in root_steps:
        expected.append(v+off)
        if off in bind:
            rec,t=bind[off];h=d["helpers"][t];plt(rec,t);body(t,h["words"]);plt(h["binding"],h["import_va"]);mem(bias+h["import_va"],b"\xc0\x03\x5f\xd6")
            imports[h["import_va"]]=t
            rd|=span(bias+rec["slot_va"],8)|span(bias+h["binding"]["slot_va"],8)
            expected.extend(range(rec["branch_va"],rec["branch_va"]+16,4));expected.append(t)
            expected.extend(range(h["binding"]["branch_va"],h["binding"]["branch_va"]+16,4));expected.append(h["import_va"])
    for at,b in regions.items():mem(at,b)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,m<<28);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if s&protected and not held:return fail(("protected access outside lock",at))
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected write",at,size))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected read",at,size))
            reads.update(s)
    def step(uc,at,size,_):
        nonlocal held
        pc=at-bias
        if size!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc not in imports:return
        t=imports[pc];k=len(events)
        a,b,c=[u.reg_read(regs[j]) for j in range(3)]
        event=(t,a,b if t==COPY else 0,c if t==COPY else 0,u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP))
        if k>=len(planned) or event!=planned[k]:return fail(("boundary arguments",event,planned))
        if t==LOCK:
            if held or bytes(u.mem_read(dst,512))!=before:return fail("lock state")
            held=True;ret=0
        elif t==COPY:
            if (mode==2 and not held) or span(a,c)&span(b,c) or bytes(u.mem_read(dst,512))!=before:return fail("copy state")
            if c:u.mem_write(a,bytes(u.mem_read(b,c)))
            import_reads.update(span(b,c));import_writes.update(span(a,c));ret=a
        else:
            if not held or bytes(u.mem_read(dst,512))!=after:return fail("unlock state")
            held=False;ret=0
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*128+k*32+j)
        u.reg_write(regs[0],ret);u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7+k)%16)<<28);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=2048)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    assert not held and events==planned and reads==rd and writes==wr
    for t,a,b,c,lr,sp in planned:
        if t==COPY:ird|=span(b,c);iwr|=span(a,c)
    assert import_reads==ird and import_writes==iwr
    actual=[u.reg_read(r) for r in regs];actual_q=[u.reg_read(r) for r in vectors]
    assert actual[19:]==args[19:] and actual_q[8:16]==q[8:16]
    if value is not None:
        assert actual[0]==value
        wanted=args.copy();k=len(events)-1;wanted[:19]=[0x6a00000000000000+seed*128+k*32+j for j in range(19)];wanted[0]=value
        assert actual==wanted and actual_q==q and u.reg_read(ac.UC_ARM64_REG_NZCV)==((m+7+k)%16)<<28
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    wantstack=bytearray(stack)
    if mode==2:
        for off,reg in ((-48,23),(-40,22),(-32,21),(-24,20),(-16,19),(-8,30)):struct.pack_into("<Q",wantstack,SP+off-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for at,b in regions.items():assert bytes(u.mem_read(at,len(b)))==(bytes([0xa5])*16+after+bytes([0x5a])*16 if at==dst-16 else b)
    if mode>=2:assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    if mode==3:assert bytes(u.mem_read(bias+LITERAL,32))==bytes.fromhex(d["literal"])
    for off in root_steps:
        if off in bind:
            rec,t=bind[off];h=d["helpers"][t];assert bytes(u.mem_read(bias+rec["slot_va"],8))==struct.pack("<Q",bias+t)
            assert bytes(u.mem_read(bias+h["binding"]["slot_va"],8))==struct.pack("<Q",bias+h["import_va"])
    # The void identity-order path does not promise a return value.
    inputs=[v,seed,mode,idx,count,limit,out,*data,*before]
    result=[actual[0] if mode==2 else 0,len(reads),len(writes),len(import_reads),len(import_writes),len(events),*bytes(u.mem_read(dst,512))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),import_reads=sorted(import_reads),import_writes=sorted(import_writes),events=events,gp_in=args,gp_out=actual,simd_in=[str(x) for x in q],simd_out=[str(x) for x in actual_q],nzcv=u.reg_read(ac.UC_ARM64_REG_NZCV))
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_uniform_view_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-uniform-view-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_uniform_view_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
