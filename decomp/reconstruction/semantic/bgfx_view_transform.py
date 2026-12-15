#!/usr/bin/env python3
"""Frontier188ab exact BGFX view-transform matrix writes. Both original bx byte helpers and PLT chains execute; libc memcpy/memset use explicit bounded disjoint standard byte semantics. No original libc implementation or live GPU/context lifetime claim."""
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
GROUP="d5220fb54b4ae279def80c1e61f4e79f8cf4cad923c6e3ca3d2c1ed56ae432a7"
ROOTS={0x16cb760,0x16cf14c}
PARENT=16906521459
PARENT_SHA="344363d419d75e6423d68f4b6725c3eefd2415bd3f9071ea5e2825f7c24898aa"
PARENT_SUMMARY="744f0837cf438de7bfa47b2fa43c6999b8a748491960f420d99d9ff4ebb4608c"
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
    assert len(rows)==len(ledger)==252 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8064
    assert summary["verified_union_count"]==31107 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==2 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58


COPY=0x1766240;SET=0x17663f0
IMPORTS={COPY:0x25000000,SET:0x25001000}
OFFSET=0x313b3b0;STRIDE=0xb0
def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    seg=image.segment(SLOT,8);sec=image.section(SLOT,8)
    assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None and image.sections[sec][2]&3==3
    assert rb.relocation(image,SLOT) is None and not image.overlaps_reloc(SLOT,8)
    initial=image.file_bytes(SLOT,8);assert initial==bytes(8) or (initial is None and SLOT>=seg[1] and image.sections[sec][1]==8)
    names=[s for s in image.symbols if s["section"]==sec and s["size"] and s["va"]<SLOT+8 and SLOT<s["va"]+s["size"]]
    assert all(s["va"]<=SLOT and SLOT+8<=s["va"]+s["size"] and s["info"]&15==1 for s in names)
    ctx=dict(slot=SLOT,classification=image.classify(SLOT,8),section=image.names[sec],initial="zero_fill" if initial is None else initial.hex(),containing_symbols=names,synthetic_pointer=True)
    def edge(r,b,off,kind,target,symbol):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[e["target"]] and rec["kind"]==kind and rec["target_va"]==target and rec["symbol"]==symbol
        assert e["kind"]==("tail" if off in (0,148) else "call")
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x14000000 if e["kind"]=="tail" else 0x94000000) and r["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
        return rec
    helpers={}
    for t,name,imp in ((COPY,"_ZN2bx7memCopyEPvPKvm","memcpy"),(SET,"_ZN2bx6memSetEPvhm","memset")):
        d=proof.deps[t];b=proof.exact(d)
        assert t in defined and len(b)==4 and name in d["aliases"] and not image.overlaps_reloc(t,4) and len(d["edges"])==1
        rec=edge(d,b,0,"import_plt",0,imp)
        assert image.segment(IMPORTS[t],4) is None
        helpers[t]=dict(va=t,name=d["name"],words=words(b),body_sha256=digest(b),binding=rec,import_va=IMPORTS[t])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);descs={}
    g=proof.groups[GROUP];assert {r["va"] for r in g["members"]}==ROOTS and g["size"]==200
    rep=g["representative_asm"]
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r)
        assert len(b)==200 and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b))
        assert len(r["aliases"])==1
        bindings=[edge(r,b,o,"defined_plt",t,n) for o,t,n in [(64,COPY,"_ZN2bx7memCopyEPvPKvm"),(76,SET,"_ZN2bx6memSetEPvhm"),(148,COPY,"_ZN2bx7memCopyEPvPKvm"),(160,SET,"_ZN2bx6memSetEPvhm")]]
        assert len(r["edges"])==4 and bindings[0]==bindings[2] and bindings[1]==bindings[3]
        ws=list(struct.unpack("<50I",b))
        a=ws[3];assert a&0x9f00001f==0x90000008
        page=((v+12)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
        assert page+0xa50+8==SLOT and ws[4]==0x91294108 and ws[5]==0xf9400515
        asm=[(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]
        expected=[]
        for x in rep:
            off=x["offset"];m=x["mnemonic"];s=x["operands"]
            if off in (56,68,124):s=s.rsplit("#",1)[0]+f"#0x{v+{56:72,68:100,124:152}[off]:x}"
            elif off==12:s=f"x8, #0x{page:x}"
            elif off in (64,76,148,160):s=f"#0x{bindings[(64,76,148,160).index(off)]['branch_va']:x}"
            expected.append((m,s))
        assert asm==expected,(hex(v),asm,expected)
        descs[v]=dict(root=v,name=r["name"],words=words(b),body_sha256=digest(b),bindings=bindings[:2],helpers=helpers,context=ctx)
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);m=seed//2;mode=m%4
    view=(0,1,7,255)[m//4];rawview=view|((0xfeed1234+m)<<16)
    ctx=0x10000000+(m//4)*0x100000;dst=ctx+OFFSET+STRIDE*view
    srcs=[BUF+16*(m%4),ARG+16*(m%4)]
    live=[bool(mode&1),bool(mode&2)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)]
    args[:3]=[rawview,srcs[0] if live[0] else 0,srcs[1] if live[1] else 0];args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    flags=m<<28;before=bytes((seed*19+j*7)&255 for j in range(STRIDE+32));start=dst-16
    sources=[bytes((seed*31+j*13+k*83)&255 for j in range(64)) for k in range(2)]
    identity=struct.pack("<16I",*[0x3f800000 if j%5==0 else 0 for j in range(16)])
    want=bytearray(before)
    for k in range(2):want[16+64*k:16+64*(k+1)]=sources[k] if live[k] else identity
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[];events=[];import_rd=set();import_wr=set()
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def qword(x):return struct.pack("<Q",x)
    def body(at,ws):mem(bias+at,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],qword(bias+t))
    body(v,d["words"]);mem(bias+SLOT,qword(ctx))
    for k,t in enumerate((COPY,SET)):
        h=d["helpers"][t];plt(d["bindings"][k],t);body(t,h["words"]);plt(h["binding"],IMPORTS[t]);mem(bias+IMPORTS[t],b"\xc0\x03\x5f\xd6")
    mem(start,before)
    for a,s in zip(srcs,sources):mem(a-16,bytes([0xa5])*16+s+bytes([0x5a])*16)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    saved=span(SP-48,8)|span(SP-32,32)
    rd=span(bias+SLOT,8)|saved;wr=set(saved);expected=[];want_events=[];want_ir=set();want_iw=span(dst,128)
    def tr(a,lo,hi):expected.extend(range(a+lo,a+hi+4,4))
    def call(k):
        t=COPY if live[k] else SET;h=d["helpers"][t];rec=d["bindings"][0 if live[k] else 1]
        for x in (rec,h["binding"]):rd.update(span(bias+x["slot_va"],8))
        tr(rec["branch_va"],0,12);tr(t,0,0);tr(h["binding"]["branch_va"],0,12);tr(IMPORTS[t],0,0)
        a=dst+64*k;s=srcs[k] if live[k] else 0
        lr=(bias+v+(68 if live[k] else 80)) if k==0 else STOP if live[k] else bias+v+164
        want_events.append([t,a,s,64,lr,SP if k==1 and live[k] else SP-48])
        if live[k]:want_ir.update(span(s,64))
        else:
            for i in (0,20,40,60):wr.update(span(a+i,4))
    tr(v,0,56)
    if live[0]:tr(v,60,64);call(0);tr(v,68,68)
    else:tr(v,72,76);call(0);tr(v,80,96)
    tr(v,100,124)
    if live[1]:tr(v,128,148);call(1)
    else:tr(v,152,160);call(1);tr(v,164,196)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected_write",at,size))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected_read",at,size))
            reads.update(s)
    def step(uc,at,size,_):
        pc=at-bias
        if size!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc in IMPORTS.values():
            k=len(events)
            if k>=2:return fail("extra import")
            t=COPY if pc==IMPORTS[COPY] else SET
            a,s,n=[u.reg_read(regs[i]) for i in range(3)]
            event=[t,a,s,n,u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
            if event!=want_events[k]:return fail(("import_args",event,want_events[k]))
            # Explicit standard disjoint memcpy / zero memset boundary, not
            # original libc execution. Audit these host-side accesses separately.
            if t==COPY:
                if span(a,n)&span(s,n):return fail("overlap")
                blob=bytes(u.mem_read(s,n));import_rd.update(span(s,n))
            else:
                if s!=0:return fail("nonzero memset")
                blob=bytes(n)
            u.mem_write(a,blob);import_wr.update(span(a,n));u.reg_write(regs[0],a);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=160)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    assert events==want_events and reads==rd and writes==wr and import_rd==want_ir and import_wr==want_iw
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();last=COPY if live[1] else SET;h=d["helpers"][last]
    wanted[0]=dst+64;wanted[1]=srcs[1] if live[1] else 0;wanted[2]=64
    wanted[8]=ctx+STRIDE*view if live[1] else 0x3f800000;wanted[9]=OFFSET+64
    wanted[16]=bias+h["binding"]["slot_va"];wanted[17]=bias+IMPORTS[last]
    assert actual==wanted,(hex(v),seed,[(i,x,y) for i,(x,y) in enumerate(zip(actual,wanted)) if x!=y])
    assert [u.reg_read(r) for r in vectors]==q and u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert bytes(u.mem_read(start,len(before)))==want
    for a,s in zip(srcs,sources):assert bytes(u.mem_read(a-16,96))==bytes([0xa5])*16+s+bytes([0x5a])*16
    assert bytes(u.mem_read(bias+SLOT,8))==qword(ctx)
    for k,t in enumerate((COPY,SET)):
        h=d["helpers"][t];assert bytes(u.mem_read(bias+d["bindings"][k]["slot_va"],8))==qword(bias+t)
        assert bytes(u.mem_read(bias+h["binding"]["slot_va"],8))==qword(bias+IMPORTS[t])
    wantstack=bytearray(stack)
    for a,reg in ((SP-48,22),(SP-32,21),(SP-24,20),(SP-16,19),(SP-8,30)):
        struct.pack_into("<Q",wantstack,a-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    inputs=[v,seed,bias,rawview,ctx,*args[:3],SP,flags,*before,*sources[0],*sources[1]]
    result=[dst,actual[0],actual[1],actual[2],len(reads),len(writes),len(import_rd),len(import_wr),*bytes(u.mem_read(start,len(before)))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),import_reads=sorted(import_rd),import_writes=sorted(import_wr),events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_view_transform_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-view-transform-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_view_transform_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
