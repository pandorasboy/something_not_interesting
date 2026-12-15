#!/usr/bin/env python3
"""Frontier188an BGFX statistics snapshot and debug-text image. Bounded initialized context, single-owner successful mutex boundary, disjoint text buffers and clipping. No real GPU, mutex contention, live lifetime or overlapping image contract."""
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
GROUPS=("962e29affcccc6d66b32a93e5f6e75ae35055cacea7bc2df72ecfa869d8e8b05","04e0c0e96a60a541cc26217ddaab62843dd8455b0dce9c16c3043391ee9214ee")
ROOTSETS=({0x16c41cc,0x16ccea0},{0x16c4730,0x16cd4f4})
ROOTS=set().union(*ROOTSETS)
PARENT=16913838661
PARENT_SHA="466989e7fc291380f568466f5dc963f9c412801d5155d2186b75add7ad827044"
PARENT_SUMMARY="2ec80b1c18cc1f92a3e03d162f3ebfb5d7e7be8f23602d37db42886293665425"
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
    assert len(rows)==len(ledger)==291 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==9312
    assert summary["verified_union_count"]==31146 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



LOCK=0x1770144;UNLOCK=0x1770148;COPY=0x1766240
HELPERS={LOCK:("_ZN2bx5Mutex4lockEv","pthread_mutex_lock",0x25000000),UNLOCK:("_ZN2bx5Mutex6unlockEv","pthread_mutex_unlock",0x25001000)}
OFFSETS=(0x17e1528,0)
CALLS=((28,480),(64,504))
SIZES=(500,508)
def derive(data,current,defined,base,rank):
    assert len(data)==31481784 and digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    seg=image.segment(SLOT,8);sec=image.section(SLOT,8)
    assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None and image.sections[sec][2]&3==3
    assert rb.relocation(image,SLOT) is None and not image.overlaps_reloc(SLOT,8)
    initial=image.file_bytes(SLOT,8);assert initial==bytes(8) or (initial is None and SLOT>=seg[1] and image.sections[sec][1]==8)
    names=[s for s in image.symbols if s["section"]==sec and s["size"] and s["va"]<SLOT+8 and SLOT<s["va"]+s["size"]]
    assert all(s["va"]<=SLOT and SLOT+8<=s["va"]+s["size"] and s["info"]&15==1 for s in names)
    ctx=dict(slot=SLOT,classification=image.classify(SLOT,8),section=image.names[sec],initial="zero_fill" if initial is None else initial.hex(),containing_symbols=names,synthetic_pointer=True)
    def edge(r,b,off,kind,target,symbol,tail):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[e["target"]] and rec["kind"]==kind and rec["target_va"]==target and rec["symbol"]==symbol
        assert e["kind"]==("tail" if tail else "call")
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x14000000 if tail else 0x94000000) and r["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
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
        g=proof.groups[key];sz=SIZES[mode]
        assert {r["va"] for r in g["members"]}==ROOTSETS[mode] and g["size"]==sz
        plan=list(zip(CALLS[mode],(LOCK,UNLOCK)))
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r)
            assert len(b)==sz and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            bindings={off:edge(r,b,off,"defined_plt",t,HELPERS[t][0],mode==1 and t==UNLOCK) for off,t in plan}
            assert len(r["edges"])==len(plan)
            ws=list(struct.unpack("<"+"I"*(sz//4),b));ao=8 if mode==0 else 20;a=ws[ao//4];assert a&0x9f00001f==0x90000008
            page=((v+ao)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
            assert page+0xa50+8==SLOT and ws[ao//4+1]==0x91294108
            expected=[]
            for x in g["representative_asm"]:
                off=x["offset"];m=x["mnemonic"];s=x["operands"]
                if off==ao:s=f"x8, #0x{page:x}"
                elif off in bindings:s=f"#0x{bindings[off]['branch_va']:x}"
                elif m.startswith("b.") or m in ("b","cbz","cbnz","tbz","tbnz"):
                    old=int(s.rsplit("#",1)[1],16);s=s.rsplit("#",1)[0]+f"#0x{old+v-g['members'][0]['va']:x}"
                expected.append((m,s))
            assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
            ws[ao//4]&=0x9f00001f
            for off in bindings:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            descs[v]=dict(root=v,name=r["name"],mode=mode,words=words(b),body_sha256=digest(b),bindings=list(bindings.values()),helpers={t:helpers[t] for _,t in plan},context=ctx,data_offset=OFFSETS[mode])
    assert set(descs)==ROOTS
    return descs
# Source offsets, source widths, destination offsets (relative to Stats).
FIELDS=((0x17ba76c,4,0xb0,2),(0x17ba770,4,0xb2,2),(12,2,0xb4,2),(14,2,0xb6,2),(0x3d0,8,0xd0,8),
        *((o,2,0x58+2*j,2) for j,o in enumerate((0x30ea288,0x30ee2c8,0x30ff3e4,0x30f22cc,0x30ffdec,0x30fabdc,0x30fa3d8,0x30fb3e0,0x30ff5e8,0x30f63d4,0x30f62d0))),
        (0x3146518,8,0x70,8),(0x3146510,8,0x78,8))
CASES=((48,4,0,0,48,4),(48,4,1,1,33,2),(48,4,2,0,32,3),(48,4,0,0,31,1),
       (48,4,40,2,24,4),(48,4,48,0,2,2),(48,4,0,4,2,2),(48,4,2,2,0,3),
       (48,4,2,2,3,0),(48,4,0,0,1,1),(48,4,17,0,64,4),(48,4,0,0,64,8),
       (32,4,0,0,32,2),(16,4,0,0,15,4),(48,4,47,3,8,8),(64,4,0,0,64,4))
def fixture(mode,seed):
    m=seed//2;ctx=0x10000000+(m%4)*0x100000;render=0x18000000+(m%4)*0x100000;txt=OBJ
    W,H,x,y,w,h=CASES[m];pitch=128
    source=bytes((seed*31+j*13)&255 for j in range(512));before=bytes((seed*19+j*7)&255 for j in range(512))
    vals=[((0xfedcba9876543210+seed*0x102030405+j*0x12131415)&((1<<(8*sw))-1)) for j,(_,sw,_,_) in enumerate(FIELDS)]
    vals[2]=W;vals[3]=H
    return ctx,render,txt,W,H,x,y,w,h,pitch,source,before,vals

def replay(d,seed):
    v=d["root"];mode=d["mode"];m=seed//2;bias=0x40000000+((seed&1)<<32)
    ctx,render,txt,W,H,x,y,w,h,pitch,source,before,vals=fixture(mode,seed)
    mutex=ctx+0x1c0;dst=render+OFFSETS[0] if mode==0 else BUF
    after=bytearray(before);regions={}
    # Register only disjoint initialized regions; expected read/write sets
    # are separately computed byte-for-byte, not page permissions.
    def region(at,b,expected=None):
        b=bytes(b);e=b if expected is None else bytes(expected)
        assert len(b)==len(e) and all(not span(at,len(b))&span(a,len(p[0])) for a,p in regions.items())
        regions[at]=(b,e)
    def guard(at,b,expected=None):
        region(at-16,bytes([0xa5])*16+bytes(b)+bytes([0x5a])*16,bytes([0xa5])*16+bytes(b if expected is None else expected)+bytes([0x5a])*16)
    guard(mutex,bytes([0x33])*64)
    guard(ctx+0x2fe6048,struct.pack("<Q",render))
    # Text object pointer directly precedes the stats record.
    text=bytearray((seed+j*5)&255 for j in range(24));struct.pack_into("<Q",text,0,BUF);struct.pack_into("<HH",text,12,W,H)
    guard(txt,text)
    rd=span(bias+SLOT,8)|span(ctx+0x2fe6048,8)|span(render+0x17e1520,8)
    protected=span(ctx+0x2fe6048,8)|span(render+0x17e1520,8)
    frame=32 if mode==0 else 80
    saved=span(SP-frame,8)|span(SP-frame+16,frame-16)
    rd|=saved;wr=set(saved)
    offsets=[]
    def tr(lo,hi):offsets.extend(range(lo,hi+4,4))
    if mode==0:
        for j,(o,sw,do,dw) in enumerate(FIELDS):
            baseaddr=render if j<2 else txt if j<4 else ctx
            a=baseaddr+o
            if j not in (2,3):
                # Fields can be adjacent; no synthetic guard overlap.
                region(a,vals[j].to_bytes(sw,"little"))
            rd|=span(a,sw);protected|=span(a,sw)
            after[do:do+dw]=(vals[j]&((1<<(8*dw))-1)).to_bytes(dw,"little")
            wr|=span(dst+do,dw);protected|=span(dst+do,dw)
        region(dst-24,bytes([0xa5])*16+struct.pack("<Q",txt)+before+bytes([0x5a])*16,bytes([0xa5])*16+struct.pack("<Q",txt)+after+bytes([0x5a])*16)
        tr(0,496)
    else:
        guard(render+0x17e1520,struct.pack("<Q",txt))
        guard(ARG,source)
        tr(0,104);rd|=span(txt+12,2);protected|=span(txt+12,2)
        if x<W:
            tr(108,120);rd|=span(txt+14,2);protected|=span(txt+14,2)
            if y<H:
                ch=min(h,H-y);cw=min(w,W-x)
                tr(124,152)
                if ch:
                    tr(156,160)
                    if cw:
                        tr(164,252);rd|=span(txt,8);protected|=span(txt,8)
                        for row in range(ch):
                            tr(336,348)
                            if cw>=32:
                                # Source above destination and disjoint.
                                tr(352,380);tr(384,400);tr(256,260)
                                for k in range(cw//32):tr(264,316)
                                tr(320,328)
                                if cw%32:tr(332,332)
                            else:tr(404,404)
                            for k in range(cw%32 if cw>=32 else cw):tr(408 if k==0 else 416,452)
                            tr(456,476)
                            sa=ARG+row*pitch;da=dst+2*((y+row)*W+x)
                            rd|=span(sa,2*cw);wr|=span(da,2*cw)
                            protected|=span(sa,2*cw)|span(da,2*cw)
                            for j in range(cw):
                                a=row*pitch+2*j;b=2*((y+row)*W+x+j)
                                after[b:b+2]=source[a:a+2][::-1]
        tr(480,504)
        guard(dst,before,after)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();events=[];bad=[];held=False
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],struct.pack("<Q",bias+t))
    body(v,d["words"]);mem(bias+SLOT,struct.pack("<Q",ctx))
    plan=dict(zip(CALLS[mode],zip(d["bindings"],(LOCK,UNLOCK))))
    expected=[];imports={}
    for o in offsets:
        expected.append(v+o)
        if o in plan:
            rec,t=plan[o];helper=d["helpers"][t];imp=helper["binding"];ep=helper["import_va"]
            plt(rec,t);body(t,helper["words"]);plt(imp,ep);mem(bias+ep,b"\xc0\x03\x5f\xd6");imports[ep]=t
            rd|=span(bias+rec["slot_va"],8)|span(bias+imp["slot_va"],8)
            expected.extend(range(rec["branch_va"],rec["branch_va"]+16,4));expected.append(t)
            expected.extend(range(imp["branch_va"],imp["branch_va"]+16,4));expected.append(ep)
    for at,(b,e) in regions.items():mem(at,b)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[30]=STOP
    if mode:
        hi=0xabcdef0123450000 if m&1 else 0
        args[:6]=[hi|x,hi|y,hi|w,hi|h,ARG,hi|pitch]
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,a in zip(regs,args):u.reg_write(reg,a)
    for reg,a in zip(vectors,q):u.reg_write(reg,a)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,m<<28);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    ev=[[LOCK,mutex,bias+v+CALLS[mode][0]+4,SP-frame],[UNLOCK,mutex,STOP if mode else bias+v+484,SP if mode else SP-frame]]
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,val,_):
        s=span(at,n)
        if s&protected and not held:return fail(("protected access outside lock",hex(at)))
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected write",hex(at),n))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected read",hex(at),n))
            reads.update(s)
    def step(uc,at,n,_):
        nonlocal held
        pc=at-bias
        if n!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc not in imports:return
        t=imports[pc];k=len(events);event=[t,u.reg_read(regs[0]),u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
        if k>=2 or event!=ev[k] or held!=(t==UNLOCK):return fail(("mutex event",event))
        held=t==LOCK
        if bytes(u.mem_read(dst,512))!=(before if held else after):return fail("destination state at mutex boundary")
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*128+k*32+j)
        u.reg_write(regs[0],0);u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7+k)%16)<<28);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=8192)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace[-10:])
    assert not held and events==ev and reads==rd and writes==wr,(hex(v),seed,sorted(rd-reads),sorted(wr-writes))
    actual=[u.reg_read(r) for r in regs];actual_q=[u.reg_read(r) for r in vectors];wanted=args.copy();wanted[:19]=[0x6a00000000000000+seed*128+32+j for j in range(19)];wanted[0]=0 if mode else dst
    assert actual==wanted and actual_q[6:]==q[6:]
    if mode==0:assert actual_q==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==((m+8)%16)<<28 and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    wantstack=bytearray(stack)
    saves=((-32,20),(-16,19),(-8,30)) if mode==0 else ((-80,26),(-64,25),(-56,24),(-48,23),(-40,22),(-32,21),(-24,20),(-16,19),(-8,30))
    for off,reg in saves:struct.pack_into("<Q",wantstack,SP+off-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for at,(_,b) in regions.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(v),seed,hex(at))
    assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    for rec,t in zip(d["bindings"],(LOCK,UNLOCK)):
        helper=d["helpers"][t];assert bytes(u.mem_read(bias+rec["slot_va"],8))==struct.pack("<Q",bias+t)
        assert bytes(u.mem_read(bias+helper["binding"]["slot_va"],8))==struct.pack("<Q",bias+helper["import_va"])
    inputs=[v,seed,mode,ctx,render,W,H,x,y,w,h,pitch,*vals,*source,*before]
    result=[actual[0],len(reads),len(writes),len(events),*bytes(u.mem_read(dst,512))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),events=events,gp_in=args,gp_out=actual,simd_in=[str(a) for a in q],simd_out=[str(a) for a in actual_q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_stats_text_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-stats-text-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_stats_text_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
