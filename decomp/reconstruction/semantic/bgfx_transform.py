#!/usr/bin/env python3
"""Frontier188am BGFX transform allocation and copy. Exact original noncontended LDAXR/STLXR, initialized encoder/frame, bounded saturating counter, explicit disjoint memcpy. No concurrent retry or GPU/lifetime claim."""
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
GROUPS=("1a32f5ceff8b1857a5ed0f30bca9b7e9c9aceb392497bd88d796a6d13de30ea5","6756937da4a68ab50bcac4fab768fa2e2e9fa25b98fc6427e718513ad3c75640")
ROOTSETS=({0x16c3358,0x16cf654},{0x16cbd0c,0x16d032c})
ROOTS=set().union(*ROOTSETS)
PARENT=16914386639
PARENT_SHA="f52038b8cbd5e65a9068d887ee14f4762a1d82abe1fe258bb1fb9032fe0dc80e"
PARENT_SUMMARY="43e9cfd687cfb27516ecac43f6995f1d79c1376de6a58403854e7600a4218193"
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
    assert len(rows)==len(ledger)==287 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==9184
    assert summary["verified_union_count"]==31142 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



LOCK=0x1770144;UNLOCK=0x1770148;COPY=0x1766240
HELPERS={COPY:("_ZN2bx7memCopyEPvPKvm","memcpy",0x25002000)}
SIZES=(224,244)
CALLS=(188,208)
FRAME=0x10000000;CTX=0x20000000;COUNTER=0x17b2720;MATRIX=0x13b2720
CASES=((0,0,0),(65535,7,0),(42,3,0),(0,0,1),(1,1,1),(7,3,1),(31,7,1),(65530,7,1),(65534,8,1),(65535,1,1),(65535,0,1),(65534,1,1),(65533,0,1),(128,8,1),(65528,8,1),(65532,3,1))
def derive(data,current,defined,base,rank):
    assert len(data)==31481784 and digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    seg=image.segment(SLOT,8);sec=image.section(SLOT,8)
    assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None and image.names[sec]==".bss"
    assert rb.relocation(image,SLOT) is None and not image.overlaps_reloc(SLOT,8)
    initial=image.file_bytes(SLOT,8);assert initial==bytes(8) or (initial is None and SLOT>=seg[1] and image.sections[sec][1]==8)
    def edge(r,b,off,kind,target,symbol,tail):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==mc.STUBS[e["target"]] and rec["kind"]==kind and rec["target_va"]==target and rec["symbol"]==symbol
        assert e["kind"]==("tail" if tail else "call")
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x14000000 if tail else 0x94000000) and r["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"] and not image.overlaps_reloc(rec["branch_va"],16)
        return rec
    name,imp,addr=HELPERS[COPY];d=proof.deps[COPY];b=proof.exact(d)
    assert COPY in base and len(b)==4 and name in d["aliases"] and not image.overlaps_reloc(COPY,4) and len(d["edges"])==1
    helper=dict(va=COPY,name=d["name"],words=words(b),body_sha256=digest(b),binding=edge(d,b,0,"import_plt",0,imp,True),import_va=addr)
    assert image.segment(addr,4) is None
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);descs={}
    for mode,key in enumerate(GROUPS):
        g=proof.groups[key];sz=SIZES[mode];off=CALLS[mode]
        assert {r["va"] for r in g["members"]}==ROOTSETS[mode] and g["size"]==sz
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r)
            assert len(b)==sz and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            rec=edge(r,b,off,"defined_plt",COPY,name,False);assert len(r["edges"])==1
            ws=list(struct.unpack("<"+"I"*(sz//4),b));expected=[]
            for x in g["representative_asm"]:
                o=x["offset"];m=x["mnemonic"];s=x["operands"]
                if o==off:s=f"#0x{rec['branch_va']:x}"
                elif m.startswith("b.") or m in ("b","cbz","cbnz","tbz","tbnz"):
                    old=int(s.rsplit("#",1)[1],16);s=s.rsplit("#",1)[0]+f"#0x{old+v-g['members'][0]['va']:x}"
                expected.append((m,s))
            assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
            if mode:
                a=ws[2];assert a&0x9f00001f==0x90000008
                page=((v+8)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
                assert page+0xa50+8==SLOT and ws[3]==0x91294108
            descs[v]=dict(root=v,name=r["name"],mode=mode,words=words(b),body_sha256=digest(b),binding=rec,helper=helper)
    assert set(descs)==ROOTS
    return descs

def replay(d,seed):
    v=d["root"];mode=d["mode"];m=seed//2;bias=0x40000000+((seed&1)<<32)
    old,count,nonnull=CASES[m];enc=OBJ;frame=FRAME;ctx=CTX;counter=frame+COUNTER;dest=frame+MATRIX+64*old
    n=64*min(count,65535-old) if nonnull else 0
    size=min(512,(65536-old)*64-32);assert size>=n
    before=bytes((seed*19+j*7)&255 for j in range(size));after=bytearray(before)
    data=bytes((seed*31+j*13)&255 for j in range(512));after[:n]=data[:n]
    encoder=bytearray((seed*11+j*5)&255 for j in range(128));struct.pack_into("<Q",encoder,0,frame)
    want=bytearray(encoder);result=old if nonnull else 0;new=min(65535,old+count) if nonnull else old
    struct.pack_into("<I",want,0x54,result);struct.pack_into("<H",want,0x72,count)
    cbytes=struct.pack("<I",old)+bytes([0x6b])*12;cwant=struct.pack("<I",new)+cbytes[4:]
    def guard(b):return bytes([0xa5])*16+bytes(b)+bytes([0x5a])*16
    regions={enc-16:(guard(encoder),guard(want)),ARG-16:(guard(data),guard(data)),dest-16:(guard(before),guard(after)),counter:(cbytes,cwant)}
    rd=span(SP-32,32);wr=span(SP-32,32)|span(enc+0x54,4)|span(enc+0x72,2)
    if mode:
        b=struct.pack("<Q",enc);regions[ctx+0x3d8-16]=(guard(b),guard(b))
        rd|=span(bias+SLOT,8)|span(ctx+0x3d8,8)
    if nonnull:rd|=span(enc,8)|span(counter,4);wr|=span(counter,4)
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[30]=STOP
    rawcount=(0xabcdef0123450000 if m&1 else 0)|count
    if mode:args[:2]=[ARG if nonnull else 0,rawcount]
    else:args[:3]=[enc,ARG if nonnull else 0,rawcount]
    off=CALLS[mode];rec=d["binding"];helper=d["helper"];imp=helper["binding"];ep=helper["import_va"]
    # Independent trace selection: no retry, first exclusive store succeeds.
    shift=16*mode
    if nonnull:
        offsets=list(range(0,64+shift,4))
        offsets+=([92,96,100,104] if old==65535 else [64,68,72,76,80,84])
        # Only the common-body offsets are shifted in global entry.
        if mode:offsets=list(range(0,80,4))+[x+16 for x in ([92,96,100,104] if old==65535 else [64,68,72,76,80,84])]
        offsets += [x+shift for x in ([108,112,116,120] if old==65535 else [108,112,116,120,124,128,132])]
        offsets += list(range(148+shift,off+4,4))
        trace=[v+x for x in offsets]+list(range(rec["branch_va"],rec["branch_va"]+16,4))+[COPY]+list(range(imp["branch_va"],imp["branch_va"]+16,4))+[ep]+[v+off+4]+list(range(v+off+12,v+SIZES[mode],4))
        rd|=span(bias+rec["slot_va"],8)|span(bias+imp["slot_va"],8)
    else:
        trace=list(range(v,v+(36 if mode else 20),4))+list(range(v+off+8,v+SIZES[mode],4))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();reads=set();writes=set();ir=set();iw=set();actual_trace=[];events=[];bad=[]
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],struct.pack("<Q",bias+t))
    body(v,d["words"]);plt(rec,COPY);body(COPY,helper["words"]);plt(imp,ep);mem(bias+ep,b"\xc0\x03\x5f\xd6")
    if mode:mem(bias+SLOT,struct.pack("<Q",ctx))
    for at,(b,_) in regions.items():mem(at,b)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,m<<28);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,length,val,_):
        s=span(at,length)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected write",hex(at),length))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected read",hex(at),length))
            reads.update(s)
    def step(uc,at,length,_):
        pc=at-bias
        if length!=4 or len(actual_trace)>=len(trace) or pc!=trace[len(actual_trace)]:return fail(("trace",hex(pc),hex(trace[len(actual_trace)]) if len(actual_trace)<len(trace) else None))
        actual_trace.append(pc)
        if pc!=ep:return
        a,b,c=[u.reg_read(regs[j]) for j in range(3)]
        event=[a,b,c,u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
        if events or not nonnull or event!=[dest,ARG,n,bias+v+off+4,SP-32]:return fail(("copy args",event))
        if span(a,c)&span(b,c) or bytes(u.mem_read(counter,4))!=struct.pack("<I",new):return fail("counter or overlap")
        if c:u.mem_write(a,bytes(u.mem_read(b,c)))
        ir.update(span(b,c));iw.update(span(a,c))
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*128+j)
        u.reg_write(regs[0],a);u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7)%16)<<28);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=256)
    assert not bad and actual_trace==trace and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,actual_trace)
    assert reads==rd and writes==wr and ir==span(ARG,n) and iw==span(dest,n)
    assert len(events)==nonnull
    actual=[u.reg_read(r) for r in regs];actual_q=[u.reg_read(r) for r in vectors]
    assert actual[0]==result and actual[19:]==args[19:] and actual_q==q
    if nonnull:
        expected=args.copy();expected[:19]=[0x6a00000000000000+seed*128+j for j in range(19)];expected[0]=result
        assert actual==expected and u.reg_read(ac.UC_ARM64_REG_NZCV)==((m+7)%16)<<28
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    wantstack=bytearray(stack)
    for o,reg in ((-32,21),(-24,20),(-16,19),(-8,30)):struct.pack_into("<Q",wantstack,SP+o-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for at,(_,b) in regions.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(v),seed,hex(at))
    if mode:assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    for record,target in ((rec,COPY),(imp,ep)):assert bytes(u.mem_read(bias+record["slot_va"],8))==struct.pack("<Q",bias+target)
    inputs=[v,seed,mode,old,count,nonnull,size,*data,*before,*encoder]
    resultrow=[actual[0],new,len(reads),len(writes),len(ir),len(iw),len(events),*bytes(u.mem_read(dest,size)),*bytes(u.mem_read(enc,128))]
    return dict(va=v,seed=seed,inputs=inputs,result=resultrow,trace=trace,reads=sorted(reads),writes=sorted(writes),import_reads=sorted(ir),import_writes=sorted(iw),events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in actual_q],nzcv=u.reg_read(ac.UC_ARM64_REG_NZCV))
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_transform_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-transform-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_transform_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
