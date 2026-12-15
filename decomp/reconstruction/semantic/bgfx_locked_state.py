#!/usr/bin/env python3
"""Frontier188ah BGFX deferred-release queue append and palette writes. Original mutex and copy helpers and PLT chains; explicit successful uncontended single-owner lock state and disjoint 16-byte memcpy, bounded queue counts and palette indices. No actual mutex internals, GPU release, resource ownership or live context lifetime."""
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
GROUPS=("b7fbc2695a73a00a51e2067dbbcbe75fe5ee2f87f9c10b89e302cb02627f979d","ee7386ac7f7fbc11759bded4bb35cefe3aeb221b864d74ce848b3f715993bb44","d771b561efe061a72f46f9b5379bb5265fe12818dd941f984ebb40e9583a60a9","e89d8be2a60c95db1332651d0cfef3dfba3ecac459f1c11a711f238d0eeb26f6")
ROOTSETS=({0x16c5984,0x16cd990},{0x16c6388,0x16cda8c},{0x16cb060,0x16cec30},{0x16cb228,0x16cec88})
ROOTS=set().union(*ROOTSETS)
PARENT=16910980577
PARENT_SHA="a122531124066db0bc99820a14d3a053562e1e0da1a23e631e3753201636bd0b"
PARENT_SUMMARY="3f91ebaf8ff4f5cb7223c156e8c7b7178aac1be852fd4b67b90dd859cc64cc4f"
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
    assert len(rows)==len(ledger)==265 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8480
    assert summary["verified_union_count"]==31120 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==8 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



LOCK=0x1770144;UNLOCK=0x1770148;COPY=0x1766240
HELPERS={LOCK:("_ZN2bx5Mutex4lockEv","pthread_mutex_lock",0x25000000),UNLOCK:("_ZN2bx5Mutex6unlockEv","pthread_mutex_unlock",0x25001000),COPY:("_ZN2bx7memCopyEPvPKvm","memcpy",0x25002000)}
COUNTOFF=(0x30e6048,0x30e604a,0x30e604c,0x3146490)
DATAOFF=(0x30e604e,0x30e804e,0x30ea04e,0x3146390)
COUNTS=(0,1,2,3,7,8,15,16,31,32,63,4,0,1,17,62)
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
        g=proof.groups[key];palette=mode==3;sz=112 if palette else 88
        assert {r["va"] for r in g["members"]}==ROOTSETS[mode] and g["size"]==sz
        plan=[(40,LOCK),(72,COPY),(108,UNLOCK)] if palette else [(32,LOCK),(84,UNLOCK)]
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r)
            assert len(b)==sz and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            bindings={off:edge(r,b,off,"defined_plt",t,HELPERS[t][0],t==UNLOCK) for off,t in plan}
            assert len(r["edges"])==len(plan)
            ws=list(struct.unpack("<"+"I"*(sz//4),b));ao=12 if palette else 8;a=ws[ao//4];assert a&0x9f00001f==0x90000008
            page=((v+ao)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
            assert page+0xa50+8==SLOT and ws[ao//4+1]==0x91294108
            expected=[]
            for x in g["representative_asm"]:
                off=x["offset"];m=x["mnemonic"];s=x["operands"]
                if off==ao:s=f"x8, #0x{page:x}"
                elif off in bindings:s=f"#0x{bindings[off]['branch_va']:x}"
                expected.append((m,s))
            assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
            ws[ao//4]&=0x9f00001f
            for off in bindings:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            descs[v]=dict(root=v,name=r["name"],mode=mode,words=words(b),body_sha256=digest(b),bindings=list(bindings.values()),helpers={t:helpers[t] for _,t in plan},context=ctx,count_offset=COUNTOFF[mode],data_offset=DATAOFF[mode])
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);m=seed//2;mode=d["mode"];palette=mode==3
    ctx=0x10000000+(m%4)*0x100000;mutex=ctx+0x1c0
    count=COUNTS[m] if not palette else m;handle=(0,1,2,0xffff,0x10000,0x1234,0x12345678,0xffffffff,0x80000000,0xabcd,0xfffe,0x123456789abcffff,0x100000000,0x100000001,0xabcdef0123456789,MASK)[m]
    if palette:handle=(handle&~255)|count
    src=ARG+16*(m%4);cnt=ctx+d["count_offset"];arr=ctx+d["data_offset"]
    start=ctx+(0x3146380 if palette else 0x30e6040);size=0x120 if palette else 0x4200
    blob=bytearray((seed*19+j*7)&255 for j in range(size));width=1 if palette else 2
    if not palette:struct.pack_into("<H",blob,cnt-start,count)
    before=bytes(blob);want=bytearray(before)
    rgba=bytes((seed*31+j*13)&255 for j in range(16))
    dest=arr+(count*16 if palette else count*2)
    if palette:want[dest-start:dest-start+16]=rgba;want[cnt-start]=2
    else:struct.pack_into("<H",want,cnt-start,count+1);struct.pack_into("<H",want,dest-start,handle&0xffff)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();ird=set();iwr=set();events=[];bad=[];held=False
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],struct.pack("<Q",bias+t))
    body(v,d["words"]);mem(bias+SLOT,struct.pack("<Q",ctx))
    plan=[LOCK,COPY,UNLOCK] if palette else [LOCK,UNLOCK]
    for rec,t in zip(d["bindings"],plan):
        h=d["helpers"][t];plt(rec,t);body(t,h["words"]);plt(h["binding"],h["import_va"]);mem(bias+h["import_va"],b"\xc0\x03\x5f\xd6")
    mem(start,before);mem(mutex-16,bytes([0xa5])*16+bytes([0x33])*64+bytes([0x5a])*16)
    if palette:mem(src-16,bytes([0xa5])*16+rgba+bytes([0x5a])*16)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=handle
    if palette:args[1]=src
    args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    flags=m<<28
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    frame=48 if palette else 32
    saved=(span(SP-48,8)|span(SP-32,32)) if palette else span(SP-32,32)
    rd=span(bias+SLOT,8)|saved|(set() if palette else span(cnt,2));wr=saved|span(cnt,width)|(set() if palette else span(dest,2))
    expected=[];want_events=[]
    def tr(t,lo,hi):expected.extend(range(t+lo,t+hi+4,4))
    def call(k,t):
        rec=d["bindings"][k];h=d["helpers"][t]
        rd.update(span(bias+rec["slot_va"],8));rd.update(span(bias+h["binding"]["slot_va"],8))
        tr(rec["branch_va"],0,12);tr(t,0,0);tr(h["binding"]["branch_va"],0,12);tr(h["import_va"],0,0)
        if t==COPY:want_events.append([t,dest,src,16,bias+v+76,SP-frame])
        else:want_events.append([t,mutex,0,0,STOP if t==UNLOCK else bias+v+(44 if palette else 36),SP if t==UNLOCK else SP-frame])
    tr(v,0,40 if palette else 32);call(0,LOCK)
    if palette:tr(v,44,72);call(1,COPY);tr(v,76,108);call(2,UNLOCK)
    else:tr(v,36,84);call(1,UNLOCK)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,length,val,_):
        s=span(at,length)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected_write",at,length))
            if s&span(start,size) and not held:return fail("context write outside lock")
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected_read",at,length))
            if s&span(start,size) and not held:return fail("context read outside lock")
            reads.update(s)
    imports={d["helpers"][t]["import_va"]:t for t in plan}
    def step(uc,at,length,_):
        nonlocal held
        pc=at-bias
        if length!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc not in imports:return
        t=imports[pc];k=len(events);a,b,c=[u.reg_read(regs[i]) for i in range(3)]
        event=[t,a,b if t==COPY else 0,c if t==COPY else 0,u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
        if k>=len(want_events) or event!=want_events[k]:return fail(("import_args",event,want_events))
        if t==LOCK:
            if held or bytes(u.mem_read(start,size))!=before:return fail("lock state")
            held=True;ret=0
        elif t==COPY:
            if not held or span(a,c)&span(b,c) or bytes(u.mem_read(start,size))!=before:return fail("copy state")
            u.mem_write(a,bytes(u.mem_read(b,c)));ird.update(span(b,c));iwr.update(span(a,c));ret=a
        else:
            if not held or bytes(u.mem_read(start,size))!=want:return fail("unlock state")
            held=False;ret=0
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*128+k*32+j)
        u.reg_write(regs[0],ret);u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7+k)%16)<<28);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=160)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    assert not held and events==want_events and reads==rd and writes==wr and ird==(span(src,16) if palette else set()) and iwr==(span(dest,16) if palette else set())
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();k=len(events)-1
    wanted[:19]=[0x6a00000000000000+seed*128+k*32+j for j in range(19)];wanted[0]=0
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==((m+7+k)%16)<<28 and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    after=bytes(u.mem_read(start,size));assert after==want
    wantstack=bytearray(stack)
    for off,reg in ((-48,22),(-32,21),(-24,20),(-16,19),(-8,30)) if palette else ((-32,21),(-24,20),(-16,19),(-8,30)):
        struct.pack_into("<Q",wantstack,SP+off-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    assert bytes(u.mem_read(mutex-16,96))==bytes([0xa5])*16+bytes([0x33])*64+bytes([0x5a])*16
    if palette:assert bytes(u.mem_read(src-16,48))==bytes([0xa5])*16+rgba+bytes([0x5a])*16
    assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    for rec,t in zip(d["bindings"],plan):
        h=d["helpers"][t];assert bytes(u.mem_read(bias+rec["slot_va"],8))==struct.pack("<Q",bias+t)
        assert bytes(u.mem_read(bias+h["binding"]["slot_va"],8))==struct.pack("<Q",bias+h["import_va"])
    inputs=[v,seed,bias,mode,ctx,count,handle,src,SP,int.from_bytes(before[cnt-start:cnt-start+width],"little"),*before[arr-start:arr-start+256],*rgba]
    result=[int.from_bytes(after[cnt-start:cnt-start+width],"little"),len(reads),len(writes),len(ird),len(iwr),len(events),int(held),*after[arr-start:arr-start+256]]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),import_reads=sorted(ird),import_writes=sorted(iwr),events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in q],before_sha256=digest(before),after_sha256=digest(after))
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_locked_state_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-locked-state-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_locked_state_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
