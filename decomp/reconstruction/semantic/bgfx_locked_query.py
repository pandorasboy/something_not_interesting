#!/usr/bin/env python3
"""Frontier188ak original BGFX locked read queries, bounded initialized handles and sparse context, successful uncontended single-owner lock/unlock boundary. No GPU execution, actual mutex internals or live resource lifetime."""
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
GROUPS=("4c09a90627e29e4384e67ac7a71ee3263afef041398a9019e9901dac4ea061ea","af2b2db625fbf7b14ba3222a8e78e9b14c053b0793b2e673b37fc55bc689b545","e040c515cc4680c1f63f5e353d7976ae08f8fff64eb5ac796b7a0fedb0a577f7")
ROOTSETS=({0x16c9054,0x16ce690},{0x16ca0ac,0x16ce99c},{0x16cafd4,0x16ceba4})
ROOTS=set().union(*ROOTSETS)
PARENT=16911293131
PARENT_SHA="0d5950b15df8cd61b38e9388d5a253a36baf90bf794bddf3d94407dfa32b7153"
PARENT_SUMMARY="22a9be3197b3dcf5199ba5013d7e5f19035593a35baa1fca2cdcacee859c9d5d"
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
    assert len(rows)==len(ledger)==275 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8800
    assert summary["verified_union_count"]==31130 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==6 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58



LOCK=0x1770144;UNLOCK=0x1770148;COPY=0x1766240
HELPERS={LOCK:("_ZN2bx5Mutex4lockEv","pthread_mutex_lock",0x25000000),UNLOCK:("_ZN2bx5Mutex6unlockEv","pthread_mutex_unlock",0x25001000)}
OFFSETS=(0x310d618,0x3135618,0x2fe6048)
CALLS=((32,60),(40,120),(40,116))
SIZES=(80,144,140)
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
        g=proof.groups[key];sz=SIZES[mode]
        assert {r["va"] for r in g["members"]}==ROOTSETS[mode] and g["size"]==sz
        plan=list(zip(CALLS[mode],(LOCK,UNLOCK)))
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r)
            assert len(b)==sz and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            bindings={off:edge(r,b,off,"defined_plt",t,HELPERS[t][0],False) for off,t in plan}
            assert len(r["edges"])==len(plan)
            ws=list(struct.unpack("<"+"I"*(sz//4),b));ao=8 if mode==0 else 12;a=ws[ao//4];assert a&0x9f00001f==0x90000008
            page=((v+ao)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
            assert page+0xa50+8==SLOT and ws[ao//4+1]==0x91294108
            expected=[]
            for x in g["representative_asm"]:
                off=x["offset"];m=x["mnemonic"];s=x["operands"]
                if off==ao:s=f"x8, #0x{page:x}"
                elif off in bindings:s=f"#0x{bindings[off]['branch_va']:x}"
                elif m in ("b","cbz","cbnz","b.ne"):
                    old=int(s.rsplit("#",1)[1],16);s=s.rsplit("#",1)[0]+f"#0x{old+v-g['members'][0]['va']:x}"
                expected.append((m,s))
            assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
            ws[ao//4]&=0x9f00001f
            for off in bindings:ws[off//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            descs[v]=dict(root=v,name=r["name"],mode=mode,words=words(b),body_sha256=digest(b),bindings=list(bindings.values()),helpers={t:helpers[t] for _,t in plan},context=ctx,data_offset=OFFSETS[mode])
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);m=seed//2;mode=d["mode"]
    ctx=0x10000000+(m%4)*0x100000;mutex=ctx+0x1c0
    idx=(m*7)%32;handle=(0xabcdef0123450000|idx) if m&1 else idx
    selector=(0,1,7,8,9,255,0x100,0x107)[m%8] | (0x12340000 if m&2 else 0)
    framebuf=bool(m&4);query=(0,0x80000000,1,0xffffffff,0x7fffffff,17,0,0x80000001)[m%8]
    outptr=ARG if m&8 else 0;render=0x18000000+(m%4)*0x10000
    ptr=0x50000000+seed*0x1000 if m&2 else 0
    outbefore=bytes((seed*19+j*7)&255 for j in range(32));outafter=bytearray(outbefore)
    record=bytearray((seed*31+j*13)&255 for j in range(40))
    regions={mutex-16:bytes([0xa5])*16+bytes([0x33])*64+bytes([0x5a])*16,ARG-16:outbefore}
    rd=span(bias+SLOT,8);wr=set();protected=set();value=0
    if mode==0:
        at=ctx+OFFSETS[mode]+40*idx;struct.pack_into("<Q",record,0,ptr)
        regions[at-16]=bytes([0xa5])*16+record+bytes([0x5a])*16
        protected|=span(at,8);value=ptr
    elif mode==1:
        at=ctx+OFFSETS[mode]+40*idx;record[16]=int(framebuf)
        regions[at-16]=bytes([0xa5])*16+record+bytes([0x5a])*16
        protected|=span(at+16,1)
        if framebuf:value=0xffff
        else:
            off=2*min(selector&255,8);protected|=span(at+off,2);value=int.from_bytes(record[off:off+2],"little")
    else:
        at=ctx+OFFSETS[mode];regions[at-16]=bytes([0xa5])*16+struct.pack("<Q",render)+bytes([0x5a])*16
        qa=render+0xb300+4*idx;regions[qa-16]=bytes([0xa5])*16+struct.pack("<I",query)+bytes([0x5a])*16
        protected|=span(at,8)|span(qa,4)
        value=0 if query==0 else 2 if query==0x80000000 else 1
        if value==1 and outptr:outafter[16:20]=struct.pack("<I",query);wr|=span(ARG,4)
    rd|=protected
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();events=[];bad=[];held=False
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def plt(rec,t):body(rec["branch_va"],rec["words"]);mem(bias+rec["slot_va"],struct.pack("<Q",bias+t))
    body(v,d["words"]);mem(bias+SLOT,struct.pack("<Q",ctx))
    for rec,t in zip(d["bindings"],(LOCK,UNLOCK)):
        h=d["helpers"][t];plt(rec,t);body(t,h["words"]);plt(h["binding"],h["import_va"]);mem(bias+h["import_va"],b"\xc0\x03\x5f\xd6")
        rd|=span(bias+rec["slot_va"],8)|span(bias+h["binding"]["slot_va"],8)
    for at,b in regions.items():mem(at,b)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=handle
    if mode==1:args[1]=selector
    if mode==2:args[1]=outptr
    args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,m<<28);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    frame=32 if mode==0 else 48
    saved=span(SP-32,32) if mode==0 else span(SP-48,8)|span(SP-32,32)
    rd|=saved;wr|=saved
    expected=[];want_events=[]
    def tr(t,lo,hi):expected.extend(range(t+lo,t+hi+4,4))
    def call(k,t):
        rec=d["bindings"][k];h=d["helpers"][t]
        tr(rec["branch_va"],0,12);tr(t,0,0);tr(h["binding"]["branch_va"],0,12);tr(h["import_va"],0,0)
        want_events.append([t,mutex,bias+v+CALLS[mode][k]+4,SP-frame])
    tr(v,0,CALLS[mode][0]);call(0,LOCK)
    if mode==0:tr(v,36,60)
    elif mode==1:
        tr(v,44,64)
        if framebuf:tr(v,68,72)
        else:tr(v,76,112)
        tr(v,116,120)
    else:
        tr(v,44,68)
        if query==0:tr(v,92,96)
        else:
            tr(v,72,80)
            if query==0x80000000:tr(v,84,88)
            else:
                tr(v,100,100)
                if outptr:tr(v,104,104)
                tr(v,108,108)
        tr(v,112,116)
    call(1,UNLOCK);tr(v,CALLS[mode][1]+4,SIZES[mode]-4)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,val,_):
        s=span(at,n)
        if s&protected and not held:return fail(("protected access outside lock",at))
        if k==UC_MEM_WRITE:
            if not s<=wr or (s&span(ARG,4) and not held):return fail(("unexpected write",at,n))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected read",at,n))
            reads.update(s)
    imports={d["helpers"][t]["import_va"]:t for t in (LOCK,UNLOCK)}
    def step(uc,at,n,_):
        nonlocal held
        pc=at-bias
        if n!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc not in imports:return
        t=imports[pc];k=len(events)
        e=[t,u.reg_read(regs[0]),u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
        if k>=2 or e!=want_events[k] or held!=(t==UNLOCK):return fail(("mutex event",e))
        held=t==LOCK
        if bytes(u.mem_read(ARG-16,32))!=(outbefore if held else outafter):return fail("out pointer state at mutex boundary")
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*128+k*32+j)
        u.reg_write(regs[0],0);u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7+k)%16)<<28);events.append(e)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=160)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    assert not held and events==want_events and reads==rd and writes==wr
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();wanted[:19]=[0x6a00000000000000+seed*128+32+j for j in range(19)];wanted[0]=value
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==((m+8)%16)<<28 and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    wantstack=bytearray(stack)
    for off,reg in (((-32,21),(-24,20),(-16,19),(-8,30)) if mode==0 else ((-48,22),(-32,21),(-24,20),(-16,19),(-8,30))):struct.pack_into("<Q",wantstack,SP+off-STACK,args[reg])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for at,b in regions.items():assert bytes(u.mem_read(at,len(b)))==(outafter if at==ARG-16 else b)
    assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    for rec,t in zip(d["bindings"],(LOCK,UNLOCK)):
        h=d["helpers"][t];assert bytes(u.mem_read(bias+rec["slot_va"],8))==struct.pack("<Q",bias+t)
        assert bytes(u.mem_read(bias+h["binding"]["slot_va"],8))==struct.pack("<Q",bias+h["import_va"])
    inputs=[v,seed,mode,handle,selector,int(framebuf),query,outptr,ptr,*record,*outbefore]
    result=[actual[0],len(reads),len(writes),len(events),*bytes(u.mem_read(ARG-16,32))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_locked_query_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-locked-query-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_locked_query_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
