#!/usr/bin/env python3
"""Frontier188aa exact BGFX buffer argument forwarding and returned handle normalization. Original update tail stops at typed entry; create calls use an explicit nonmutating normally-returning typed boundary with supplied return register, not actual allocation or GPU execution."""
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
GROUPS=["a3286d5dc1510b198bd474e336377a48479af1b23e456961eaa8b1501ce3c5e7","2c3c2706362b8b7d1ed0a4041413dae31ddac3474153caae6679a0cff03b1af2","edcfbef3462ac25f09799a4f6b408913be5f96b2df0ad031af7e897b0c668bb8"]
PLANS={
 0x16c55f4:(0x16c5620,0x1df52b8,0,"bgfx::update(bgfx::DynamicIndexBufferHandle, unsigned int, bgfx::Memory const*)","bgfx::Context::update(bgfx::DynamicIndexBufferHandle, unsigned int, bgfx::Memory const*)"),
 0x16c5f80:(0x16c5fac,0x1df2a48,0,"bgfx::update(bgfx::DynamicVertexBufferHandle, unsigned int, bgfx::Memory const*)","bgfx::Context::update(bgfx::DynamicVertexBufferHandle, unsigned int, bgfx::Memory const*)"),
 0x16cd964:(0x16c5620,0x1df52b8,0,"bgfx_update_dynamic_index_buffer","bgfx::Context::update(bgfx::DynamicIndexBufferHandle, unsigned int, bgfx::Memory const*)"),
 0x16cda60:(0x16c5fac,0x1df2a48,0,"bgfx_update_dynamic_vertex_buffer","bgfx::Context::update(bgfx::DynamicVertexBufferHandle, unsigned int, bgfx::Memory const*)"),
 0x16c492c:(0x16c4960,0x1dc0328,1,"bgfx::createIndexBuffer(bgfx::Memory const*, unsigned short)","bgfx::Context::createIndexBuffer(bgfx::Memory const*, unsigned short)"),
 0x16c54e8:(0x16c551c,0x1dd9938,1,"bgfx::createDynamicIndexBuffer(bgfx::Memory const*, unsigned short)","bgfx::Context::createDynamicIndexBuffer(bgfx::Memory const*, unsigned short)"),
 0x16cd6f0:(0x16c4960,0x1dc0328,1,"bgfx_create_index_buffer","bgfx::Context::createIndexBuffer(bgfx::Memory const*, unsigned short)"),
 0x16cd930:(0x16c551c,0x1dd9938,1,"bgfx_create_dynamic_index_buffer_mem","bgfx::Context::createDynamicIndexBuffer(bgfx::Memory const*, unsigned short)"),
 0x16c4fc4:(0x16b76b4,0x1dcc328,2,"bgfx::createVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)","bgfx::Context::createVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)"),
 0x16c5e6c:(0x16c5ea8,0x1df7c48,2,"bgfx::createDynamicVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)","bgfx::Context::createDynamicVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)"),
 0x16cd8a0:(0x16b76b4,0x1dcc328,2,"bgfx_create_vertex_buffer","bgfx::Context::createVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)"),
 0x16cda24:(0x16c5ea8,0x1df7c48,2,"bgfx_create_dynamic_vertex_buffer_mem","bgfx::Context::createDynamicVertexBuffer(bgfx::Memory const*, bgfx::VertexDecl const&, unsigned short)"),
}
ROOTS=set(PLANS)
PARENT=16903374499
PARENT_SHA="bfa53d90f2e8f99a67559a2e650edae2d188831c098940e85eabb440bf0d9ed3"
PARENT_SUMMARY="bc5bf8fb7c43181554cfc83f28ac3575975d11e5563748160afedf9e18148e6e"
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
    assert len(rows)==len(ledger)==240 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==7680
    assert summary["verified_union_count"]==31095 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==12 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58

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
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);descs={}
    for mode,group in enumerate(GROUPS):
        roots={v for v,p in PLANS.items() if p[2]==mode}
        g=proof.groups[group];assert {r["va"] for r in g["members"]}==roots and g["count"]==4
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];t,slot,m,rname,tname=PLANS[v];assert m==mode
            proof.new(r);b=proof.exact(r);tr=proof.deps[t];tb=proof.exact(tr)
            assert len(b)==(44,52,60)[mode] and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
            e,=r["edges"];rec=e["binding"];off=(40,36,44)[mode];ao=0 if mode==0 else 4;reg=10 if mode==2 else 9
            assert e["offset"]==off and e["kind"]==("call" if mode else "tail") and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t and rec["slot_va"]==slot
            assert t in defined and len(tb)==int(current[t]["symbol_extent_bytes"]) and tr["name"]==current[t]["name"]==tname and not image.overlaps_reloc(t,4)
            assert rec["symbol"] in tr["aliases"] and r["name"]==rname
            names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[rname,tname]
            ws=list(struct.unpack("<"+"I"*(len(b)//4),b));w=ws[off//4];ws[off//4]&=0xfc000000
            assert w&0xfc000000==(0x94000000 if mode else 0x14000000) and v+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
            a=ws[ao//4];assert a&0x9f00001f==0x90000000|reg
            page=((v+ao)&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
            assert page+0xa50+8==SLOT
            ws[ao//4]&=0x9f00001f
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==group
            asm=[(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]
            prefix=[("adrp",f"x{reg}, #0x{page:x}"),("add",f"x{reg}, x{reg}, #0xa50"),("ldr",f"x{reg}, [x{reg}, #8]")]
            if not mode:
                expected=prefix+[("mov","x8, x2"),("and","x10, x0, #0xffff"),("mov","w11, w1"),("mov","x0, x9"),("mov","x1, x10"),("mov","w2, w11"),("mov","x3, x8"),("b",f"#0x{rec['branch_va']:x}")]
            else:
                mid=[("mov","w8, w1"),("mov","x10, x0"),("mov","x1, x10"),("mov","x0, x9"),("mov","w2, w8")] if mode==1 else [("mov","w8, w2"),("mov","x9, x1"),("mov","x11, x0"),("mov","x0, x10"),("mov","x1, x11"),("mov","x2, x9"),("mov","w3, w8")]
                expected=[("str","x30, [sp, #-0x10]!")]+prefix+mid+[("bl",f"#0x{rec['branch_va']:x}"),("and","x0, x0, #0xffff"),("ldr","x30, [sp], #0x10"),("ret","")]
            assert asm==expected,(hex(v),asm,expected)
            descs[v]=dict(root=v,name=rname,mode=mode,body_sha256=digest(b),words=words(b),target=t,target_name=tname,target_size=len(tb),target_sha256=digest(tb),target_first_word=words(tb[:4])[0],binding=rec,context=ctx,call_offset=off)
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=d["mode"];m=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"];ctx=OBJ+64+0x1000*(m%4)
    flags=m<<28;args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[30]=STOP
    vals=(0,1,2,3,0xffff,0x10000,0x80000000,0x123456789abc0001,0xffffffffffffffff,0x100000000,0x8000000000000000,0xfffe,0x1234,0x10001,0x7fffffff,0x800000000000ffff)
    supplied=vals[(m+7)%16];memarg=ARG+16*(m%4);decl=BUF+16*(m%4)
    if mode==0:args[:3]=[vals[m],vals[(m+3)%16],memarg]
    elif mode==1:args[:2]=[memarg,vals[m]]
    else:args[:3]=[memarg,decl,vals[m]]
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    payload=bytes((seed*19+j*7)&255 for j in range(160));g1=bytes([0xa5])*16;g2=bytes([0x5a])*16
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[];entries=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]));mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target))
    mem(bias+SLOT,struct.pack("<Q",ctx))
    for at in (ctx,memarg,decl):mem(at-16,g1+payload+g2)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    off=d["call_offset"];expected=[*range(v,v+off+4,4),*range(plt,plt+16,4)]
    rd=span(slot,8)|span(bias+SLOT,8);wr=set()
    wanted=args.copy();wanted[16]=slot;wanted[17]=target
    if mode==0:
        wanted[0]=wanted[9]=ctx;wanted[1]=wanted[10]=args[0]&0xffff;wanted[2]=wanted[11]=args[1]&0xffffffff;wanted[3]=wanted[8]=args[2]
    elif mode==1:
        wanted[0]=wanted[9]=ctx;wanted[1]=wanted[10]=args[0];wanted[2]=wanted[8]=args[1]&0xffffffff
    else:
        wanted[0]=wanted[10]=ctx;wanted[1]=wanted[11]=args[0];wanted[2]=wanted[9]=args[1];wanted[3]=wanted[8]=args[2]&0xffffffff
    if mode:
        wanted[30]=bias+v+off+4;rd|=span(SP-16,8);wr=span(SP-16,8)
        expected += list(range(v+off+4,v+4*len(d["words"]),4))
    entry_sp=SP-16 if mode else SP
    def state():
        return [u.reg_read(r) for r in regs],u.reg_read(ac.UC_ARM64_REG_SP),u.reg_read(ac.UC_ARM64_REG_NZCV),[u.reg_read(r) for r in vectors]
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
        if size!=4:return fail(("width",at,size))
        if at==target:
            if entries or trace!=expected[:off//4+5]:return fail(("entry",trace))
            entry=state()
            if entry!=(wanted,entry_sp,flags,q):return fail(("entry_state",entry[:3]))
            entries.append(entry);u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=32)
    assert not bad and len(entries)==1 and u.reg_read(ac.UC_ARM64_REG_PC)==target,(hex(v),seed,bad,trace)
    # Exact original entry observed. No callee instruction executes: supplied
    # ABI result and normal return are the only admitted boundary behavior.
    final=wanted.copy()
    if mode:
        u.reg_write(regs[0],supplied);u.reg_write(ac.UC_ARM64_REG_PC,wanted[30]);u.emu_start(wanted[30],STOP,count=8)
        final[0]=supplied&0xffff;final[30]=STOP
    pc=u.reg_read(ac.UC_ARM64_REG_PC);actual=state()
    assert not bad and trace==expected and pc==(STOP if mode else target),(hex(v),seed,bad,trace)
    assert actual==(final,SP,flags,q) and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx)
    for at in (ctx,memarg,decl):assert bytes(u.mem_read(at-16,192))==g1+payload+g2
    wantstack=bytearray(stack)
    if mode:struct.pack_into("<Q",wantstack,SP-16-STACK,STOP)
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    inputs=[v,seed,bias,ctx,SP,flags,supplied,*args,*halves(q)]
    entry=entries[0];result=[target,entry[1],entry[2],*entry[0],*halves(entry[3]),pc,actual[1],actual[2],*actual[0],*halves(actual[3]),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),target=d["target"])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_buffer_forward_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-buffer-forward-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_buffer_forward_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
