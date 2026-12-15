#!/usr/bin/env python3
"""Frontier188z exact BGFX handle and context tail-entry forwarding. No resource destruction, allocation, target execution, live renderer or GPU claim. Historical unmodeled destruction targets remain uncredited."""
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
GROUPS=["9561022ad12f4da544e448bc19b23484a08e3cc5a0bfef1b4f95db0f476a4c7e","4255136e98ec5b662dcea677f283bec017b86b267332c677456b8401504ec0ed","b0a07deacc9ae756d7c0a60cf69a7c91a902006d63c0db2613a01abe4532bde1"]
PLANS={
 0x16b7104:(0x16c7e10,0x1dc5a78,1,"bgfx::destroy(bgfx::ProgramHandle)","bgfx::Context::destroyProgram(bgfx::ProgramHandle)"),
 0x16c4ce0:(0x16c4cf8,0x1dc5fc8,1,"bgfx::destroy(bgfx::IndexBufferHandle)","bgfx::Context::destroyIndexBuffer(bgfx::IndexBufferHandle)"),
 0x16c51a8:(0x16b7a88,0x1df7580,1,"bgfx::destroy(bgfx::VertexBufferHandle)","bgfx::Context::destroyVertexBuffer(bgfx::VertexBufferHandle)"),
 0x16ca13c:(0x16ca154,0x1ddc780,1,"bgfx::destroy(bgfx::FrameBufferHandle)","bgfx::Context::destroyFrameBuffer(bgfx::FrameBufferHandle)"),
 0x16cab5c:(0x16cab74,0x1dca5a0,1,"bgfx::destroy(bgfx::UniformHandle)","bgfx::Context::destroyUniform(bgfx::UniformHandle)"),
 0x16cd72c:(0x16c4cf8,0x1dc5fc8,1,"bgfx_destroy_index_buffer","bgfx::Context::destroyIndexBuffer(bgfx::IndexBufferHandle)"),
 0x16cd8e4:(0x16b7a88,0x1df7580,1,"bgfx_destroy_vertex_buffer","bgfx::Context::destroyVertexBuffer(bgfx::VertexBufferHandle)"),
 0x16ce164:(0x16c7e10,0x1dc5a78,1,"bgfx_destroy_program","bgfx::Context::destroyProgram(bgfx::ProgramHandle)"),
 0x16cea2c:(0x16ca154,0x1ddc780,1,"bgfx_destroy_frame_buffer","bgfx::Context::destroyFrameBuffer(bgfx::FrameBufferHandle)"),
 0x16ceb6c:(0x16cab74,0x1dca5a0,1,"bgfx_destroy_uniform","bgfx::Context::destroyUniform(bgfx::UniformHandle)"),
 0x16cd724:(0x16c4b3c,0x1dede48,0,"bgfx_set_index_buffer_name","bgfx::setName(bgfx::IndexBufferHandle, char const*, int)"),
 0x16cd8dc:(0x16c5000,0x1dccca0,0,"bgfx_set_vertex_buffer_name","bgfx::setName(bgfx::VertexBufferHandle, char const*, int)"),
 0x16ce088:(0x16b6094,0x1de2788,0,"bgfx_set_shader_name","bgfx::setName(bgfx::ShaderHandle, char const*, int)"),
 0x16ce688:(0x16c8eac,0x1dc3ed0,0,"bgfx_set_texture_name","bgfx::setName(bgfx::TextureHandle, char const*, int)"),
 0x16d00a4:(0x16b5a38,0x1de5968,0,"bgfx_override_internal_texture","bgfx::overrideInternal(bgfx::TextureHandle, unsigned short, unsigned short, unsigned char, bgfx::TextureFormat::Enum, unsigned long)"),
 0x16c311c:(0x16bdf2c,0x1dbc620,2,"bgfx::begin(bool)","bgfx::Context::begin(bool)"),
 0x16c41b4:(0x16bc4b0,0x1dce248,2,"bgfx::frame(bool)","bgfx::Context::frame(bool)"),
 0x16cce6c:(0x16bc4b0,0x1dce248,2,"bgfx_frame","bgfx::Context::frame(bool)"),
 0x16cf350:(0x16bdf2c,0x1dbc620,2,"bgfx_encoder_begin","bgfx::Context::begin(bool)"),
}
ROOTS=set(PLANS)
PARENT=16905585674
PARENT_SHA="dae2865171ddd50a55ee0ed254aacc297dfbcb1bc69d4aa4444b521aa2ec4eed"
PARENT_SUMMARY="98ed363dd19c38e5b065df0504850e0a0d5bb163e561159f78585eaed01bf8fb"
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
    assert len(rows)==len(ledger)==221 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==7072
    assert summary["verified_union_count"]==31076 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==19 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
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
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True;descs={}
    for mode,group in enumerate(GROUPS):
        roots={v for v,p in PLANS.items() if p[2]==mode}
        g=proof.groups[group];assert {r["va"] for r in g["members"]}==roots and g["count"]==len(roots)
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];t,slot,m,rname,tname=PLANS[v];assert m==mode
            proof.new(r);b=proof.exact(r);tr=proof.deps[t];tb=proof.exact(tr)
            assert len(b)==(8 if mode==0 else 24) and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
            e,=r["edges"];rec=e["binding"];assert e["offset"]==len(b)-4 and e["kind"]=="tail" and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t and rec["slot_va"]==slot
            assert t in defined and len(tb)==int(current[t]["symbol_extent_bytes"]) and tr["name"]==current[t]["name"]==tname and not image.overlaps_reloc(t,4)
            assert rec["symbol"] in tr["aliases"] and r["name"]==rname
            names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[rname,tname]
            ws=list(struct.unpack("<"+"I"*(len(b)//4),b));w=ws[-1];ws[-1]&=0xfc000000
            assert w&0xfc000000==0x14000000 and v+len(b)-4+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
            asm=[(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]
            if mode:
                a=ws[0];assert a&0x9f00001f==0x90000008
                page=(v&~4095)+(lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)<<12)
                assert page+0xa50+8==SLOT and ws[1]==0x91294108 and ws[2]==0xf9400508
                ws[0]&=0x9f00001f
                assert asm==[("adrp",f"x8, #0x{page:x}"),("add","x8, x8, #0xa50"),("ldr","x8, [x8, #8]"),("and","x1, x0, #0xffff" if mode==1 else "w1, w0, #1"),("mov","x0, x8"),("b",f"#0x{rec['branch_va']:x}")]
            else:assert asm==[("and","x0, x0, #0xffff"),("b",f"#0x{rec['branch_va']:x}")]
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==group
            descs[v]=dict(root=v,name=rname,mode=mode,body_sha256=digest(b),words=words(b),target=t,target_name=tname,target_size=len(tb),target_sha256=digest(tb),target_first_word=words(tb[:4])[0],binding=rec,context=ctx if mode else None)
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=d["mode"];m=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"];ctx=OBJ+64+0x1000*(m%4)
    flags=m<<28;args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[30]=STOP
    args[0]=(0,1,2,3,0xffff,0x10000,0x80000000,0x123456789abc0001,0xffffffffffffffff,0x100000000,0x8000000000000000,0xfffe,0x1234,0x10001,0x7fffffff,0x800000000000ffff)[m]
    if not mode:
        if v==0x16d00a4:args[1:6]=[16+16*m,32+16*m,1+(m%8),m%8,0]
        else:args[1]=ARG;args[2]=0xffffffff if m%2 else m
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    payload=bytes((seed*19+j*7)&255 for j in range(160));g1=bytes([0xa5])*16;g2=bytes([0x5a])*16;name=bytes(65+m%26 for _ in range(m))+b"\0"+bytes(31-m)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]));mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target))
    if mode:mem(bias+SLOT,struct.pack("<Q",ctx));mem(ctx-16,g1+payload+g2)
    if not mode and v!=0x16d00a4:mem(ARG-16,g1+name+g2)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=[*range(v,v+4*len(d["words"]),4),*range(plt,plt+16,4)];rd=span(slot,8)|(span(bias+SLOT,8) if mode else set())
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:writes.update(s);return fail(("unexpected_write",at,size))
        if not s<=rd:return fail(("unexpected_read",at,size))
        reads.update(s)
    def step(uc,at,size,_):
        if size!=4:return fail(("width",at,size))
        if at==target:
            if trace!=expected:return fail(("entry",trace))
            u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=24)
    pc=u.reg_read(ac.UC_ARM64_REG_PC);assert not bad and trace==expected and pc==target,(hex(v),seed,bad,trace)
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();wanted[16]=slot;wanted[17]=target
    if mode:wanted[0]=wanted[8]=ctx;wanted[1]=args[0]&(0xffff if mode==1 else 1)
    else:wanted[0]&=0xffff
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and not writes and bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    if mode:assert bytes(u.mem_read(bias+SLOT,8))==struct.pack("<Q",ctx) and bytes(u.mem_read(ctx-16,192))==g1+payload+g2
    if not mode and v!=0x16d00a4:assert bytes(u.mem_read(ARG-16,64))==g1+name+g2
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    inputs=[v,seed,bias,ctx,SP,flags,*args,*halves(q)]
    result=[pc,SP,flags,*actual,*halves([u.reg_read(r) for r in vectors]),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),target=d["target"])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"bgfx_typed_tail_fixtures.txt").open("w") as f:
            f.write("gt403-bgfx-typed-tail-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"bgfx_typed_tail_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
