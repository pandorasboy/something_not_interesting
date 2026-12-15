#!/usr/bin/env python3
"""Frontier188af non-deleting Socket/StreamSocket destructor chains with exact direct original Close body. Initialized zero-offset StreamSocket/Socket base subobject of concrete TcpSocket only; no live socket, OS close, deletion or arbitrary lifetime claim."""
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
GROUP="68b27b4b01eff903082f2491b4816728a0fd74fc4589359ef6446665474c3ed4"
ROOTS={0x1439ba4,0x143a8a4}
PARENT=16908463774
PARENT_SHA="4f5451e4103bb2f49e2ae6653b850cab92a565e314d2dd6bd6b37ebaa15dfb51"
PARENT_SUMMARY="876e613ff15c19aba4753895223d2a898e20ca56819319098b4659522ad69154"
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
    assert len(rows)==len(ledger)==259 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8288
    assert summary["verified_union_count"]==31114 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==2 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


SLOT=0x1f21a58




SOCKET=0x1439ba4;STREAM=0x143a8a4;CLOSE=0x1439c24;DELETE=0x1776dc8
def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];rows={r["va"]:r for r in g["members"]}
    assert ROOTS<=set(rows)
    close=proof.deps[CLOSE];cb=proof.exact(close);assert CLOSE in base and len(cb)==16 and close["aliases"]==["_ZN11ubiservices6Socket5CloseEv"] and not close["edges"] and not close["indirect_sites"] and not close["candidate_relocated_adrp_ldr_references"] and not image.overlaps_reloc(CLOSE,16)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    assert [(x.mnemonic,x.op_str) for x in dis.disasm(cb,CLOSE)]==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("add","sp, sp, #0x10"),("ret","")]
    types=rb.unique_defined(image,"_ZTI");descs={}
    for v in (SOCKET,STREAM):
        r=rows[v];proof.new(r);b=proof.exact(r);assert len(b)==68 and not image.overlaps_reloc(v,68)
        assert rb.normalized(b,16,20,[36,56])==GROUP
        owner="Socket" if v==SOCKET else "StreamSocket";prefix=f"_ZN11ubiservices{len(owner)}{owner}"
        assert set(r["aliases"])=={prefix+"D1Ev",prefix+"D2Ev"}
        assert not r["indirect_sites"] and len(r["edges"])==2 and len(r["candidate_relocated_adrp_ldr_references"])==1
        rec=proof.binding(r,b,36);dead=proof.binding(r,b,56)
        assert rec["target_va"]==(CLOSE if v==SOCKET else SOCKET) and rec["symbol"]==("_ZN11ubiservices6Socket5CloseEv" if v==SOCKET else "_ZN11ubiservices6SocketD2Ev")
        assert dead["target_va"]==DELETE and dead["symbol"]=="_ZdlPv"
        for x in (rec,dead):assert words(image.file_bytes(x["branch_va"],16))==x["words"]
        ref=r["candidate_relocated_adrp_ldr_references"][0];assert ref["adrp_offset"]==16 and ref["load_offset"]==20
        aw,lw=struct.unpack_from("<II",b,16);assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);got=((v+16)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert got==ref["slot"]
        name=f"_ZTVN11ubiservices{len(owner)}{owner}E";ti="_ZTI"+name[4:]
        rel=rb.exact_pointer(image,got,proof.vt);assert rel and rel["symbol"]==ref["symbol"]==name and rel["binding"]!="external_symbol_identity"
        table=proof.vt[name];assert table["va"]==ref["symbol_va"] and image.file_bytes(table["va"],8)==bytes(8) and not image.overlaps_reloc(table["va"],8)
        header=rb.exact_pointer(image,table["va"]+8,{ti:types[ti]});assert header and header["symbol"]==ti and ti in proof.types
        point=table["va"]+16
        pt=proof.tables.get("ubiservices::"+owner)
        primary=[]
        if pt:
            assert pt["vtable_symbol"]==name and pt["address_point"]==point and pt["rtti_evidence"]!="null_rtti"
            primary=[s for s in pt["slots"].values() if s["target_va"]==v]
            assert all(image.defined_function(rb.relocation(image,s["slot_va"]),set(symbols))[0]==v for s in primary)
        # A concrete StreamSocket receiver must be proved; Socket D2 may
        # only be invoked as its zero-offset base, not as an abstract object.
        # Abstract base tables may have null destructor slots. They are
        # not treated as concrete objects; require the separately proved
        # concrete TcpSocket caller and its actual direct D2 base call below.
        page=((v+16)&~4095)+(imm<<12)
        expected=[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("ldr","x0, [x29, #0x18]"),("adrp",f"x1, #0x{page:x}"),("ldr",f"x1, [x1, #0x{8*((lw>>10)&4095):x}]"),("add","x1, x1, #0x10"),("str","x1, [x0]"),("ldr","x0, [x29, #0x18]"),("bl",f"#0x{rec['branch_va']:x}"),("mov","w0, #0"),("cmp","w0, wzr"),("b.eq",f"#0x{v+60:x}"),("ldr","x0, [x29, #0x18]"),("bl",f"#0x{dead['branch_va']:x}"),("ldp","x29, x30, [sp], #0x20"),("ret","")]
        assert [(x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==expected
        descs[v]=dict(root=v,name=r["name"],words=words(b),body_sha256=digest(b),got=got,table=table,point=point,relocation=rel,header=header,rtti=ti,primary_slots=primary,binding=rec,dead_delete=dead)
    path=proof.path(descs[STREAM]["rtti"],descs[SOCKET]["rtti"])
    assert path==[descs[STREAM]["rtti"],descs[SOCKET]["rtti"]]
    tcp=0x143abbc;name="_ZTVN11ubiservices9TcpSocketE";ti="_ZTI"+name[4:]
    sz,={n for n,_ in symbols[tcp]};assert sz==140 and tcp in defined and int(current[tcp]["symbol_extent_bytes"])==sz and tcp+sz<=mc.NEXT_START.get(tcp,tcp+sz)
    aliases=sorted(a for _,a in symbols[tcp]);assert set(aliases)=={"_ZN11ubiservices9TcpSocketD1Ev","_ZN11ubiservices9TcpSocketD2Ev"}
    raw=image.file_bytes(tcp,sz);assert not image.overlaps_reloc(tcp,sz)
    asm=list(dis.disasm(raw,tcp));assert 4*len(asm)==sz
    table=proof.vt[name];assert image.file_bytes(table["va"],8)==bytes(8) and not image.overlaps_reloc(table["va"],8)
    header=rb.exact_pointer(image,table["va"]+8,{ti:types[ti]});assert header and header["symbol"]==ti
    point=table["va"]+16;pt=proof.tables["ubiservices::TcpSocket"]
    assert pt["vtable_symbol"]==name and pt["address_point"]==point and pt["rtti_evidence"]!="null_rtti"
    primary=[s for s in pt["slots"].values() if s["target_va"]==tcp];assert primary
    assert all(image.defined_function(rb.relocation(image,s["slot_va"]),set(symbols))[0]==tcp for s in primary)
    concrete_path=proof.path(ti,descs[SOCKET]["rtti"]);assert concrete_path==[ti,*path] and proof.path(ti,descs[STREAM]["rtti"])==[ti,path[0]]
    direct=[]
    for ins in asm:
        if ins.mnemonic!="bl":continue
        branch=int(ins.op_str[1:],0);rec=mc.STUBS.get(branch)
        if rec and rec["kind"]=="defined_plt" and rec["target_va"]==STREAM and rec["symbol"]=="_ZN11ubiservices12StreamSocketD2Ev":
            assert words(image.file_bytes(branch,16))==rec["words"];direct.append(dict(offset=ins.address-tcp,binding=rec))
    assert direct
    # The concrete destructor itself is not executed or credited. The
    # direct D2 entry is separately tested on its zero-offset base storage.
    concrete=dict(root=tcp,body_sha256=digest(raw),size=sz,aliases=aliases,table=table,header=header,point=point,primary_slots=primary,direct_base_calls=direct,path=concrete_path)
    return {v:dict(root=v,name=descs[v]["name"],chain=[descs[v]]+([descs[SOCKET]] if v==STREAM else []),receiver_point=point if v==STREAM else descs[STREAM]["point"],path=path,concrete=concrete,close=dict(va=CLOSE,words=words(cb),body_sha256=digest(cb))) for v in ROOTS}
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);m=seed//2;obj=OBJ+16*(m%4);chain=d["chain"];depth=len(chain)
    before=bytearray((seed*19+j*7)&255 for j in range(160));struct.pack_into("<Q",before,16,bias+d["receiver_point"])
    wanted=bytearray(before);struct.pack_into("<Q",wanted,16,bias+chain[-1]["point"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();events=[];bad=[]
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    def put(at,value):mem(at,struct.pack("<Q",value))
    for c in chain:
        body(c["root"],c["words"]);put(bias+c["got"],bias+c["table"]["va"])
        rec=c["binding"];body(rec["branch_va"],rec["words"]);put(bias+rec["slot_va"],bias+rec["target_va"])
    body(CLOSE,d["close"]["words"]);mem(obj-16,before)
    stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=obj;args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    flags=m<<28
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    rd=set();wr=span(obj,8);expected=[];wantstack=bytearray(stack)
    def tr(t,lo,hi):expected.extend(range(t+lo,t+hi+4,4))
    fp=args[29];lr=STOP
    for i,c in enumerate(chain):
        frame=SP-32*(i+1);saved=span(frame,16)|span(frame+24,8);rd|=saved;wr|=saved
        struct.pack_into("<QQ",wantstack,frame-STACK,fp,lr);struct.pack_into("<Q",wantstack,frame+24-STACK,obj);fp=frame;lr=bias+c["root"]+40
        rd|=span(bias+c["got"],8)|span(bias+c["binding"]["slot_va"],8)
        tr(c["root"],0,36);tr(c["binding"]["branch_va"],0,12)
    tr(CLOSE,0,12);spill=SP-32*depth-8;wr|=span(spill,8);struct.pack_into("<Q",wantstack,spill-STACK,obj)
    for c in reversed(chain):tr(c["root"],40,48);tr(c["root"],60,64)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected_write",at,size))
            writes.update(s)
            if at==obj:
                if size!=8:return fail("vptr width")
                events.append(val&MASK)
        else:
            if not s<=rd:return fail(("unexpected_read",at,size))
            reads.update(s)
    def step(uc,at,size,_):
        pc=at-bias
        if size!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc==CLOSE:
            if u.reg_read(regs[0])!=obj or u.reg_read(ac.UC_ARM64_REG_SP)!=SP-32*depth or u.reg_read(regs[30])!=bias+SOCKET+40:return fail("close entry")
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=128)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    assert reads==rd and writes==wr and events==[bias+c["point"] for c in chain]
    actual=[u.reg_read(r) for r in regs];gp=args.copy();gp[0]=0;gp[1]=bias+chain[-1]["point"];gp[16]=bias+chain[-1]["binding"]["slot_va"];gp[17]=bias+CLOSE
    assert actual==gp and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==0x60000000 and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert bytes(u.mem_read(obj-16,160))==wanted and bytes(u.mem_read(STACK,len(stack)))==wantstack
    for c in chain:
        assert bytes(u.mem_read(bias+c["got"],8))==struct.pack("<Q",bias+c["table"]["va"])
        assert bytes(u.mem_read(bias+c["binding"]["slot_va"],8))==struct.pack("<Q",bias+c["binding"]["target_va"])
    inputs=[v,seed,bias,obj,bias+d["receiver_point"],bias+chain[-1]["point"],*before]
    result=[actual[0],actual[1],0x60000000,len(rd),len(wr),len(events),*bytes(u.mem_read(obj-16,160))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),vptr_events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"socket_destructor_chain_fixtures.txt").open("w") as f:
            f.write("gt403-socket-destructor-chain-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"socket_destructor_chain_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
