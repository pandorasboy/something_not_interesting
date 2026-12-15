#!/usr/bin/env python3
"""Original frame-indexed front/backpack forwarding or bounds return.
Initialized nonnegative index and aligned bounded frame storage, exact typed entry;
no negative index, malformed vector, target execution, GPU or lifetime claim."""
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
GROUP="75f0680d47d52d1b420554d92507852d9ef886ac80e3a369fa93e9c8bb4b568a"
TARGETS={0xff3118:0xff3144,0x100fb18:0xff1d04,0x1023234:0xff1d04,0x120abd0:0xff1d04}
ROOTS=set(TARGETS)
PARENT=16896914219
PARENT_SHA="84ad1ed8381e66ad6f45e99115f25cfc5618882d23d0d1930a7c3e05c20eecb8"
PARENT_SUMMARY="b07a2ae41192a009633342f55524b93ecba942022553f87b4cc6508571f756e3"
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
    assert len(rows)==len(ledger)==197 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6304
    assert summary["verified_union_count"]==31052 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

FRAMES=0x740100
MODES=((0,0),(1,0),(1,1),(2,1),(2,2),(4,0),(4,4),(4,3),(8,7),(8,8),(3,2),(3,7),(8,1),(8,0x7fffffff),(0,1),(8,6))
def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert g["count"]==len(g["members"])==4 and {r["va"] for r in g["members"]}==ROOTS
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={}
    parent="_ZTI25GenericAvatarRenderObject"
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r);t=TARGETS[v];tr=proof.deps[t];tb=proof.exact(tr)
        assert len(b)==44 and not image.overlaps_reloc(v,44) and len(r["aliases"])==1
        assert t in defined and len(tb)==int(current[t]["symbol_extent_bytes"]) and not image.overlaps_reloc(t,4) and tr["name"]==current[t]["name"]
        assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        ws=list(struct.unpack("<11I",b));w=ws[9];ws[9]&=0xfc000000
        assert w&0xfc000000==0x14000000 and digest(struct.pack("<11I",*ws))==GROUP
        di=list(dis.disasm(b,v));assert len(di)==11
        e,=r["edges"];rec=e["binding"];assert e["offset"]==36 and e["kind"]=="tail" and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t
        expected=[dict(x) for x in g["representative_asm"]];expected[5]["operands"]=f"#0x{v+40:x}";expected[9]["operands"]=f"#0x{rec['branch_va']:x}"
        assert [dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]==expected
        assert di[5].operands[0].imm==v+40 and di[9].operands[0].imm==v+36+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"] and rec["symbol"] in tr["aliases"]
        owner,method=r["name"].split("::",1);target_owner,target_method=tr["name"].split("::",1)
        assert target_owner=="GenericAvatarRenderObject" and target_method==method.replace("(","BySpecifiedFrame(",1)[:-1]+", int, int)"
        names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[r["name"],tr["name"]]
        rt="_ZTI"+str(len(owner))+owner
        path=proof.path(rt,parent);assert path and path[0]==rt and path[-1]==parent
        table=proof.tables[owner];at=table["vtable_va"];point=table["address_point"]
        assert table["rtti_evidence"]!="null_rtti" and table["vtable_symbol"]=="_ZTV"+str(len(owner))+owner and point==at+16
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rtti=rb.exact_pointer(image,at+8,{rt:types[rt]});assert rtti and rtti["binding"]!="external_symbol_identity"
        ss=[s for s in table["slots"].values() if s["target_va"]==v];assert len(ss)==1
        assert image.defined_function(rb.relocation(image,ss[0]["slot_va"]),set(symbols))[0]==v
        descs[v]=dict(root=v,name=r["name"],body_sha256=digest(b),words=words(b),target=t,target_name=tr["name"],target_size=len(tb),target_sha256=digest(tb),target_first_word=words(tb[:4])[0],binding=rec,owner=owner,rtti_path=path,rtti_binding=rtti,point=point,root_slot=ss[0])
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"];receiver=OBJ+64
    count,index=MODES[mode];begin=0 if count==0 and mode==0 else FRAMES+0x100*(mode%3);end=begin+8*count;dispatch=index<count
    flags=mode<<28
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=receiver;args[30]=STOP
    args[3]=(0x100000000,1,2,3,0xffffffff,0x100000001,MASK,0x80000000,0x80000001,0x12345678,0x12345679,0xffffffff00000000,0xffffffff00000001,0x7ffffffe,0x7fffffff,0)[mode]
    floats=(0,0x80000000,0x3f800000,0xbf800000,0x7f800000,0xff800000,0x7fc00001,1,0x7f7fffff,0x00800000,0x3eaaaaab,0xc1200000,0x4f000000,0x3f000000,0x40000000,0x40490fdb)
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|floats[(mode+i)%16] for i in range(32)]
    frames=[(0x9e3779b9*(j+1)+seed*0x10203)&0xffffffff for j in range(16)]
    frames[mode%16]=(0,0xffffffff,0x80000000,0x7fffffff)[mode%4]
    frame_bytes=struct.pack("<16I",*frames)
    payload=bytearray((seed*19+j*7)&255 for j in range(352));struct.pack_into("<Q",payload,64,bias+d["point"]);struct.pack_into("<QQ",payload,64+0xd0,begin,end);struct.pack_into("<I",payload,64+0x100,index)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    if dispatch:
        mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]));mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target))
    if begin:mem(begin-16,bytes([0xa5])*16+frame_bytes+bytes([0x5a])*16)
    mem(OBJ-16,bytes([0xa5])*16+payload+bytes([0x5a])*16)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=[*range(v,v+24,4)]+([*range(v+24,v+40,4),*range(plt,plt+16,4)] if dispatch else [v+40])
    rd=span(receiver+0xd0,16)|span(receiver+0x100,4)|(span(begin+8*index,8)|span(slot,8) if dispatch else set())
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:writes.update(s);return fail(("unexpected_write",at,size))
        if not s<=rd:return fail(("unexpected_read",at,size))
        reads.update(s)
    def step(uc,at,size,_):
        if size!=4:return fail(("width",at,size))
        if at==target:
            if not dispatch or trace!=expected:return fail(("entry",trace))
            u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=32)
    pc=u.reg_read(ac.UC_ARM64_REG_PC);assert not bad and trace==expected and pc==(target if dispatch else STOP),(hex(v),seed,bad,trace)
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();wanted[8]=begin;wanted[9]=index;wanted[10]=count
    if dispatch:
        wanted[8]+=index*8;wanted[4:6]=frames[2*index:2*index+2];wanted[3]&=1;wanted[16]=slot;wanted[17]=target
    want_flags=(int(index<count)<<31)|(int(index==count)<<30)|(int(index>=count)<<29)
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==want_flags and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and not writes and bytes(u.mem_read(OBJ-16,384))==bytes([0xa5])*16+payload+bytes([0x5a])*16
    if begin:assert bytes(u.mem_read(begin-16,96))==bytes([0xa5])*16+frame_bytes+bytes([0x5a])*16
    if dispatch:assert bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    vals=[v,seed,bias,slot,receiver,SP,begin,end,index,flags,*args,*halves(q),*frames]
    result=[pc,SP,want_flags,*actual,*halves([u.reg_read(r) for r in vectors]),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=vals,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),dispatch=dispatch,target=d["target"] if dispatch else 0)
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);cases=[]
        with (out/"guarded_frame_render_fixtures.txt").open("w") as f:
            f.write("gt403-guarded-frame-render-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=[],domain=__doc__)
        (out/"guarded_frame_render_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
