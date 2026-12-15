#!/usr/bin/env python3
"""Guarded original renderer Update dispatch or immediate return.
Concrete primary receiver, exact virtual Init slot, no Init execution, GPU or lifetime claim."""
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
GROUP="d1ea86bf6a651284792e26af7a67fce82ba497f148146db5a4b836195f3bc12c"
TARGETS={0xfefed0:0xfefab0,0x10425a8:0x10425a4,0x10f8ed4:0x10f8e10,0x1100c40:0x1100b80}
ROOTS=set(TARGETS)
PARENT=16896633029
PARENT_SHA="421a439f582b88c807534f2f4b92e909fc5e8c8b9bc8d58867462d3edd776178"
PARENT_SUMMARY="4217adf4bb2f95696fc1309c9e8c3b7eec97608c67da8a01f340c78fdfe390d1"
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
    assert len(rows)==len(ledger)==194 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6208
    assert summary["verified_union_count"]==31049 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert g["count"]==len(g["members"])==4 and {r["va"] for r in g["members"]}==ROOTS
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={};rejected=[]
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r);t=TARGETS[v]
        assert len(b)==24 and digest(b)==GROUP and not image.overlaps_reloc(v,24) and len(r["aliases"])==1
        assert not r["edges"] and r["indirect_sites"]==[20] and not r["candidate_relocated_adrp_ldr_references"]
        di=list(dis.disasm(b,v));assert [(x.mnemonic,x.op_str) for x in di]==[("ldr","x8, [x0, #0x78]"),("cbz",f"x8, #0x{v+12:x}"),("ret",""),("ldr","x8, [x0]"),("ldr","x1, [x8, #0x10]"),("br","x1")]
        assert di[1].operands[-1].imm==v+12
        owner,method=r["name"].split("::",1);assert method=="Update()" and current[t]["name"]==owner+"::Init()"
        n,={n for n,_ in symbols[t]};assert t in defined and n==int(current[t]["symbol_extent_bytes"]) and n>=4 and n%4==0 and text[3]<=t<t+n<=text[3]+text[5] and t+n<=mc.NEXT_START.get(t,t+n)
        tb=image.file_bytes(t,n);assert len(tb)==n and not image.overlaps_reloc(t,4)
        aliases=sorted(a for _,a in symbols[t])
        names=subprocess.check_output(["c++filt"],input=("\n".join([r["aliases"][0],*aliases])+"\n").encode()).decode().splitlines()
        assert names[0]==r["name"] and current[t]["name"] in names[1:]
        matched=[a for a,name in zip(aliases,names[1:]) if name==current[t]["name"]];assert len(matched)==1
        rt="_ZTI"+str(len(owner))+owner
        path=proof.path(rt,"_ZTI25GenericAvatarRenderObject")
        if not path:
            rejected.append(dict(va=v,name=r["name"],body_sha256=digest(b),reason="no_unique_zero_offset_GenericAvatarRenderObject_path",rtti=rt,rtti_record=proof.types.get(rt),target=t))
            continue
        assert path[0]==rt and path[-1]=="_ZTI25GenericAvatarRenderObject"
        table=proof.tables[owner];at=table["vtable_va"];point=table["address_point"]
        assert table["rtti_evidence"]!="null_rtti" and table["vtable_symbol"]=="_ZTV"+str(len(owner))+owner and point==at+16
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rtti=rb.exact_pointer(image,at+8,{rt:types[rt]});assert rtti and rtti["binding"]!="external_symbol_identity"
        ss=[s for s in table["slots"].values() if s["target_va"]==v];assert len(ss)==1
        assert image.defined_function(rb.relocation(image,ss[0]["slot_va"]),set(symbols))[0]==v
        slot=table["slots"][0x10];assert slot["slot_va"]==point+0x10 and slot["target_va"]==t
        actual,kind=image.defined_function(rb.relocation(image,slot["slot_va"]),set(symbols));assert actual==t
        descs[v]=dict(root=v,name=r["name"],body_sha256=digest(b),words=words(b),target=t,target_name=current[t]["name"],target_alias=matched[0],target_size=n,target_sha256=digest(tb),target_first_word=words(tb[:4])[0],owner=owner,rtti_path=path,rtti_binding=rtti,point=point,root_slot=ss[0],dispatch_slot=slot,slot_binding=kind)
    assert set(descs)|{r["va"] for r in rejected}==ROOTS and not set(descs)&{r["va"] for r in rejected} and descs
    return descs,rejected
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2;target=bias+d["target"];point=bias+d["point"];slot=point+16;receiver=OBJ+64
    guard=(0,1,0,0x100000000,0,0x12345678,0,0x8000000000000000,0,MASK,0,0x100,0,0x7fffffffffffffff,0,0x100000001)[mode]
    dispatch=guard==0;flags=mode<<28
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=receiver;args[30]=STOP
    floats=(0,0x80000000,0x3f800000,0xbf800000,0x7f800000,0xff800000,0x7fc00001,1,0x7f7fffff,0x00800000,0x3eaaaaab,0xc1200000,0x4f000000,0x3f000000,0x40000000,0x40490fdb)
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|floats[(mode+i)%16] for i in range(32)]
    payload=bytearray((seed*19+j*7)&255 for j in range(224));struct.pack_into("<Q",payload,64,point);struct.pack_into("<Q",payload,64+0x78,guard)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    if dispatch:
        mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target))
    mem(OBJ-16,bytes([0xa5])*16+payload+bytes([0x5a])*16)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=[v,v+4]+([v+12,v+16,v+20] if dispatch else [v+8])
    rd=span(receiver+0x78,8)|(span(receiver,8)|span(slot,8) if dispatch else set())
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
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();wanted[8]=point if dispatch else guard
    if dispatch:wanted[1]=target
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and not writes and bytes(u.mem_read(OBJ-16,256))==bytes([0xa5])*16+payload+bytes([0x5a])*16
    if dispatch:assert bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    vals=[v,seed,bias,point,receiver,SP,flags,guard,*args,*halves(q)]
    result=[pc,SP,flags,*actual,*halves([u.reg_read(r) for r in vectors]),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=vals,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),dispatch=dispatch,target=d["target"] if dispatch else 0)
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs,rejected=derive(data,current,defined,base,rank);cases=[]
        with (out/"guarded_render_update_fixtures.txt").open("w") as f:
            f.write("gt403-guarded-render-update-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"guarded_render_update_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
