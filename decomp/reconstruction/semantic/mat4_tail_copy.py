#!/usr/bin/env python3
"""Frontier188x: exact CL_Mat4 copy to disjoint sret and typed in-place tail entry. No target execution or arithmetic claim."""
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
GROUPS={"db496be603001a5d4af41c894810c10d8b48836ebb4df9c35abf885977dfaecc":{0x9f6f1c,0x9f73a8,0x9fa228,0x9fa6ac},"8789c1f3662f67d1b680046edddb780a188598dc87ebca53ffaffb0bbc2aa45a":{0x9f6810,0x9f6bac,0x9f9e5c,0x9f9eb8}}
TARGETS={0x9f6f1c:0x9f6f44,0x9f73a8:0x9f73d0,0x9fa228:0x9fa250,0x9fa6ac:0x9fa6d4,0x9f6810:0x9f6a80,0x9f6bac:0x9f6a80,0x9f9e5c:0x9f47a8,0x9f9eb8:0x9f47a8}
ROOTS=set(TARGETS)
PARENT=16901158752
PARENT_SHA="06e10a2eb3a7c3232670baa908a8e1ec0b628b0d134210d2c5f39e77c0878531"
PARENT_SUMMARY="0407c26834a660795037188e22e2e5c5a25bf819e46be4c866b86da313e8d3d5"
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
    assert len(rows)==len(ledger)==202 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6464
    assert summary["verified_union_count"]==31057 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==8 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    descs={}
    for group,roots in GROUPS.items():
        g=proof.groups[group];assert g["count"]==len(g["members"])==4 and {r["va"] for r in g["members"]}==roots
        for r in sorted(g["members"],key=lambda x:x["va"]):
            v=r["va"];proof.new(r);b=proof.exact(r);t=TARGETS[v];mul=len(b)==48
            assert len(b) in (40,48) and not image.overlaps_reloc(v,len(b)) and len(r["aliases"])==1
            assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
            e,=r["edges"];rec=e["binding"];assert e["offset"]==len(b)-4 and e["kind"]=="tail" and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t
            ws=list(struct.unpack("<"+"I"*(len(b)//4),b));w=ws[-1];ws[-1]&=0xfc000000
            assert w&0xfc000000==0x14000000 and digest(struct.pack("<"+"I"*len(ws),*ws))==group
            assert v+len(b)-4+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            expected=[dict(x) for x in g["representative_asm"]];expected[-1]["operands"]=f"#0x{rec['branch_va']:x}"
            assert [dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in dis.disasm(b,v)]==expected
            assert words(image.file_bytes(rec["branch_va"],16))==rec["words"]
            n,={n for n,_ in symbols[t]};assert t in defined and n==int(current[t]["symbol_extent_bytes"]) and n>=4 and n%4==0 and text[3]<=t<t+n<=text[3]+text[5] and t+n<=mc.NEXT_START.get(t,t+n)
            tb=image.file_bytes(t,n);assert len(tb)==n and not image.overlaps_reloc(t,4) and rec["symbol"] in {a for _,a in symbols[t]}
            names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[r["name"],current[t]["name"]]
            owner,method=r["name"].split("::",1);assert owner in ("CL_Mat4<int>","CL_Mat4<float>")
            if mul:
                assert method in (f"operator*({owner} const&) const",f"multiply({owner} const&, {owner} const&)")
                assert current[t]["name"]==f"{owner}::multiply({owner} const&)"
            else:
                m=method.split("(")[0];assert m in ("adjoint","inverse") and method==f"{m}({owner} const&)" and current[t]["name"]==f"{owner}::{m}()"
            descs[v]=dict(root=v,name=r["name"],body_sha256=digest(b),words=words(b),target=t,target_name=current[t]["name"],target_size=n,target_sha256=digest(tb),target_first_word=words(tb[:4])[0],binding=rec,multiply=mul)
    assert set(descs)==ROOTS
    return descs
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"];mul=d["multiply"]
    src=BUF+16*(mode%4);other=ARG+16*(mode%3);dst=OBJ+16*(mode%5);flags=mode<<28
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=other if mul else src;args[1]=src if mul else args[1];args[8]=dst;args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    vals0=[(0x9e3779b9*(j+1)+seed*0x10203)&0xffffffff for j in range(16)]
    vals0[mode]=(0,0xffffffff,0x80000000,0x7fc00001)[mode%4]
    blob=struct.pack("<16I",*vals0);old=bytes((seed*19+j*7)&255 for j in range(64));otherblob=bytes((seed*11+j*13)&255 for j in range(64));g1=bytes([0xa5])*16;g2=bytes([0x5a])*16
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]));mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target))
    mem(src-16,g1+blob+g2);mem(dst-16,g1+old+g2);mem(other-16,g1+otherblob+g2);mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=[*range(v,v+4*len(d["words"]),4),*range(plt,plt+16,4)];rd=span(src,64)|span(slot,8);wr=span(dst,64)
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
            if trace!=expected:return fail(("entry",trace))
            u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=32)
    pc=u.reg_read(ac.UC_ARM64_REG_PC);assert not bad and trace==expected and pc==target,(hex(v),seed,bad,trace)
    actual=[u.reg_read(r) for r in regs];wanted=args.copy();wanted[0]=dst;wanted[16]=slot;wanted[17]=target
    if mul:wanted[1]=wanted[9]=other
    fp=q.copy();fp[0]=int.from_bytes(blob[48:],"little")
    assert actual==wanted and [u.reg_read(r) for r in vectors]==fp
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and bytes(u.mem_read(src-16,96))==g1+blob+g2 and bytes(u.mem_read(dst-16,96))==g1+blob+g2 and bytes(u.mem_read(other-16,96))==g1+otherblob+g2 and bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    inputs=[v,seed,bias,src,other,dst,SP,flags,*args,*halves(q),*struct.unpack("<8Q",blob),*struct.unpack("<8Q",old)]
    result=[pc,SP,flags,*actual,*halves([u.reg_read(r) for r in vectors]),*struct.unpack("<8Q",u.mem_read(dst,64)),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),target=d["target"])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"mat4_tail_copy_fixtures.txt").open("w") as f:
            f.write("gt403-mat4-tail-copy-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"mat4_tail_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
