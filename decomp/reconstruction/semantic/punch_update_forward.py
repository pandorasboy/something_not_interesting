#!/usr/bin/env python3
"""Frontier188ag exact UpdatePunch null guard, avatar field writes and typed particle-update entry. Explicit nonmutating normal-return boundary with varied caller-saved GPR clobbers, no particle callee execution, GPU or lifetime claim."""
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
GROUP="9c26180f7812a2c9d27dce722469e1ab476b4f2e293850810890ba06d94bfc64"
TARGETS={0x10879a0:0x1087680,0x10999c8:0x1099630,0x120ba40:0x120b76c,0x1216314:0x121602c}
ROOTS=set(TARGETS)
PARENT=16908198741
PARENT_SHA="588ccfe7142636e72a9faa8c106a0989b07b13dfd15ec069a2c6c1432c36e17a"
PARENT_SUMMARY="29b1ddfdbc8f15b8ebab23c6e133b600876a75a5771e10ecb8456f3c9f6f4429"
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
    assert len(rows)==len(ledger)==261 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8352
    assert summary["verified_union_count"]==31116 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==4 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert g["count"]==len(g["members"])==4 and {r["va"] for r in g["members"]}==ROOTS
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={}
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r);t=TARGETS[v];tr=proof.deps[t];tb=proof.exact(tr)
        assert len(b)==52 and not image.overlaps_reloc(v,52) and len(r["aliases"])==1
        assert t in defined and len(tb)==int(current[t]["symbol_extent_bytes"]) and not image.overlaps_reloc(t,4) and tr["name"]==current[t]["name"]
        assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        ws=list(struct.unpack("<13I",b));w=ws[7];ws[7]&=0xfc000000
        assert w&0xfc000000==0x94000000 and digest(struct.pack("<13I",*ws))==GROUP
        di=list(dis.disasm(b,v));assert len(di)==13
        e,=r["edges"];rec=e["binding"];assert e["offset"]==28 and e["kind"]=="call" and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t
        expected=[dict(x) for x in g["representative_asm"]];expected[0]["operands"]=f"x1, #0x{v+44:x}";expected[7]["operands"]=f"#0x{rec['branch_va']:x}"
        assert [dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]==expected
        assert di[0].operands[1].imm==v+44 and di[7].operands[0].imm==v+28+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in tr["aliases"]
        owner,method=r["name"].split("::",1)
        assert method=="UpdatePunch(AvatarRenderData*, ePunchType, unsigned short)" and tr["name"]==owner+"::UpdatePunchParticles(AvatarRenderData*)"
        names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[r["name"],tr["name"]]
        rt="_ZTI"+str(len(owner))+owner
        path=proof.path(rt,"_ZTI18AvatarRenderObject");assert path and path[0]==rt and path[-1]=="_ZTI18AvatarRenderObject"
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
    v=d["root"];bias=0x40000000+((seed&1)<<32);m=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"]
    receiver=OBJ+16*(m%4);data=0 if m%4==0 else ARG+16*(m%4)
    flags=m<<28;args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[:4]=[receiver,data,m%5,(0,1,7,0xffff)[m%4]];args[30]=STOP
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    ob=bytearray((seed*19+j*7)&255 for j in range(160));struct.pack_into("<Q",ob,16,bias+d["point"])
    av=bytes((seed*31+j*13)&255 for j in range(0x2000+32))
    wo=bytearray(ob);wa=bytearray(av)
    if data:struct.pack_into("<Q",wo,16+0x18,data);wa[16+0x1dbc]=4
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[];entry=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,bytes(b))
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    if data:
        mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]));mem(target,int(d["target_first_word"],16).to_bytes(4,"little"));mem(slot,struct.pack("<Q",target));mem(data-16,av)
    mem(receiver-16,ob);stack=bytes([0x91])*0x8000;mem(STACK,stack);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=([*range(v,v+32,4),*range(plt,plt+16,4),v+32,v+36,v+40] if data else [v,v+44,v+48])
    rd=(span(slot,8)|span(SP-16,16)) if data else set()
    wr=(span(SP-16,16)|span(receiver+0x18,8)|span(data+0x1dbc,1)) if data else set()
    want_entry=args.copy()
    if data:want_entry[8]=0x1dbc;want_entry[9]=4;want_entry[16]=slot;want_entry[17]=target;want_entry[29]=SP-16;want_entry[30]=bias+v+32
    def state():return [u.reg_read(r) for r in regs],u.reg_read(ac.UC_ARM64_REG_SP),u.reg_read(ac.UC_ARM64_REG_NZCV),[u.reg_read(r) for r in vectors]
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
            if not data or entry or trace!=expected[:12] or state()!=(want_entry,SP-16,flags,q):return fail(("entry",trace))
            if bytes(u.mem_read(receiver-16,160))!=wo or bytes(u.mem_read(data-16,len(av)))!=wa:return fail("entry_memory")
            entry.append([target,SP-16,flags,*want_entry]);u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=32)
    assert not bad,(hex(v),seed,bad,trace)
    wanted=args.copy();wantflags=flags
    if data:
        assert len(entry)==1 and u.reg_read(ac.UC_ARM64_REG_PC)==target
        # The callee is not executed. Model a normally returning, nonmutating
        # boundary with explicit arbitrary caller-saved GPRs and flags.
        for j in range(19):
            x=(0x6a00000000000000+seed*32+j)&MASK;u.reg_write(regs[j],x);wanted[j]=x
        wantflags=((m+7)%16)<<28;u.reg_write(ac.UC_ARM64_REG_NZCV,wantflags)
        u.reg_write(ac.UC_ARM64_REG_PC,bias+v+32);u.emu_start(bias+v+32,STOP,count=8)
    wanted[0]=int(bool(data))
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace)
    actual=state();assert actual==(wanted,SP,wantflags,q)
    assert reads==rd and writes==wr and bytes(u.mem_read(receiver-16,160))==wo
    if data:
        assert bytes(u.mem_read(data-16,len(av)))==wa and bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    wantstack=bytearray(stack)
    if data:struct.pack_into("<QQ",wantstack,SP-16-STACK,args[29],args[30])
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    inputs=[v,seed,bias,receiver,data,SP,flags,*args,*ob,av[16+0x1dbc]]
    result=[int(bool(data)),* (entry[0] if data else [0]*34),wantflags,*actual[0],len(reads),len(writes),*bytes(u.mem_read(receiver-16,160)),bytes(u.mem_read(data+0x1dbc,1))[0] if data else av[16+0x1dbc]]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),entry=entry,simd=[str(x) for x in q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);cases=[]
        with (out/"punch_update_forward_fixtures.txt").open("w") as f:
            f.write("gt403-punch-update-forward-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=[],domain=__doc__)
        (out/"punch_update_forward_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
