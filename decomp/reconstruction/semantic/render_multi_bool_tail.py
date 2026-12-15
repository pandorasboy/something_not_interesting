#!/usr/bin/env python3
"""Exact original one- and three-Boolean render forwarding to typed base entries.
No target execution, GPU rendering, full receiver layout or lifetime claim."""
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
GROUPS={"389d04c0a4940cbf0694b3a82918d1439e43a5b483d3ecce3ba29bccc1029528":(3,),"d4e648e96eafcd7fe3201b23eabf7b09b9011bcf815b589b1588e6416a1737f4":(3,4,5)}
TARGETS={0x10218a4:0xff3a50,0x11124d4:0xff3460,0x115ed64:0xff1bd8,0x11a7468:0xff2388,0x11ae97c:0xff1bd8,0x10438c8:0xff206c,0x114cb64:0xff206c,0x11502f4:0xff206c}
TRIPLE={0x10438c8,0x114cb64,0x11502f4}
ROOTS=set(TARGETS)
PARENT=16895959088
PARENT_SHA="da6c1b6aef30862e0fb042c99632213b182337622e8fab694b61a9561ca94573"
PARENT_SUMMARY="2a45a5bca434b69165f881aa775ff20372109d67d58099d62fe62cd50aeaea4e"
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
    assert len(rows)==len(ledger)==187 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==5984
    assert summary["verified_union_count"]==31042 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==8 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    members=[]
    for gid,positions in GROUPS.items():
        g=proof.groups[gid];expected=TRIPLE if len(positions)==3 else ROOTS-TRIPLE
        assert g["count"]==len(g["members"])==len(expected) and {r["va"] for r in g["members"]}==expected
        members.extend((r,gid,positions) for r in g["members"])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={};rejected=[]
    parent="_ZTI25GenericAvatarRenderObject"
    for r,gid,positions in sorted(members,key=lambda x:x[0]["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r);t=TARGETS[v]
        if t in proof.deps:
            tr=proof.deps[t];tb=proof.exact(tr)
        else:
            assert t==0xff3460 and t in defined and t in symbols
            n,={n for n,_ in symbols[t]};assert n==1520==int(current[t]["symbol_extent_bytes"]) and text[3]<=t<t+n<=text[3]+text[5] and t+n<=mc.NEXT_START.get(t,t+n)
            tb=image.file_bytes(t,n);assert len(tb)==n
            tr=dict(name=current[t]["name"],aliases=sorted(a for _,a in symbols[t]))
        off=4*len(positions)
        assert len(b)==off+4 and not image.overlaps_reloc(v,len(b)) and int(current[v]["symbol_extent_bytes"])==len(b) and len(r["aliases"])==1
        assert t in defined and len(tb)==int(current[t]["symbol_extent_bytes"]) and not image.overlaps_reloc(t,4) and tr["name"]==current[t]["name"]
        assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        ws=list(struct.unpack("<"+"I"*(len(b)//4),b));w=ws[-1];ws[-1]&=0xfc000000
        assert w&0xfc000000==0x14000000 and digest(struct.pack("<"+"I"*len(ws),*ws))==gid
        di=list(dis.disasm(b,v));assert len(di)==len(positions)+1 and [(x.mnemonic,x.op_str) for x in di[:-1]]==[("and",f"w{k}, w{k}, #1") for k in positions] and di[-1].mnemonic=="b"
        e,=r["edges"];rec=e["binding"];assert e["offset"]==off and e["kind"]=="tail" and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t
        assert di[-1].operands[0].imm==v+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"] and rec["symbol"] in tr["aliases"]
        owner,method=r["name"].split("::",1);target_owner,target_method=tr["name"].split("::",1)
        assert target_owner=="GenericAvatarRenderObject" and target_method==(method.replace("RenderHairMovingAnim(","RenderHair(") if v==0x11124d4 else method)
        names=subprocess.check_output(["c++filt"],input=(r["aliases"][0]+"\n"+rec["symbol"]+"\n").encode()).decode().splitlines();assert names==[r["name"],tr["name"]]
        rt="_ZTI"+str(len(owner))+owner
        path=proof.path(rt,parent);assert path and path[0]==rt and path[-1]==parent
        table=proof.tables[owner];at=table["vtable_va"];point=table["address_point"]
        assert table["rtti_evidence"]!="null_rtti" and table["vtable_symbol"]=="_ZTV"+str(len(owner))+owner and point==at+16
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rtti=rb.exact_pointer(image,at+8,{rt:types[rt]});assert rtti and rtti["binding"]!="external_symbol_identity"
        ss=[s for s in table["slots"].values() if s["target_va"]==v]
        if len(ss)!=1:
            rejected.append(dict(va=v,name=r["name"],body_sha256=digest(b),reason="missing_unique_primary_slot",matching_slots=ss,rtti_path=path,target=t))
            continue
        assert image.defined_function(rb.relocation(image,ss[0]["slot_va"]),set(symbols))[0]==v
        descs[v]=dict(root=v,positions=list(positions),group=gid,name=r["name"],body_sha256=digest(b),words=words(b),target=t,target_name=tr["name"],target_size=len(tb),target_sha256=digest(tb),target_first_word=words(tb[:4])[0],binding=rec,owner=owner,rtti_path=path,rtti_binding=rtti,point=point,root_slot=ss[0])
    assert set(descs)|{r["va"] for r in rejected}==ROOTS and not set(descs)&{r["va"] for r in rejected} and descs
    return descs,rejected
def replay(d,seed):
    v=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2;rec=d["binding"];target=bias+d["target"];slot=bias+rec["slot_va"];plt=rec["branch_va"];receiver=OBJ+64
    flags=(mode&15)<<28
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)]
    args[0]=receiver;args[30]=STOP
    edge_values=(0,1,2,3,0xffffffff,0x100000000,0x100000001,MASK,0x80000000,0x80000001,0x12345678,0x12345679,0xffffffff00000000,0xffffffff00000001,0x7ffffffe,0x7fffffff)[mode]
    for j,k in enumerate(d["positions"]):
        args[k]=(edge_values & ~1)|((mode>>j)&1)
    floats=(0,0x80000000,0x3f800000,0xbf800000,0x7f800000,0xff800000,0x7fc00001,0x00000001,0x7f7fffff,0x00800000,0x3eaaaaab,0xc1200000,0x4f000000,0x3f000000,0x40000000,0x40490fdb)
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|floats[(mode+i)%16] for i in range(32)]
    payload=bytearray((seed*19+j*7)&255 for j in range(128));struct.pack_into("<Q",payload,64,bias+d["point"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+v,b"".join(int(w,16).to_bytes(4,"little") for w in d["words"]))
    mem(bias+plt,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]))
    mem(target,int(d["target_first_word"],16).to_bytes(4,"little"))
    mem(slot,struct.pack("<Q",target))
    mem(OBJ-16,bytes([0xa5])*16+payload+bytes([0x5a])*16)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected=[*range(v,v+4*len(d["words"]),4),*range(plt,plt+16,4)];rd=span(slot,8)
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
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP+4,count=32)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==target
    actual=[u.reg_read(r) for r in regs];wanted=args.copy()
    for k in d["positions"]:wanted[k]&=1
    wanted[16]=slot;wanted[17]=target
    assert actual==wanted and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and not writes and bytes(u.mem_read(OBJ-16,160))==bytes([0xa5])*16+payload+bytes([0x5a])*16 and bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    def halves(qs):return [z for x in qs for z in (x&MASK,x>>64)]
    vals=[v,seed,bias,slot,receiver,SP,flags,*args,*halves(q)]
    result=[target,SP,flags,*actual,*halves([u.reg_read(r) for r in vectors]),len(reads),len(writes)]
    return dict(va=v,seed=seed,inputs=vals,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),target=d["target"])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs,rejected=derive(data,current,defined,base,rank);cases=[]
        with (out/"render_multi_bool_tail_fixtures.txt").open("w") as f:
            f.write("gt403-render-multi-bool-tail-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"render_multi_bool_tail_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
