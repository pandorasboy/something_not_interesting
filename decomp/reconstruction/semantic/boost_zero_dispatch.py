#!/usr/bin/env python3
"""Original typed Boost zero-argument member-pointer tail dispatch.
Exact defined method entry; primary virtual slots only when relocation and RTTI prove them.
Synthetic initialized ABI records, no callback execution or lifetime claim."""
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
GROUP="8109308b970e87cc5f6f7926e33e997a329f8abffeb5b5e457f0048391dc6bcf"
ROOTS={0xa1d2dc,0xa1d4c0,0xa22f84,0xa50f98,0xa52c98,0xb22248}
PARENT=16891778850
PARENT_SHA="d5ef2325f537a6b38522760db7e7b6211e1c398f9869ab4a96f68ccf27720edc"
PARENT_SUMMARY="edee3a55c57d3575e2846be5c43682386d8152548bbc3d63ed98b4fa3030ea0e"
METHODS={"Entity":{0xa15a08:"Entity::OnInitVideo()",0xa1608c:"Entity::OnAdded()",0xa16090:"Entity::OnRecreate()"}, "RTFont":{0xa1e804:"RTFont::OnUnloadSurfaces()",0xa1e8ec:"RTFont::OnLoadSurfaces()"}, "Surface":{0xa4f92c:"Surface::OnUnloadSurfaces()",0xa5095c:"Surface::OnLoadSurfaces()"}, "LogDisplayComponent":{0xb1eca4:"LogDisplayComponent::OnTextAdded()",0xb1f6f0:"LogDisplayComponent::OnRemove()"}}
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
    assert len(rows)==len(ledger)==150 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4800
    assert summary["verified_union_count"]==31005 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==6 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank

def derive(data,current,defined,base,rank):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert g["count"]==len(g["members"])==6 and {r["va"] for r in g["members"]}==ROOTS
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    types=rb.unique_defined(image,"_ZTI");descs={}
    def exact(v):
        assert v in defined and v in symbols
        size,={n for n,_ in symbols[v]};assert size==int(current[v]["symbol_extent_bytes"]) and size>=4 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);a=sorted(a for _,a in symbols[v])
        assert not image.overlaps_reloc(v,4)
        return dict(va=v,size=size,name=current[v]["name"],aliases=a,body_sha256=digest(b),first_word=words(b[:4])[0])
    for r in sorted(g["members"],key=lambda x:x["va"]):
        v=r["va"];proof.new(r);b=proof.exact(r);root=exact(v);root["words"]=words(b)
        assert len(b)==28 and digest(b)==GROUP and not image.overlaps_reloc(v,len(b)) and not r["edges"] and r["indirect_sites"]==[24] and not r["candidate_relocated_adrp_ldr_references"] and len(r["aliases"])==1
        ins=list(dis.disasm(b,v));assert len(ins)==7
        asm=[dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in ins]
        want=[dict(x) for x in g["representative_asm"]];want[3]["operands"]=f"w9, #0, #0x{v+24:x}"
        assert asm==want and ins[3].operands[-1].imm==v+24
        m=re.search(r"boost::_mfi::mf0<void, ([A-Za-z0-9_]+)>.*boost::_bi::value<([A-Za-z0-9_]+)\*>",r["name"]);assert m
        owner,receiver_type=m.groups()
        assert owner in METHODS and (receiver_type==owner or (v==0xa52c98 and owner=="Surface" and receiver_type=="SurfaceAnzuChannel"))
        path=None
        if receiver_type!=owner:
            derived="_ZTI"+str(len(receiver_type))+receiver_type
            parent="_ZTI"+str(len(owner))+owner
            path=proof.path(derived,parent)
            assert path and path[0]==derived and path[-1]==parent
        candidates=sorted(METHODS[owner])
        assert all(q in defined and current[q]["name"]==METHODS[owner][q] for q in candidates)
        targets=[]
        for q in candidates:
            t=exact(q)
            names=subprocess.check_output(["c++filt"],input=("\n".join(t["aliases"])+"\n").encode()).decode().splitlines()
            assert len(names)==len(t["aliases"])
            t["matched_aliases"]=[a for a,n in zip(t["aliases"],names) if n==t["name"]]
            if t["matched_aliases"]:targets.append(t)
        assert len(targets)==len(candidates),(hex(v),owner)
        virtual=[];table=proof.tables.get(receiver_type);byva={t["va"]:t for t in targets}
        if table and table["rtti_evidence"]!="null_rtti":
            rt="_ZTI"+table["vtable_symbol"][4:];at=table["vtable_va"];point=table["address_point"]
            if rt in types and rt in proof.types and point==at+16 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8):
                tr=rb.exact_pointer(image,at+8,{rt:types[rt]})
                if tr and tr["binding"]!="external_symbol_identity":
                    for s in sorted(table["slots"].values(),key=lambda x:x["slot_va"]):
                        slot=s["slot_va"];target,binding=image.defined_function(rb.relocation(image,slot),set(symbols))
                        if target not in byva:continue
                        assert target==s["target_va"] and slot>=point and (slot-point)%8==0
                        virtual.append(dict(point=point,slot=slot,offset=slot-point,owner=receiver_type,rtti=rt,rtti_binding=tr,relocation_kind=binding,target=byva[target]))
        descs[v]=dict(root=root,owner=owner,receiver_type=receiver_type,rtti_path=path,ignored_invoker_argument=v==0xa1d4c0,direct=targets,virtual=virtual,virtual_exclusion=None if virtual else "no exact primary slot matching selected method identity")
    return descs
def replay(d,seed):
    root=d["root"]["va"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    delta=0 if d["rtti_path"] else (0,-8,8,-24,24,-32,32,0)[mode%8]
    receiver=OBJ+64;stored=receiver-delta;arg=ARG+(mode%4)*8
    q=d["virtual"][mode%len(d["virtual"])] if d["virtual"] and mode>=8 else None
    t=q["target"] if q else d["direct"][mode%len(d["direct"])]
    target=bias+t["va"];selector=q["offset"] if q else target;adjust=(2*delta+int(bool(q)))&MASK
    point=bias+q["point"] if q else 0;slot=bias+q["slot"] if q else 0
    buf=struct.pack("<QQQ",selector,adjust,stored)
    payload=bytearray((seed*19+j*7)&255 for j in range(128));struct.pack_into("<Q",payload,64,point)
    regions={BUF:buf,OBJ:bytes(payload),ARG:bytes((seed*11+j*13)&255 for j in range(64))}
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();bad=[];events=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    mem(bias+root,b"".join(int(w,16).to_bytes(4,"little") for w in d["root"]["words"]))
    mem(target,int(t["first_word"],16).to_bytes(4,"little"))
    for p,r in regions.items():mem(p-16,bytes([0xa5])*16+r+bytes([0x5a])*16)
    if q:mem(slot,struct.pack("<Q",target))
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)};qsaved={i:0x123456789abcdef0+seed+i for i in range(8,16)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],BUF);u.reg_write(regs[1],arg);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    rd=span(BUF,24)|(span(receiver,8)|span(slot,8) if q else set())
    expected=[root,root+4,root+8,root+12]+([root+16,root+20] if q else [])+[root+24]
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:writes.update(s);return fail(("unexpected_write",at,size))
        if not s<=rd:return fail(("unexpected_read",at,size))
        reads.update(s)
    def step(uc,at,size,_):
        if size!=4:return fail(("instruction_size",at,size))
        if at==target:
            observed=[uc.reg_read(regs[i]) for i in (0,1,30)]
            if trace!=expected or observed!=[receiver,target,STOP]:return fail(("dispatch",observed,trace,expected))
            events.append(observed);u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("unexpected_pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(bias+root,STOP+4,count=32)
    assert not bad and trace==expected and events==[[receiver,target,STOP]],(hex(root),seed,bad,trace)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==target and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0 and reads==rd and not writes
    for p,r in regions.items():
        assert bytes(u.mem_read(p,len(r)))==r and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(r),16))==bytes([0x5a])*16
    if q:assert bytes(u.mem_read(slot,8))==struct.pack("<Q",target)
    u.reg_write(ac.UC_ARM64_REG_PC,u.reg_read(regs[30]));assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP
    vals=[root,seed,BUF,OBJ,ARG,arg,selector,adjust,stored,point,slot,target if q else 0,STOP]
    result=[*events[0],int(bool(q)),len(reads),len(writes)]
    return dict(va=root,seed=seed,inputs=vals,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),virtual=bool(q),target=t["va"])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);cases=[]
        with (out/"boost_zero_dispatch_fixtures.txt").open("w") as f:
            f.write("gt403-boost-zero-dispatch-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=[],virtual_supported_roots=sorted(v for v,d in descs.items() if d["virtual"]),domain=__doc__)
        (out/"boost_zero_dispatch_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases, {sum(c['virtual'] for c in cases)} exact virtual slot dispatches")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
