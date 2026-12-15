#!/usr/bin/env python3
"""Frontier188ao standard-container deallocation: exact original deque node/map releases and std::allocator vector deallocation chains. Bounded initialized storage and explicit successful free boundary, no actual heap, element destruction, unwind or invalid-container claim."""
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
GROUPS=("d52b4f965b8c9262ab7113ec5a5fab97f03e17b6033a5a301f09b20904ee1c20","8ddf455d8e3f11c9c107ba0c88eb3647a7c24aa7355d108d94a82580b5883f4b")
ROOTSETS=({0xa237c8,0xa6e724,0x10c5778,0x113a1c0},{0x122a468,0x122a514})
ROOTS=set().union(*ROOTSETS)
PARENT=16915505396
PARENT_SHA="757888260ad3f4b0b15c27c906282878f817172140c8d613b7d2bf121dbf7f42"
PARENT_SUMMARY="cbe0cce481f61c442cbee46ce145356690fe51de6ac6ac58506723af4c952629"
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
    assert len(rows)==len(ledger)==295 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==9440
    assert summary["verified_union_count"]==31150 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==6 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


DELETE=0x1776dc8;FREE=0x25003000
TRAITS={0x122a468:(0x122b0d0,0x122b8c8),0x122a514:(0x122b16c,0x122b92c)}
MAP=0x740100;NODE=0x750100;ALLOC=0x760100
COUNTS=(0,1,2,3,4,5,6,7,0,1,2,3,4,5,6,7)
def derive(data,current,defined,base,rank):
    assert len(data)==31481784 and digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def exact(v,size):
        assert v in symbols and {n for n,_ in symbols[v]}=={size} and int(current[v]["symbol_extent_bytes"])==size
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size) and not image.overlaps_reloc(v,size)
        return image.file_bytes(v,size)
    def edge(v,b,off,kind,target,symbol,tail):
        w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x14000000 if tail else 0x94000000)
        at=v+off+4*lift.sign_value(w&0x3ffffff,26);rec=mc.STUBS[at]
        assert rec["kind"]==kind and rec["target_va"]==target and rec["symbol"]==symbol
        assert words(image.file_bytes(at,16))==rec["words"] and not image.overlaps_reloc(at,16)
        if target:assert symbol in {a for _,a in symbols[target]}
        return rec
    delete=proof.deps[DELETE];db=proof.exact(delete)
    assert db==exact(DELETE,4) and DELETE in base and delete["aliases"]==["_ZdlPv"]
    imp=edge(DELETE,db,0,"import_plt",0,"free",True);assert imp==delete["edges"][0]["binding"] and image.segment(FREE,4) is None
    result={}
    for mode,key in enumerate(GROUPS):
        g=proof.groups[key]
        for r in g["members"]:
            v=r["va"]
            if v not in ROOTSETS[mode]:continue
            proof.new(r);b=proof.exact(r);size=(104,56)[mode]
            assert len(b)==size and b==exact(v,size) and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
            bs={};raw={v:b,DELETE:db};calls={}
            def add(at,buf,off,kind,target,sym,tail=False,record=None):
                rec=edge(at,buf,off,kind,target,sym,tail)
                if record is not None:assert rec==record
                bs[rec["branch_va"]]=rec;calls[at+off]=rec["branch_va"]
            add(DELETE,db,0,"import_plt",0,"free",True,imp)
            if mode==0:
                assert len(r["edges"])==2
                for off,tail in ((56,False),(84,True)):
                    e,=[e for e in r["edges"] if e["offset"]==off];add(v,b,off,"defined_plt",DELETE,"_ZdlPv",tail,e["binding"])
                root_offs=(56,84)
            else:
                trait,child=TRAITS[v];assert trait in base and child in base
                e,=r["edges"];rec=e["binding"];assert rec["target_va"]==trait and e["offset"]==44
                add(v,b,44,"defined_plt",trait,rec["symbol"],False,rec)
                row=proof.deps[trait];tb=proof.exact(row);assert tb==exact(trait,44) and not row["indirect_sites"] and not row["candidate_relocated_adrp_ldr_references"]
                e,=row["edges"];assert e["offset"]==32 and e["binding"]["target_va"]==child
                add(trait,tb,32,"defined_plt",child,e["binding"]["symbol"],False,e["binding"])
                cb=exact(child,36)
                # Independent exact instruction shape of new_allocator; count is saved but never used.
                asm=[(x.mnemonic,x.op_str) for x in dis.disasm(cb,child)]
                rec=edge(child,cb,24,"defined_plt",DELETE,"_ZdlPv",False)
                expected=[("stp","x29, x30, [sp, #-0x30]!"),("mov","x29, sp"),("str","x0, [x29, #0x28]"),("str","x1, [x29, #0x20]"),("str","x2, [x29, #0x18]"),("ldr","x0, [x29, #0x20]"),("bl",f"#0x{rec['branch_va']:x}"),("ldp","x29, x30, [sp], #0x30"),("ret","")]
                assert asm==expected,(hex(child),asm)
                add(child,cb,24,"defined_plt",DELETE,"_ZdlPv",False,rec);raw.update({trait:tb,child:cb});root_offs=(44,)
            ws=list(struct.unpack("<"+"I"*(size//4),b))
            for o in root_offs:ws[o//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==key
            # Verify trait normalized instruction skeleton and all branch targets.
            result[v]=dict(root=v,mode=mode,name=r["name"],bodies={str(t):words(a) for t,a in raw.items()},body_sha256={str(t):digest(a) for t,a in raw.items()},bindings=bs,calls=calls)
    assert set(result)==ROOTS
    return result

def replay(d,seed):
    v=d["root"];mode=d["mode"];m=seed//2;bias=0x40000000+((seed&1)<<32)
    n=COUNTS[m];live=bool(n);first=m%2;count=(0,1,2,7,0xffffffff,0x100000000,0xffffffffffffffff,128)[m%8]
    obj=bytearray((seed*19+j*7)&255 for j in range(96))
    table=bytearray((seed*31+j*13)&255 for j in range(80))
    pointers=[NODE+0x1000*j for j in range(8)]
    for j,p in enumerate(pointers):struct.pack_into("<Q",table,8*j,p)
    if mode==0:
        struct.pack_into("<Q",obj,0,MAP if live else 0)
        struct.pack_into("<Q",obj,0x28,MAP+8*first)
        struct.pack_into("<Q",obj,0x48,MAP+8*(first+n-1) if live else 0)
        releases=pointers[first:first+n]+[MAP] if live else []
        assert len(releases)==(n+1 if live else 0)
    else:releases=[ALLOC] if live else []
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=OBJ;args[30]=STOP
    if mode:args[1]=ALLOC if live else 0;args[2]=count
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();trace=[];reads=set();writes=set();events=[];bad=[]
    def mem(at,b):
        for pg in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,bytes(b))
    def body(t,ws):mem(bias+t,b"".join(int(w,16).to_bytes(4,"little") for w in ws))
    bodies={int(t):ws for t,ws in d["bodies"].items()};bindings={int(t):r for t,r in d["bindings"].items()};calls={int(t):a for t,a in d["calls"].items()}
    for t,ws in bodies.items():body(t,ws)
    for t,r in bindings.items():body(t,r["words"]);mem(bias+r["slot_va"],struct.pack("<Q",bias+(r["target_va"] or FREE)))
    mem(bias+FREE,b"\xc0\x03\x5f\xd6");mem(STOP,b"\xc0\x03\x5f\xd6")
    regions={OBJ-16:bytes([0xa5])*16+obj+bytes([0x5a])*16,MAP-16:bytes([0xa5])*16+table+bytes([0x5a])*16}
    for p in pointers+[ALLOC]:regions[p-16]=bytes([0xa5])*16+bytes((seed+j)&255 for j in range(64))+bytes([0x5a])*16
    for at,b in regions.items():mem(at,b)
    stack=bytes([0x91])*0x8000;mem(STACK,stack)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR];vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,m<<28);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    rd=set();wr=set();wantstack=bytearray(stack);expected=[];planned=[]
    def save(sp,off,val):
        wr.update(span(sp+off,8));struct.pack_into("<Q",wantstack,sp+off-STACK,val)
    def read(at,size):rd.update(span(at,size))
    def tr(t,lo,hi):expected.extend(range(t+lo,t+hi+4,4))
    def branch(pc,target):
        at=calls[pc];r=bindings[at];assert (r["target_va"] or FREE)==target
        tr(at,0,12);read(bias+r["slot_va"],8)
    def free(pc,p,lr,sp):
        branch(pc,DELETE);tr(DELETE,0,0);branch(DELETE,FREE);tr(FREE,0,0);planned.append([p,lr,sp])
    if not mode:
        saved=[(-48,21),(-32,20),(-24,19),(-16,29),(-8,30)]
        for o,j in saved:save(SP,o,args[j]);read(SP+o,8)
        read(OBJ,8);tr(v,0,24)
        if live:
            read(OBJ+0x28,8);read(OBJ+0x48,8);read(MAP+8*first,8*n);tr(v,28,48)
            for k,p in enumerate(releases[:-1]):
                tr(v,52,56);free(v+56,p,bias+v+60,SP-48);tr(v,60,64)
            tr(v,68,84);free(v+84,MAP,STOP,SP)
        else:tr(v,88,100)
    else:
        def frame(sp,fp,lr):
            save(sp,-48,fp);save(sp,-40,lr);save(sp,-24,count);save(sp,-16,args[1]);save(sp,-8,OBJ)
            read(sp-48,16)
        frame(SP,args[29],STOP);read(SP-16,8);tr(v,0,28)
        if live:
            trait,child=TRAITS[v]
            read(SP-24,24);tr(v,32,44);branch(v+44,trait)
            frame(SP-48,SP-48,bias+v+48);read(SP-72,24);tr(trait,0,32);branch(trait+32,child)
            frame(SP-96,SP-96,bias+trait+36);read(SP-112,8);tr(child,0,24);free(child+24,ALLOC,bias+child+28,SP-144)
            tr(child,28,32);tr(trait,36,40)
        tr(v,48,52)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected write",hex(at),size))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected read",hex(at),size))
            reads.update(s)
    def step(uc,at,size,_):
        pc=at-bias
        if size!=4 or len(trace)>=len(expected) or pc!=expected[len(trace)]:return fail(("trace",hex(pc),hex(expected[len(trace)]) if len(trace)<len(expected) else None))
        trace.append(pc)
        if pc!=FREE:return
        k=len(events);event=[u.reg_read(regs[0]),u.reg_read(regs[30]),u.reg_read(ac.UC_ARM64_REG_SP)]
        if k>=len(planned) or event!=planned[k] or event[0] in [e[0] for e in events]:return fail(("release",event,planned))
        for j in range(19):u.reg_write(regs[j],0x6a00000000000000+seed*256+k*32+j)
        u.reg_write(ac.UC_ARM64_REG_NZCV,((m+7+k)%16)<<28);events.append(event)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=1024)
    assert not bad and trace==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(hex(v),seed,bad,trace[-10:])
    assert reads==rd and writes==wr and events==planned,(hex(v),seed,sorted(rd-reads),sorted(wr-writes))
    actual=[u.reg_read(reg) for reg in regs];assert actual[19:]==args[19:] and [u.reg_read(reg) for reg in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert bytes(u.mem_read(STACK,len(stack)))==wantstack
    for at,b in regions.items():assert bytes(u.mem_read(at,len(b)))==b
    for r in bindings.values():assert bytes(u.mem_read(bias+r["slot_va"],8))==struct.pack("<Q",bias+(r["target_va"] or FREE))
    inputs=[v,seed,mode,n,first,count,*obj,*table]
    result=[len(reads),len(writes),len(events),*releases,*([0]*(8-len(releases))),*bytes(u.mem_read(OBJ,96)),*bytes(u.mem_read(MAP,80))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),events=events,gp_in=args,gp_out=actual,simd=[str(x) for x in q])
def generate(i,out):
    out.mkdir()
    try:
        current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes()
        descs=derive(data,current,defined,base,rank);rejected=[];cases=[]
        with (out/"std_container_release_fixtures.txt").open("w") as f:
            f.write("gt403-std-container-release-v1\n")
            for v,d in sorted(descs.items()):
                for seed in range(32):
                    c=replay(d,seed);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=RANK,models=sorted(descs),descriptors=descs,cases=cases,rejected=rejected,domain=__doc__)
        (out/"std_container_release_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(descs)} roots / {len(cases)} native cases; rejected {rejected}")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
