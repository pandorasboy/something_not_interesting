#!/usr/bin/env python3
"""Exact ordered two-to-four-call stack-framed delegation contracts.

The native callee is an explicit synthetic boundary. No downstream behavior
or object ABI is claimed. Symbolic expressions prove the private frame and
the argument/result flow; the independent C++ model evaluates only those
expressions, not the native instruction stream.
"""
import argparse,collections,csv,hashlib,json,pathlib,struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import forwarding_contract as fw
import direct_forwarding as df
import primitive_models as pm
from elf_image import Image
lift=pm.lift
CATALOG=16494002533
CASES=8
MASK=fw.MASK
STOP=0x18000
SP=0x70800
# Expr bases: 0..30 incoming registers, 32..50 callback-clobbered
# caller-saved values, -1 literal, -2 incoming stack pointer.
def classify(words):
    if not 4<=len(words)<=64 or lift.decode(words[-1])!=fw.RET:return None
    callsites=[i for i,w in enumerate(words) if w&0xfc000000==0x94000000]
    if not 2<=len(callsites)<=4:return None
    regs=[fw.initial(i) for i in range(31)]
    sp=0;stack={};reads=set();stack_reads=set();stack_writes={};boundaries=[];boundary_sp=[]
    min_sp=0
    def value(n):
        if n==31:return fw.literal(0)
        if n==32:return (-2,(),sp)
        return regs[n]
    def write_reg(n,p):
        nonlocal sp,min_sp
        if n==31:return True
        if n==32:
            if p[:2]!=(-2,()) or not -256<=p[2]<=0 or p[2]%16:return False
            sp=p[2];min_sp=min(min_sp,sp);return True
        regs[n]=p;return True
    def memory(kind,reg,base,off):
        p=fw.add(base,off)
        if p[0]==-2 and not p[1]:
            at=p[2]
            if not sp<=at<=-8 or at%8:return False
            if kind=="store":
                stack[at]=value(reg);stack_writes[at]=value(reg)
            else:
                if at not in stack:return False
                stack_reads.add(at)
                if not write_reg(reg,stack[at]):return False
        elif kind=="load":
            q=fw.deref(base,off)
            if q is None:return False
            reads.add(q)
            if not write_reg(reg,q):return False
        else:return False # never write caller/object storage
        return True
    for i,w in enumerate(words[:-1]):
        if i in callsites:
            if sp>=0:return None
            before=regs.copy();before[30]=(-3,(),4*(i+1))
            # A boundary may not receive a private stack pointer as an
            # ordinary argument. X29 is the observed frame pointer.
            if any(p[0]==-2 for p in before[:9]):return None
            index=len(boundaries)
            boundaries.append(before);boundary_sp.append(sp)
            regs[:19]=[fw.initial(32+19*index+j) for j in range(19)]
            regs[30]=before[30]
            continue
        o=lift.decode(w)
        if o is None:return None
        kind,d,n,imm,width,*extra=o
        if kind=="nop":continue
        if kind in ("add","sub") and width==64 and not extra:
            if not write_reg(d,fw.add(value(n),imm if kind=="add" else -imm)):return None
        elif kind=="move" and width==64 and not extra:
            if not write_reg(d,value(n)):return None
        elif kind=="const" and width in (32,64) and not extra:
            if not write_reg(d,fw.literal(imm&((1<<width)-1))):return None
        elif kind in ("load","store","loadpair","storepair","writeback","pairwriteback") and width==64:
            base=value(n);pair=kind in ("loadpair","storepair","pairwriteback")
            wb=kind in ("writeback","pairwriteback")
            if wb:
                if n!=32:return None
                if pair:rt2,mode,pre=extra
                else:mode,pre=extra;rt2=None
                k="store" if mode.startswith("store") else "load"
                if pre:
                    if not write_reg(32,fw.add(base,imm)):return None
                    base=value(32);off=0
                else:off=0
            else:
                k="store" if kind.startswith("store") else "load";off=imm
                rt2=extra[0] if pair else None
            if not memory(k,d,base,off):return None
            if rt2 is not None and not memory(k,rt2,base,off+8):return None
            if wb and not pre and not write_reg(32,fw.add(base,imm)):return None
        else:return None
    if len(boundaries)!=len(callsites) or sp!=0 or regs[19:]!=[fw.initial(i) for i in range(19,31)]:return None
    if not stack_writes or not stack_reads<=stack_writes.keys():return None
    # Every non-stack read must contribute to an observed pre-call or
    # final register expression or to the exact private frame writes.
    used=set()
    for p in [p for boundary in boundaries for p in boundary]+regs+list(stack_writes.values()):
        b,s,_=p
        used.update((b,s[:i],0) for i in range(1,len(s)+1))
    if used!=reads:return None
    return dict(sites=callsites,frame=-min_sp,boundaries=boundaries,boundary_sp=boundary_sp,after=regs,reads=sorted(reads),stack_reads=sorted(stack_reads),stack_writes=sorted(stack_writes.items()))

def bindings(va,words,spec,symbols,stubs):
    result=[]
    for site in spec["sites"]:
        w=words[site]
        r=df.binding(va,words[:site]+[(w&0x03ffffff)|0x14000000],symbols,stubs)
        if r is None or va<=r["branch_va"]<va+len(words)*4 or va<=r["target_va"]<va+len(words)*4:return None
        result.append(r)
    return result

def seeds(spec,seed):
    p=dict(outputs=[],reads=spec["reads"],target=None,guard=None,nonzero=None)
    _,args,mem,_,_=fw.seed_fixture(dict(paths=[p]),seed)
    args += [0x12345678,STOP]
    clobber=[pm.WORDS[(seed+3+i+3*j)%8]^((i+1)<<8)^((j+1)<<24)
             for j in range(len(spec["sites"])) for i in range(19)]
    return args,mem,clobber

def evaluate(p,args,mem,clobber,root):
    b,s,d=p
    if b==-1:return d&MASK
    if b==-2:return (SP+d)&MASK
    if b==-3:return (root+d)&MASK
    v=args[b] if b<31 else clobber[b-32]
    for off in s:v=mem[v+off]
    return (v+d)&MASK

def fixture(va,words,spec,records,seed):
    args,mem,clobber=seeds(spec,seed)
    bias=0x40000000+((seed&1)<<32);root=bias+va
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,raw):
        for page in range(at&-4096,(at+len(raw)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,raw)
    put(root,b"".join(w.to_bytes(4,"little") for w in words))
    put(SP-512,bytes([0xa5])*512)
    imports={slot:0x30000+(seed//2)*0x4000+j*0x1000 for j,slot in enumerate(sorted({r["slot_va"] for r in records if r["kind"]=="import_plt"}))}
    callbacks=[imports[r["slot_va"]] if r["kind"]=="import_plt" else bias+r["target_va"] for r in records]
    slots={};expected_trace=[];site_map={site:j for j,site in enumerate(spec["sites"])}
    code={root+4*i for i in range(len(words))}
    stub_words={}
    for i in range(len(words)):
        expected_trace.append(root+4*i)
        if i not in site_map:continue
        j=site_map[i];r=records[j];callback=callbacks[j]
        if r["kind"]=="defined_text":continue
        branch=bias+r["branch_va"];stub=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])
        for k in range(4):
            at=branch+4*k
            assert at not in code
            assert at not in stub_words or stub_words[at]==stub[k*4:k*4+4]
            stub_words[at]=stub[k*4:k*4+4]
            expected_trace.append(at)
        slot=bias+r["slot_va"];assert slot not in mem and (slot not in slots or slots[slot]==callback)
        slots[slot]=callback
    assert not set(callbacks)&set(expected_trace)
    for at,raw in stub_words.items():put(at,raw)
    for at,v in slots.items():put(at,v.to_bytes(8,"little"))
    for callback in set(callbacks):put(callback,b"\xc0\x03\x5f\xd6")
    for at,v in mem.items():put(at,v.to_bytes(8,"little"))
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    for reg,v in zip(regs,args):u.reg_write(reg,v)
    flags=(seed&1)*0xf0000000
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags)
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    vv=[(pm.WORDS[(seed+i)%8]<<64)|pm.WORDS[(seed+i+1)%8] for i in range(32)]
    for reg,v in zip(vectors,vv):u.reg_write(reg,v)
    allowed_read={at+j for at in mem.keys()|slots.keys() for j in range(8)}|{SP+off+j for off in spec["stack_reads"] for j in range(8)}
    allowed_write={SP+off+j for off,_ in spec["stack_writes"] for j in range(8)}
    reads=set();writes=set();trace=[];bad=[];snapshots=[]
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size));allowed=allowed_write if k==UC_MEM_WRITE else allowed_read
        if not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if size!=4:bad.append(("width",at));uc.emu_stop();return
        if at in callbacks:
            j=len(snapshots)
            if j>=len(callbacks) or at!=callbacks[j] or u.reg_read(regs[30])!=root+4*(spec["sites"][j]+1):
                bad.append(("callback_order",at,j));uc.emu_stop();return
            snapshots.append([u.reg_read(reg) for reg in regs])
            assert u.reg_read(ac.UC_ARM64_REG_SP)==SP+spec["boundary_sp"][j]
            for reg,v in zip(regs,clobber[j*19:(j+1)*19]):u.reg_write(reg,v)
        elif at in expected_trace:trace.append(at)
        else:bad.append(("code",at));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(root,STOP,count=100)
    assert not bad and trace==expected_trace and reads==allowed_read and writes==allowed_write and len(snapshots)==len(callbacks),(hex(va),seed,bad,reads^allowed_read,writes^allowed_write)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==flags and u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert all(u.reg_read(reg)==v for reg,v in zip(vectors,vv))
    actual=[u.reg_read(reg) for reg in regs]
    stack=[]
    for off,p in spec["stack_writes"]:
        observed=int.from_bytes(u.mem_read(SP+off,8),"little")
        assert observed==evaluate(p,args,mem,clobber,root)
        stack.append(observed)
    for at,v in {**mem,**slots}.items():assert int.from_bytes(u.mem_read(at,8),"little")==v
    return dict(args=args,mem=sorted(mem.items()),clobber=clobber,bias=bias,callbacks=callbacks,boundaries=snapshots,after=actual,stack=stack)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==18585
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"ordered-delegation-fixtures.txt").open("w") as f:
        f.write("gt403-ordered-delegation-v1\n")
        def line(values):f.write(" ".join(f"{v&MASK:x}" for v in values)+"\n")
        for i,va in enumerate(starts):
            n=native.get(va)
            if not n or n["defined_symbol"]!="1" or n["machine_lift"] or n["semantic_model"]:continue
            sizes={s for s,_ in symbols[va]}
            if len(sizes)!=1:continue
            size=next(iter(sizes))
            if not(16<=size<=256 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
            if i+1<len(starts) and starts[i+1]<va+size:continue
            off=text[4]+va-text[3];raw=data[off:off+size];words=[w for w, in struct.iter_unpack("<I",raw)]
            spec=classify(words)
            if spec is None:continue
            records=bindings(va,words,spec,symbols,stubs)
            if records is None:continue
            try:cases=[fixture(va,words,spec,records,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,name=n["name"],reason=type(error).__name__,diagnostic=str(error)));continue
            line([va,len(records),len(spec["stack_writes"])])
            for j,r in enumerate(records):
                mode={"defined_text":0,"defined_plt":1,"import_plt":2}[r["kind"]]
                line([mode,r["target_va"],r["slot_va"]])
                for b,s,d in spec["boundaries"][j]:line([b,len(s),d,*s])
            for b,s,d in spec["after"]:line([b,len(s),d,*s])
            for off,(b,s,d) in spec["stack_writes"]:line([off,b,len(s),d,*s])
            for seed,c in enumerate(cases):
                line([seed,c["bias"],len(c["mem"])])
                line(c["args"]);line(c["clobber"]);line(c["callbacks"])
                for at,v in c["mem"]:line([at,v])
                for snapshot in c["boundaries"]:line(snapshot)
                line(c["after"]);line(c["stack"])
            accepted.append(dict(va=va,name=n["name"],model="OrderedDelegationModel::calls_"+str(len(records)),size=size,body_sha256=hashlib.sha256(raw).hexdigest(),
                words=[f"{w:08x}" for w in words],spec=spec,bindings=records,native_cases=CASES))
            total+=len(cases)
        line([0,0,0])
    assert accepted and total==len(accepted)*CASES
    (a.out/"ordered-delegation-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,models=accepted,native_cases=total,rejected=rejected,
        dependency_domain="ordered exact named calls, distinct synthetic caller-saved clobbers, private frame restoration; no native callee behavior"),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
