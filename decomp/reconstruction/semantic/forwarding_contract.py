#!/usr/bin/env python3
"""Independent bounded indirect forwarding contracts from exact ELF words.

A tail callback is an explicit synthetic boundary, never an inferred native
target. Admit only forward, read-only chains rooted in incoming register
values and at most one 64-bit null guard. No stack, calls, guessed vtable,
unresolved actual relocation, or native callee behavior is modeled.
"""
import argparse,collections,csv,hashlib,json,pathlib,struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as pm
lift=pm.lift
CATALOG=16452089847
PREFIX="ForwardingContractModel::"
CASES=8
MASK=(1<<64)-1
RET=("return",0,0,0,64)
# Expression: base register (or -1 for literal), qword pointer offsets,
# final additive adjustment. A contract contains paths, not native ops.
def initial(i):return (i,(),0)
def literal(v):return (-1,(),v&MASK)
def add(p,v):return (p[0],p[1],(p[2]+v)&MASK if p[0]==-1 else p[2]+v)
def deref(p,off):
    if p[0]<0 or p[0]>8 or len(p[1])>=5:return None
    d=p[2]+off
    if not 0<=d<=16384 or d%8:return None
    return (p[0],p[1]+(d,),0)
def classify(words):
    if not 2<=len(words)<=24:return None
    ops=[]
    for w in words:
        if w&0xfffffc1f==0xd61f0000:
            reg=(w>>5)&31
            if reg>=29:return None
            ops.append(("indirect_tail",reg))
        else:
            o=lift.decode(w)
            if o is None:return None
            ops.append(tuple(o))
    if sum(o[0]=="indirect_tail" for o in ops)!=1:return None
    if sum(o[0]=="comparebranch" for o in ops)>1:return None
    visited=set()
    def walk(i,regs,reads,path,guard=None,nonzero=None):
        while 0<=i<len(ops):
            if i in path:return None
            path=path+(i,);visited.add(i);o=ops[i]
            if o==RET:
                return dict(target=None,outputs=list(regs),reads=sorted(reads),path=list(path),guard=guard,nonzero=nonzero)
            if o[0]=="indirect_tail":
                target=regs[o[1]]
                if target[0]<0 or not target[1] or target[2]!=0:return None
                return dict(target=target,outputs=list(regs),reads=sorted(reads),path=list(path),guard=guard,nonzero=nonzero)
            if o[0]=="comparebranch":
                if guard is not None or len(o)!=6 or o[4]!=64 or o[1]>=29 or not 1<o[3]<len(ops)-i:return None
                g=regs[o[1]]
                if g[0]<0 or g[0]>8 or g[2]!=0:return None
                left=walk(i+1,regs.copy(),set(reads),path,g,not o[5])
                right=walk(i+o[3],regs.copy(),set(reads),path,g,bool(o[5]))
                if left is None or right is None or isinstance(left,list) or isinstance(right,list):return None
                return sorted([left,right],key=lambda p:p["nonzero"])
            if len(o)!=5:return None
            kind,d,n,imm,width=o
            if d>=29:return None
            if kind=="load" and width==64 and n<29:
                p=deref(regs[n],imm)
                if p is None:return None
                reads.add(p);regs[d]=p
            elif kind in ("add","sub") and width==64 and n<29 and 0<=imm<=16384:
                regs[d]=add(regs[n],imm if kind=="add" else -imm)
            elif kind=="move" and width==64 and n<=31:
                if n==29 or n==30:return None
                regs[d]=literal(0) if n==31 else regs[n]
            elif kind=="const" and width in (32,64):
                regs[d]=literal(imm&((1<<width)-1))
            else:return None
            i+=1
        return None
    result=walk(0,[initial(i) for i in range(29)],set(),())
    if result is None or visited!=set(range(len(ops))):return None
    paths=result if isinstance(result,list) else [result]
    if len(paths)==2:
        if paths[0]["target"] is not None or paths[1]["target"] is None:
            return None # only ordinary null-guarded forwarding, not arbitrary selector logic
        if paths[0]["guard"]!=paths[1]["guard"]:return None
    elif paths[0]["target"] is None:return None
    for p in paths:
        # All actual load paths must be represented by outputs/target/guard.
        # This avoids silently dropping read-only but observable accesses.
        used=set()
        for expr in p["outputs"]+[p["target"],p["guard"]]:
            if expr is None:continue
            base,offsets,_=expr
            used.update((base,offsets[:i],0) for i in range(1,len(offsets)+1))
        if used!=set(p["reads"]):return None
        if p["guard"] is not None and not p["nonzero"]:
            b,seq,_=p["guard"]
            if any(x[0]==b and x[1][:len(seq)]==seq and len(x[1])>len(seq) for x in p["reads"]):return None
    return dict(family="nullable_tail_forward" if len(paths)==2 else "tail_forward",paths=paths)

def seed_fixture(spec,seed):
    path=spec["paths"][seed&1] if len(spec["paths"])==2 else spec["paths"][0]
    bias=((seed//2)&1)<<32
    args=[0x200000+bias+i*0x10000 for i in range(9)]+[pm.WORDS[(seed+i)%8] for i in range(9,29)]
    callback=0x30000+(seed//4)*0x1000
    response=pm.WORDS[(seed+3)%8]
    paths=set((b,s) for b,s,d in path["reads"])
    pointers={(b,s[:-1]) for b,s in paths}
    zero=(path["guard"][0],path["guard"][1]) if path["guard"] is not None and not path["nonzero"] else None
    target=(path["target"][0],path["target"][1]) if path["target"] is not None else None
    assert zero not in pointers and target not in pointers
    nodes={(i,()):args[i] for i in range(9)}
    if zero is not None and not zero[1]:args[zero[0]]=0;nodes[zero]=0
    mem={}
    for k in sorted(paths,key=lambda x:(len(x[1]),x)):
        b,s=k;owner=nodes[(b,s[:-1])]
        assert owner and owner+s[-1] not in mem
        if k==zero:val=0
        elif k==target:val=callback
        elif k in pointers:val=0x400000+bias+len(mem)*0x10000
        else:val=pm.WORDS[(seed+len(mem))%8]
        nodes[k]=val;mem[owner+s[-1]]=val
    # A nonzero guard that is a terminal scalar must really be nonzero.
    if path["guard"] is not None and path["nonzero"]:
        g=(path["guard"][0],path["guard"][1])
        if nodes[g]==0:
            assert g[1] and g not in pointers and g!=target
            nodes[g]=1;mem[nodes[(g[0],g[1][:-1])]+g[1][-1]]=1
    return path,args,mem,callback,response

def fixture(va,words,spec,seed):
    path,args,mem,callback,response=seed_fixture(spec,seed)
    root=0x10000;stop=0x18000;sp=0x70800
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={root,stop,callback}
    for at in mem:pages.update((at&-4096,(at+7)&-4096))
    for page in pages:u.mem_map(page,4096)
    u.mem_write(root,b"".join(w.to_bytes(4,"little") for w in words))
    u.mem_write(callback,b"\xc0\x03\x5f\xd6")
    for at,v in mem.items():u.mem_write(at,v.to_bytes(8,"little"))
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]
    for reg,val in zip(regs,args):u.reg_write(reg,val)
    u.reg_write(ac.UC_ARM64_REG_X29,0x12345678)
    u.reg_write(ac.UC_ARM64_REG_X30,stop)
    u.reg_write(ac.UC_ARM64_REG_SP,sp)
    flags=(seed&1)*0xf0000000
    u.reg_write(ac.UC_ARM64_REG_NZCV,flags)
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    values=[(pm.WORDS[(seed+i)%8]<<64)|pm.WORDS[(seed+i+1)%8] for i in range(32)]
    for reg,val in zip(vectors,values):u.reg_write(reg,val)
    allowed={at+j for at in mem for j in range(8)}
    reads=set();trace=[];bad=[];snapshots=[]
    def access(uc,k,at,size,value,_):
        span=set(range(at,at+size))
        if k==UC_MEM_WRITE or not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        reads.update(span)
    def step(uc,at,size,_):
        if at==callback:
            if snapshots or size!=4:bad.append(("callback",at));uc.emu_stop();return
            snapshots.append([u.reg_read(r) for r in regs])
            u.reg_write(ac.UC_ARM64_REG_X0,response)
        elif root<=at<root+4*len(words) and size==4:
            trace.append((at-root)//4)
        else:bad.append(("code",at,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(root,stop,count=64)
    assert not bad and reads==allowed and trace==path["path"],(hex(va),seed,bad,trace,reads^allowed)
    assert len(snapshots)==int(path["target"] is not None)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp and u.reg_read(ac.UC_ARM64_REG_X30)==stop
    assert u.reg_read(ac.UC_ARM64_REG_X29)==0x12345678 and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags
    assert u.reg_read(ac.UC_ARM64_REG_FPSR)==0 and all(u.reg_read(r)==v for r,v in zip(vectors,values))
    actual=[u.reg_read(r) for r in regs]
    before=snapshots[0] if snapshots else actual
    if snapshots:assert actual==[response]+before[1:]
    assert all(int.from_bytes(u.mem_read(at,8),"little")==v for at,v in mem.items())
    return dict(seed=seed,args=args,memory=sorted(mem.items()),callback=callback,response=response,
        dispatched=bool(snapshots),target=callback if snapshots else 0,outputs=before,result=actual[0],trace=trace)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17245
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"forwarding-fixtures.txt").open("w") as f:
        f.write("gt403-forwarding-v1\n")
        def line(values):f.write(" ".join(f"{v&MASK:x}" for v in values)+"\n")
        def expr(p):return [MASK,0,0] if p is None else [p[0],len(p[1]),p[2],*p[1]]
        for i,va in enumerate(starts):
            n=native.get(va)
            if not n or n["defined_symbol"]!="1" or n["machine_lift"] or n["semantic_model"]:continue
            sizes={s for s,_ in symbols[va]}
            if len(sizes)!=1:continue
            size=next(iter(sizes))
            if not (8<=size<=96 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
            if i+1<len(starts) and starts[i+1]<va+size:continue
            off=text[4]+va-text[3];raw=data[off:off+size];words=[w for w, in struct.iter_unpack("<I",raw)]
            if not any(w&0xfffffc1f==0xd61f0000 for w in words):continue
            spec=classify(words)
            if spec is None:continue
            try:cases=[fixture(va,words,spec,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,name=n["name"],reason=type(error).__name__,diagnostic=str(error)));continue
            # Serialize the high-level contract once per root, then the
            # independent native case records. No ARM instruction interpreter
            # is present in the C++ model.
            line([va,len(spec["paths"])])
            for p in spec["paths"]:
                line([int(p["target"] is not None),int(bool(p["nonzero"]))])
                line(expr(p["guard"]));line(expr(p["target"]))
                for e in p["outputs"]:line(expr(e))
            for c in cases:
                line([c["seed"],c["callback"],c["response"],int(c["dispatched"]),c["target"],c["result"],len(c["memory"])])
                line(c["args"])
                for at,val in c["memory"]:line([at,val])
                line(c["outputs"])
            accepted.append(dict(va=va,name=n["name"],model=PREFIX+spec["family"],size=size,body_sha256=hashlib.sha256(raw).hexdigest(),
                words=[f"{w:08x}" for w in words],spec=spec,native_cases=CASES,case_trace=[c["trace"] for c in cases]))
            total+=len(cases)
        line([0,0])
    assert accepted and total==len(accepted)*CASES
    (a.out/"forwarding-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,
        models=accepted,native_cases=total,rejected=rejected,dependency_domain="explicit synthetic tail callback; no downstream native target claimed"),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
