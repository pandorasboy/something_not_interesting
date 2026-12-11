#!/usr/bin/env python3
"""Reconstruct exact named direct-tail forwarding boundaries.

Defined text entries and instruction-derived JUMP_SLOT stubs are validated
against the original ELF. The callee itself is deliberately replaced only
inside the isolated fixture by a synthetic return boundary. The model is
conditional delegation, not a machine lift or a recovered callee.
"""
import argparse,collections,csv,hashlib,json,pathlib,struct,sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import forwarding_contract as fw
import primitive_models as pm
lift=pm.lift
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"elf_data"))
from elf_image import Image
CATALOG=16452089847
CASES=8
PREFIX="DirectForwardingModel::"
MASK=(1<<64)-1
STOP=0x18000

def exact_stubs(image,symbols):
    result={}
    for sec,name in zip(image.sections,image.names):
        if name not in (".plt",".plt.sec"):continue
        for offset in range(0,sec[5]-15,4):
            va=sec[3]+offset
            words=struct.unpack_from("<IIII",image.data,sec[4]+offset)
            if words[3]!=0xd61f0220:continue
            a,b,c=(lift.decode(w) for w in words[:3])
            if not (a and b and c and a[:3]==("pcaddr",16,0) and a[4:]==(64,True)
                    and b[:3]==("load",17,16) and b[4:]==(64,) and c==("add",16,16,b[3],64)):continue
            slot=(va&~4095)+a[3]+b[3]
            rels=image.reloc_by_offset.get(slot,[])
            if len(rels)!=1 or slot%8 or image.file_bytes(slot,8) is None:continue
            r=rels[0]
            if r.kind!=1026 or r.addend or not r.symbol:continue
            s=image.symbols[r.symbol]
            if s["info"]&15!=2 or not s["name"]:continue
            if s["section"]==0 and s["va"]==0:
                mode="import_plt";target=0
            elif s["section"]==image.names.index(".text") and s["va"] in symbols and s["size"] in {n for n,_ in symbols[s["va"]]}:
                mode="defined_plt";target=s["va"]
            else:continue
            result[va]=dict(kind=mode,branch_va=va,target_va=target,slot_va=slot,symbol=s["name"],symbol_index=r.symbol,
                relocation_type=r.kind,encoding=r.encoding,addend=r.addend,words=[f"{w:08x}" for w in words])
    return result

def binding(va,words,symbols,stubs):
    if not words or words[-1]&0xfc000000!=0x14000000:return None
    site=va+4*(len(words)-1)
    at=site+4*lift.sign_value(words[-1]&0x3ffffff,26)
    if va<=at<va+4*len(words):return None
    if at in stubs:
        r=stubs[at]
        if va<=r["target_va"]<va+4*len(words):return None
        return r
    if at in symbols and len({n for n,_ in symbols[at]})==1 and all(n>0 for n,_ in symbols[at]):
        return dict(kind="defined_text",branch_va=at,target_va=at,slot_va=0,aliases=sorted({name for _,name in symbols[at]}))
    return None

def classify(words):
    if not 1<=len(words)<=24 or words[-1]&0xfc000000!=0x14000000:return None
    regs=[fw.initial(i) for i in range(29)];reads=set()
    for w in words[:-1]:
        o=lift.decode(w)
        if o is None or len(o)!=5:return None
        kind,d,n,imm,width=o
        if kind=="nop":continue
        if d>=29:return None
        if kind=="load" and width==64 and n<29:
            p=fw.deref(regs[n],imm)
            if p is None:return None
            reads.add(p);regs[d]=p
        elif kind in ("add","sub") and width==64 and n<29 and 0<=imm<=16384:
            regs[d]=fw.add(regs[n],imm if kind=="add" else -imm)
        elif kind=="move" and width==64 and (n<29 or n==31):
            regs[d]=fw.literal(0) if n==31 else regs[n]
        elif kind=="const" and width in (32,64):
            regs[d]=fw.literal(imm&((1<<width)-1))
        else:return None
    used={(b,s[:i],0) for b,s,_ in regs for i in range(1,len(s)+1)}
    if used!=reads:return None
    return dict(outputs=regs,reads=sorted(reads),family="direct_tail_delegate")

def seeds(spec,seed):
    # The same explicit address-path fixture builder, with no indirect
    # target path: the callee identity comes exclusively from ELF binding.
    p=dict(outputs=spec["outputs"],reads=spec["reads"],target=None,guard=None,nonzero=None)
    _,args,mem,_,response=fw.seed_fixture(dict(paths=[p]),seed)
    return args,mem,response

def fixture(va,words,spec,record,seed):
    args,mem,response=seeds(spec,seed)
    bias=0x40000000+((seed&1)<<32)
    root=bias+va;branch=bias+record["branch_va"]
    callback=(0x30000+(seed//2)*0x1000) if record["kind"]=="import_plt" else bias+record["target_va"]
    sp=0x70800;u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,raw):
        for p in range(at&-4096,(at+len(raw)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,raw)
    put(root,b"".join(w.to_bytes(4,"little") for w in words))
    expected_trace=[root+4*i for i in range(len(words))]
    if record["kind"]!="defined_text":
        stub=b"".join(int(w,16).to_bytes(4,"little") for w in record["words"])
        assert not root<=branch<root+len(words)*4
        put(branch,stub);expected_trace.extend(branch+4*i for i in range(4))
        slot=bias+record["slot_va"]
        assert slot not in mem
        mem[slot]=callback
    else:slot=0
    assert callback not in expected_trace
    put(callback,b"\xc0\x03\x5f\xd6")
    for at,v in mem.items():put(at,v.to_bytes(8,"little"))
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]
    for reg,v in zip(regs,args):u.reg_write(reg,v)
    for reg,v in ((ac.UC_ARM64_REG_X29,0x12345678),(ac.UC_ARM64_REG_X30,STOP),(ac.UC_ARM64_REG_SP,sp),(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)):
        u.reg_write(reg,v)
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    vv=[(pm.WORDS[(seed+i)%8]<<64)|pm.WORDS[(seed+i+1)%8] for i in range(32)]
    for reg,v in zip(vectors,vv):u.reg_write(reg,v)
    allowed={at+j for at in mem for j in range(8)}
    reads=set();trace=[];bad=[];snapshots=[]
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size))
        if k==UC_MEM_WRITE or not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        reads.update(span)
    def step(uc,at,size,_):
        if size!=4:bad.append(("width",at));uc.emu_stop();return
        if at==callback:
            if snapshots:bad.append(("callback_twice",at));uc.emu_stop();return
            snapshots.append([u.reg_read(r) for r in regs]);u.reg_write(regs[0],response)
        elif at in expected_trace:trace.append(at)
        else:bad.append(("code",at));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(root,STOP,count=64)
    assert not bad and trace==expected_trace and reads==allowed and len(snapshots)==1,(hex(va),seed,bad,reads^allowed)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert u.reg_read(ac.UC_ARM64_REG_X29)==0x12345678 and u.reg_read(ac.UC_ARM64_REG_X30)==STOP
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed&1)*0xf0000000 and u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert all(u.reg_read(r)==v for r,v in zip(vectors,vv))
    assert [u.reg_read(r) for r in regs]==[response]+snapshots[0][1:]
    assert all(int.from_bytes(u.mem_read(at,8),"little")==v for at,v in mem.items())
    if slot:assert snapshots[0][16:18]==[slot,callback];del mem[slot]
    return dict(seed=seed,bias=bias,args=args,memory=sorted(mem.items()),callback=callback,response=response,outputs=snapshots[0],result=u.reg_read(regs[0]))

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17245
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"direct-forwarding-fixtures.txt").open("w") as f:
        f.write("gt403-direct-forwarding-v1\n")
        def line(values):f.write(" ".join(f"{v&MASK:x}" for v in values)+"\n")
        for i,va in enumerate(starts):
            n=native.get(va)
            if not n or n["defined_symbol"]!="1" or n["machine_lift"] or n["semantic_model"]:continue
            sizes={s for s,_ in symbols[va]}
            if len(sizes)!=1:continue
            size=next(iter(sizes))
            if not (4<=size<=96 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
            if i+1<len(starts) and starts[i+1]<va+size:continue
            off=text[4]+va-text[3];raw=data[off:off+size];words=[w for w, in struct.iter_unpack("<I",raw)]
            spec=classify(words)
            if spec is None:continue
            record=binding(va,words,symbols,stubs)
            if record is None:continue
            try:cases=[fixture(va,words,spec,record,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,name=n["name"],reason=type(error).__name__,diagnostic=str(error)));continue
            mode={"defined_text":0,"defined_plt":1,"import_plt":2}[record["kind"]]
            line([va,mode,record["target_va"],record["slot_va"]])
            for b,s,d in spec["outputs"]:line([b,len(s),d,*s])
            for c in cases:
                line([c["seed"],c["bias"],c["callback"],c["response"],c["result"],len(c["memory"])])
                line(c["args"])
                for at,val in c["memory"]:line([at,val])
                line(c["outputs"])
            accepted.append(dict(va=va,name=n["name"],model=PREFIX+record["kind"],size=size,
                body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],spec=spec,binding=record,native_cases=CASES))
            total+=len(cases)
        line([0,0,0,0])
    assert accepted and total==len(accepted)*CASES
    (a.out/"direct-forwarding-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,
        models=accepted,native_cases=total,rejected=rejected,exact_stubs=len(stubs),dependency_domain="exact named branch boundary with synthetic callee response; no callee or runtime binding modeled"),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
