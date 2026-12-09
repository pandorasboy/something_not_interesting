#!/usr/bin/env python3
"""Independent targeted native replay with exact original immutable bytes.

No unverified image accesses. All reviewed code and constant bytes are
cross-checked against the original hash-verified ELF, prior machine model,
and independently compiled actual-data artifact. Additional named semantic
contracts compare raw return channel, ordinary data read/write sets and
complete fixture output, at two load biases. No object ABI is asserted.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf"),str(ROOT/"elf_data")]
import lift,fp_lift as fp,lift_calls as calls
from elf_image import Image
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
MATH=[
(0x9f14c4,"CL_Angle::from_degrees(float)","from_degrees","00ad3a5ee01f7f9935f7b9286df9c23f4cc50de725a4ca02386dd47c4fc1ea55"),
(0x9f14e0,"CL_Angle::to_degrees() const","to_degrees","b8664176cc6f0e1d6ead153222023a35a7765c53e49f3814d8e51fdec7a3a772"),
(0x9f1508,"CL_Angle::set_degrees(float)","set_degrees","c25d50efb6879f386556b46d88448cce16ce0bd7ca3fb200febcbad38685aa6b"),
(0xa55588,"UnwindAngle(float)","UnwindAngle","608d2238b531796beb64d7669942455ab317cff4f780dcb4f58d633aa3ec11c5"),
(0xa55e30,"GetAngleBetweenTwoAnglesRadians(float, float)","GetAngleBetweenTwoAnglesRadians","e79636713724f24f61c25dfe42cdcd923810816b315058d6f2f358013bfbff6a"),
(0xb83758,"World::GetWorldRectOfTile(int, int)","GetWorldRectOfTile","756cf3ff435f13bbd1904a17aa46cb985bf229f77d00b62b39b138c91a00b63c"),
(0xdbc5c8,"NetBase::FinalizeMovement()","FinalizeMovement","6b4c2abd5803037e3ef031ff50c6f237607f8371edfb7256dd4e7e126fb2d8f0"),
(0xdbc908,"NetMoving::SetCollisionSize(float, float)","SetCollisionSize","1fd50ff7a03e2349cc3dc566b7f84c13f530a34adea7a2d32bd63da3c0fb9581"),
(0xe26994,"AvatarRenderData::StartPuke(unsigned char)","StartPuke","bbe92344203ad346958f6e3e3414ba7c24284cf67f991ff517069657bb37b641"),
(0x106144c,"GetWingOffset(int, float)","GetWingOffset","9ece856fd2f4a9857aabd38c38cbe7776d18c8d91f8c6318764f642a207a6753"),
]
PIXELS=[
(0x1763164,"A8","5887c7837b923bfc746acecec99aeea7de53b4ae3a8a5105c334b3d44ec1392c"),
(0x17631f0,"R8","c08df7b7665b7dbcefa56ef10a55e928bf3fe65dafb4044d123630ba418afdb1"),
(0x17632dc,"R8S","ac3fffc7962f1b454a8c805617626b224593c96a1e82a21c33c1bb3a487bcd09"),
(0x1763378,"R16","e43489a515439bbbbcc13a7306cbd737f9195c3aa45403ade6444e3cfb3c1867"),
(0x1763604,"R16S","37fc09bf9fc64f7e85aedf4869a54c8da06cd00857b7eb690830de615aa5e805"),
(0x1763724,"Rg8","ad962970c60a8c680b09848bc974a7c1a75528b5a0fcd4a58ca8b46b986bba81"),
(0x1763778,"Rg8I","7cedcf288b817336a940694107bcd353e9c24fac4acd9de2b61632de2b9596b9"),
(0x17637bc,"Rg8U","64eb04e853a0141c773d0eb75dd35710075e9d81cb95f3ea2ba9878b4369317e"),
(0x176389c,"Rg8S","a569eda2fe5f289d0bd7c066f72921c3c9b280cac8510dc65cf88b6864bd61ef"),
(0x176399c,"Rg16","558ca326a2580b8f78ecd8195df75b5fcc36353c1a383b91c2194dbdd279f47d"),
(0x17639ec,"Rg16I","0c1af07d98927826e5f5fddda782b757fa2ff480e099a02df9aa4a16719ecec7"),
(0x1763a2c,"Rg16U","086066763125552999fa250750f33c3173dc7288707cbeba7fcbc2137b1cc4f0"),
(0x1763db8,"Rg16S","55fec9855bd247fbaa67882e86894ba4c3325a4483a60f6f829bc974aa30d4ab"),
(0x1763f30,"Rgb8","8372732a35a0ebfc5e062048924ccc9c056657172d2799cfe53772d9ff1c301b"),
(0x1764078,"Rgb8S","cd75c02b863002d6f9cb2ce6b36ea1dfb790d3def1b227dca1e11cdc7a7cfe33"),
(0x17643d4,"Bgra8","613cbbc17dea990c18c7745f912789c3622cbee22a06de12031adc2882a5ee25"),
(0x176457c,"Rgba8","1e2b23174b49eea572d7f5ffe0d82dfb94535e4160fde61a51afa76fa6ce1b09"),
(0x17647e8,"Rgba8S","cf1f865042dc16552ccc95948b595a146fdd35a4f90fd9683e37f95a53b4c294"),
(0x17656b4,"Rgb10A2","68a592c2c94b82b50ec69f4047cd19a5307fe281a0c3fecb8c74446dadbbb19a"),
(0x1765a38,"R24","c1daa65fabf38d49372b6419f31c6dad2873375e18736cca635d63418955d0aa"),
(0x1765b44,"R24G8","a3ce6af20616fd5534869d38e5293442ed9b425a063297f20852e54063fa10b5"),
]
BASE=0x200000;SP=0x70000800;CASES=32
VALUES=(-720.25,-360.,-359.999,-180.,-0.125,-0.,0.,0.125,1.,3.1415927,6.2831855,179.75,359.999,360.,720.25,16777216.)
INTS=(0,1,-1,2,-2,127,128,255,256,32767,-32768,16777217,-16777217,2147483647,-2147483648,0xffffffff)
FP_RET={0x9f14c4,0x9f14e0,0xa55588,0xa55e30}
def capture(row,evidence,image,seed,pixel):
    va=row["va"];i=seed//2;status0=16 if seed&1 else 0
    bias=lift.CODE_BIAS+(0x100000000 if seed&1 else 0);code_base=bias+va
    size=10240 if va==0xe26994 else 512
    self=BASE+64;second=BASE+128;out=BASE+256
    def bits(x):return int.from_bytes(struct.pack("<f",x),"little")
    a,b=bits(VALUES[i]),bits(VALUES[(i*5+3)%16])
    initial=bytearray(b"".join(struct.pack("<f",VALUES[(i+j*7+j//3)%16]) for j in range(size//4)))
    if pixel:
        second=(BASE+128,self,self-1,self+1,self-2,self+2,self+4,self+8)[i%8]
        patterns=(0,1,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0xffff,0x1234,0x8001,0xfffe,0xaaaaaaaa,0x55555555,0xffffffff,0xc001ffff)
        word=patterns[i]
        start=second-BASE
        initial[start:start+4]=word.to_bytes(4,"little")
    elif va in (0xb83758,0x106144c):
        self=(INTS[i]&0xffffffff)|0xdeadbeef00000000
        second=(INTS[(i*7+1)%16]&0xffffffff)|0x1234567800000000
    elif va==0xe26994:second=(INTS[i]&0xffffffff)|0x1234567800000000
    initial=bytes(initial)
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    image_bytes={}
    for load in evidence["loads"]:
        target,n=load["target_va"],load["size"];raw=image.immutable(target,n)
        assert raw is not None and raw.hex()==load["bytes_hex"]
        for j,byte in enumerate(raw):image_bytes[bias+target+j]=byte
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def map_span(addr,n):
        for page in range(addr&-4096,((addr+n-1)&-4096)+4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
    map_span(BASE,size);map_span(code_base,len(code));map_span(SP,1)
    u.mem_write(BASE,initial);u.mem_write(code_base,code)
    for address,byte in sorted(image_bytes.items()):
        map_span(address,1);u.mem_write(address,bytes([byte]))
    for reg,v in ((ac.UC_ARM64_REG_X0,self),(ac.UC_ARM64_REG_X1,second),(ac.UC_ARM64_REG_X8,out),(ac.UC_ARM64_REG_X30,code_base+len(code)),(ac.UC_ARM64_REG_SP,SP),(ac.UC_ARM64_REG_FPCR,0),(ac.UC_ARM64_REG_FPSR,status0),(ac.UC_ARM64_REG_Q0,a),(ac.UC_ARM64_REG_Q1,b)):
        u.reg_write(reg,v)
    reads=set();writes=set();real=set();bad=[];trace=[];last=None
    def read(reg):return u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{reg}"))
    def status():return u.reg_read(ac.UC_ARM64_REG_FPSR)
    def access(uc,kind,addr,n,value,_):
        span=set(range(addr,addr+n))
        if span<=image_bytes.keys() and kind!=UC_MEM_WRITE:real.update(span);return
        if BASE<=addr<addr+n<=BASE+size:
            (writes if kind==UC_MEM_WRITE else reads).update(range(addr-BASE,addr-BASE+n));return
        bad.append(("unproved data access",addr,n));uc.emu_stop()
    def step(uc,addr,n,_):
        nonlocal last
        if last is not None and not fp.check_output(last,read,status()):
            bad.append("FP output domain");uc.emu_stop();return
        if n!=4 or addr!=code_base+len(trace)*4 or len(trace)>=len(row["ops"]):
            bad.append("trace");uc.emu_stop();return
        op=row["ops"][len(trace)];trace.append(addr);last=None
        if op[0].startswith("fp_"):
            if not fp.check_input(op,read,(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15,lift.condition):
                bad.append("FP input domain");uc.emu_stop();return
            last=op
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(code_base,code_base+len(code),count=len(row["words"]))
    assert not bad and len(trace)==len(row["words"]) and real==image_bytes.keys(),(va,seed,bad,real,image_bytes.keys())
    assert u.reg_read(ac.UC_ARM64_REG_PC)==code_base+len(code) and u.reg_read(ac.UC_ARM64_REG_X30)==code_base+len(code) and u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and status()&~16==0
    assert u.reg_read(ac.UC_ARM64_REG_X0)==self
    result=read(0) if va in FP_RET else 0
    assert result<1<<32
    final=bytes(u.mem_read(BASE,size))
    assert all(initial[j]==final[j] for j in range(size) if j not in writes)
    return (self,second,out,a,b,status0,status(),result,len(reads),*sorted(reads),len(writes),*sorted(writes)),initial,final
def generate(elf,artifact,data,catalog,manifest,out,group,verify):
    raw=elf.read_bytes();assert hashlib.sha256(raw).hexdigest()==lift.SHA
    image=Image(raw)
    report=json.loads((artifact/"coverage.json").read_text());summary=json.loads((catalog/"catalog-summary.json").read_text())
    dr=json.loads((data/"fp-data-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==dr["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((artifact/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((artifact/"native-oracle-functions.json").read_text())}
    evidence={r["va"]:r for r in json.loads((data/"manifest.json").read_text())}
    closure={r["va"]:r for r in json.loads((data/"closure-manifest.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["call_pipeline_machine_lifts"] and set(rows)==set(oracle)
    assert len(evidence)==len(closure)==dr["data_backed_models"]==summary["guarded_fp_immutable_data_verified_models"]
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    assert (data/"native-cpp-result.txt").read_text().strip()==f"{2*len(evidence)} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    prefix="PixelUnpackModel::" if group=="pixel" else "ImmutableMathModel::"
    reviewed=[(va,f"bx::unpack{kind}(float*, void const*)",kind,digest) for va,kind,digest in PIXELS] if group=="pixel" else MATH
    out.mkdir(parents=True,exist_ok=False);accepted=[];count=0
    with (out/"semantic-fixtures.txt").open("w") as f:
        f.write("gt403-immutable-methods-v1\n")
        for va,name,method,digest in reviewed:
            model=prefix+method
            assert oracle[va]==2 and (va not in existing or existing[va]==model)
            row=rows[va];ev=evidence[va];native=names[va]
            code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            assert row==closure[va] and row["contains_fp"] and not row["targets"]
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==len(code) and native["name"]==name
            assert image.file_bytes(va,len(code))==code and hashlib.sha256(code).hexdigest()==digest==ev["original_words_sha256"]
            decoded,reason=calls.decode_extent(va,[int(w,16) for w in row["words"]])
            assert not reason and not decoded[1] and [list(o) for o in decoded[0]]==row["ops"]
            for seed in range(CASES):
                args,initial,final=capture(row,ev,image,seed,group=="pixel")
                f.write("case "+" ".join(f"{v:x}" for v in (va,seed,*args))+" "+initial.hex()+" "+final.hex()+"\n");count+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=CASES,immutable_loads=ev["loads"]))
        f.write(f"end {count:x}\n")
    assert count==len(reviewed)*CASES
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith(prefix)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="guarded_candidate_until_compiled_semantic_replay_pass")
    (out/"summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","artifact","data","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--group",choices=("math","pixel"),required=True);p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.elf,a.artifact,a.data,a.catalog,a.manifest,a.out,a.group,a.verify_promoted)
