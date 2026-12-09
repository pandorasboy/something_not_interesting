#!/usr/bin/env python3
"""Independent native replay of reviewed finite-domain indexed FP methods."""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf")]
import lift,fp_lift as fp,lift_calls as calls
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
REVIEWED=[
(0x9f4ea0,"CL_Mat4<float>::scale_self(float, float, float)","IndexedFPModel::Mat4fScale","3aba41b6376d6b04048cc13de8560c76fefce78fe08b6b32f919a6bbb678c20d"),
(0x9f4ec0,"CL_Mat4<float>::translate_self(float, float, float)","IndexedFPModel::Mat4fTranslate","c7fa5c1a678aa4a8e6832a181661347955946cdf51dfcdb271a12ddd3db691c4"),
(0x9ff0fc,"CL_Mat4<double>::scale_self(double, double, double)","IndexedFPModel::Mat4dScale","934a13b4ca5b4139afa72bfaa8dbf938030d52db8d56d61bc22a042d6cc18637"),
(0xa0971c,"CL_Vec3<float>::operator*=(float)","IndexedFPModel::Vec3fScaleSelf","05509bfff9d42752b472adca33f007c32c714300122f890bdf4a7a0e3d224359"),
(0xa0975c,"CL_Vec3<float>::operator*(float) const","IndexedFPModel::Vec3fScaleResult","c4549c23f36ec9b2971c57de7ccc56850df971c008ce4189b7fbed764a14ef7d"),
(0xa0a048,"CL_Vec3<double>::operator*=(double)","IndexedFPModel::Vec3dScaleSelf","d71076d3f5301fc6dc1062eadc19086523b742ad1602ddf780a6a4ac28451fd1"),
(0xa0fd04,"CL_Vec4<float>::operator*=(float)","IndexedFPModel::Vec4fScaleSelf","0fbbbb61ed0d66719ab226dceeb0ca9d939bd7ace4316c81e5dabb6cf2a6a116"),
(0xa107b4,"CL_Vec4<double>::operator*=(double)","IndexedFPModel::Vec4dScaleSelf","7cd4fb4800d421edc313822863ea3fb4aac7cc76979ef874410e81db4cdfc227"),
(0xa5553c,"ScaleRect(CL_Rectf const&, float)","IndexedFPModel::ScaleRect","ee2dc5d23f738549c9711d0fba4aa606469525aa9192f6348fa22e530bda039b"),
(0xa563c0,"LerpVector(CL_Vec3<float> const&, CL_Vec3<float> const&, float)","IndexedFPModel::LerpVector","5a5f2dd7b678733b7efe6d68d563059a35fce263e6651ab4e00630134e433be0"),
(0xb2b208,"L_Particle::set_size(float)","IndexedFPModel::ParticleSetSize","8b488fe68e427b14b6f8304d7aed4ce53625abaee3021cafe7d34d2c6aae5607"),
(0xb2c404,"L_ParticleEffect::motion_process(float)","IndexedFPModel::ParticleMotion","a0c7a0c134592fdc67eb86a3460c7795830abde288e2aaaca74314ae0ede576a"),
]
BASE=0x200000;SIZE=512;SELF=BASE+64;SECOND=BASE+320;CODE=0x10000;SP=0x70000800
VALUES=(0.,-0.,.1,-.3,1.,-1.,1.125,-7.3,12345.25,-123.456,0.0001,2.5)
CASES=24
def capture(row,seed):
    va=row["va"];i=seed//2;initial_status=16 if seed&1 else 0
    width=8 if va in (0x9ff0fc,0xa0a048,0xa107b4) else 4
    fmt="<d" if width==8 else "<f"
    def bits(x):return int.from_bytes(struct.pack(fmt,x),"little")
    args=[bits(VALUES[(i*3+j*5)%len(VALUES)]) for j in range(3)]
    args[0]=bits(VALUES[i])
    initial=b"".join(struct.pack(fmt,VALUES[(i+j*7+j//3)%len(VALUES)]) for j in range(SIZE//width))
    output=(BASE+256,SELF,SELF-4,SELF+4,SECOND,SECOND+4)[i%6]
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (BASE,CODE,SP&-4096):u.mem_map(address,4096)
    u.mem_write(BASE,initial);u.mem_write(CODE,code)
    for reg,value in ((ac.UC_ARM64_REG_X0,SELF),(ac.UC_ARM64_REG_X1,SECOND),(ac.UC_ARM64_REG_X8,output),(ac.UC_ARM64_REG_SP,SP),(ac.UC_ARM64_REG_X30,CODE+len(code)),(ac.UC_ARM64_REG_FPCR,0),(ac.UC_ARM64_REG_FPSR,initial_status)):
        u.reg_write(reg,value)
    for j,value in enumerate(args):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{j}"),value)
    reads=set();writes=set();bad=[];trace=[];last=None
    def read(reg):return u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{reg}"))
    def status():return u.reg_read(ac.UC_ARM64_REG_FPSR)
    def access(uc,kind,addr,size,value,_):
        if not BASE<=addr<addr+size<=BASE+SIZE:bad.append("data access");uc.emu_stop();return
        (writes if kind==UC_MEM_WRITE else reads).update(range(addr-BASE,addr-BASE+size))
    def step(uc,addr,size,_):
        nonlocal last
        if last is not None and not fp.check_output(last,read,status()):
            bad.append("FP output domain");uc.emu_stop();return
        if size!=4 or addr!=CODE+len(trace)*4 or len(trace)>=len(row["ops"]):
            bad.append("trace");uc.emu_stop();return
        op=row["ops"][len(trace)];trace.append(addr);last=None
        if op[0].startswith("fp_"):
            if not fp.check_input(op,read,0,lift.condition):
                bad.append("FP input domain");uc.emu_stop();return
            last=op
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    assert not bad and len(trace)==len(row["words"]) and u.reg_read(ac.UC_ARM64_REG_PC)==CODE+len(code) and u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_X30)==CODE+len(code) and u.reg_read(ac.UC_ARM64_REG_X0)==SELF and u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and status()&~16==0,(va,seed,bad)
    final=bytes(u.mem_read(BASE,SIZE))
    assert all(initial[j]==final[j] for j in range(SIZE) if j not in writes)
    return (SELF,SECOND,output,*args,initial_status,status()),initial,final,reads,writes
def generate(artifact,catalog,manifest,out,verify):
    report=json.loads((artifact/"coverage.json").read_text());summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((artifact/"manifest.json").read_text())};oracle={r["va"]:r["native_cases_passed"] for r in json.loads((artifact/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["call_pipeline_machine_lifts"] and set(rows)==set(oracle)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False);accepted=[];count=0
    with (out/"indexed-fp-fixtures.txt").open("w") as fixture:
        fixture.write("gt403-indexed-fp-v1\n")
        for va,name,model,digest in REVIEWED:
            assert oracle[va]==2 and (va not in existing or existing[va]==model)
            row=rows[va];native=names[va];words=[int(w,16) for w in row["words"]]
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==4*len(words) and native["name"]==name
            assert hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest()==digest
            decoded,reason=calls.decode_extent(va,words)
            assert not reason and not decoded[1] and [list(o) for o in decoded[0]]==row["ops"] and row["contains_fp"] and not row["targets"]
            for seed in range(CASES):
                args,initial,final,reads,writes=capture(row,seed)
                fields=[va,seed,*args,len(reads),*sorted(reads),len(writes),*sorted(writes)]
                fixture.write("case "+" ".join(f"{v:x}" for v in fields)+" "+initial.hex()+" "+final.hex()+"\n");count+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=CASES))
        fixture.write(f"end {count:x}\n")
    assert count==len(REVIEWED)*CASES
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith("IndexedFPModel::")}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("indexed-fp-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="guarded_candidate_until_compiled_semantic_replay_pass")
    (out/"indexed-fp-summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("artifact","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.artifact,a.catalog,a.manifest,a.out,a.verify_promoted)
