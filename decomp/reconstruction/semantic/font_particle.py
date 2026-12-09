#!/usr/bin/env python3
"""Independent targeted native replay for reviewed guarded FP methods.

The pinned call artifact already compares full native machine state. This
additional semantic replay uses real original instruction bytes with varied
signed inputs, nonzero fractional factors, signed zeros and initial IXC.
Compare successful return channels, FP status, exact object read/write sets,
and all observed fixture bytes. The domain excludes exceptional arithmetic.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf")]
import lift_calls as calls
import fp_lift as fp
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac

REVIEWED=[
(0xa1fc80,"RTFont::GetLineHeight(float)","FontLineHeightModel::GetLineHeight","4ca47f4799247804decfcc072e24552e2bbd9ee74674c31484bdf90da1921add",[18,2],[]),
(0xb2b468,"L_Particle::sizing1(float, float)","ParticleModel::sizing1","f801c8bab874e97f94e31721f96507c36e21570885ef180c2ea914fa6b3401a6",[28,4,44,4],[76,4,68,1,72,4,96,4,108,4]),
(0xb2b4a0,"L_Particle::sizing2(float, float, float)","ParticleModel::sizing2","869bfc33cd6994c79f4020557642f7d9ca41766323447b739cffe185d74a2a33",[44,4],[72,8,68,1,96,4,108,4]),
(0xb2b4d0,"L_Particle::sizing3(float, float)","ParticleModel::sizing3","109b0bc0901ffe70146d73a3b3a8c56437183d7ac956daf51a9ac6964425a1f3",[44,4],[72,4,68,1,96,4,108,4]),
(0xb2b500,"L_Particle::rotating1(float, float)","ParticleModel::rotating1","29941d5fffc1b888394681f6b1ec8db868647d5e22aee7544b69d38b47616ae0",[44,4],[84,4,80,1,100,4,112,4]),
(0xb2b530,"L_Particle::rotating2(float, float)","ParticleModel::rotating2","738f27b8e65b0488af8411693362437cb5b5c4190777a9a885661ac7d187b36d",[32,4,44,4],[84,4,80,1,88,4,100,4,112,4]),
]
CODE=0x10000;OBJECT=0x200080;SP=0x70000800;SIZE=128
INTEGERS=(-16777217,-32768,-101,-1,0,1,101,32767,16777217)
FLOATS=(0.0,-0.0,0.125,0.3,0.5,0.999,1.0,1.125,-0.375)
CASE_COUNT=len(INTEGERS)*len(FLOATS)*2
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def span(spec):return {j for a,n in zip(spec[::2],spec[1::2]) for j in range(a,a+n)}

def capture(row,code,read_spec,write_spec,font):
    expected_reads,expected_writes=span(read_spec),span(write_spec)
    vids=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for i,integer in enumerate(INTEGERS):
        for j,fraction in enumerate(FLOATS):
            for initial_status in (0,16):
                seed=(i*len(FLOATS)+j)*2+bool(initial_status)
                initial=bytearray((a*97+seed*37+0xa5)&255 for a in range(SIZE))
                initial[18:20]=(integer&65535).to_bytes(2,"little")
                initial[44:48]=(integer&0xffffffff).to_bytes(4,"little")
                # Vary raw stored parameters independently of the factor.
                # This detects swapped arguments even in the three-float form.
                args=[bits(FLOATS[(i+j+3)%len(FLOATS)]),bits(FLOATS[(i+2*j+5)%len(FLOATS)]),bits(fraction)]
                if font:args[0]=bits(fraction)
                elif row["va"]!=0xb2b4a0:args[1]=bits(fraction)
                u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                for address in (CODE,OBJECT&-4096,SP&-4096):u.mem_map(address,4096)
                u.mem_write(CODE,code);u.mem_write(OBJECT,bytes(initial))
                u.reg_write(ac.UC_ARM64_REG_X0,OBJECT)
                u.reg_write(ac.UC_ARM64_REG_SP,SP)
                u.reg_write(ac.UC_ARM64_REG_X30,CODE+len(code))
                u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,initial_status)
                u.reg_write(ac.UC_ARM64_REG_NZCV,(15 if seed&1 else 0)<<28)
                for reg,value in zip(vids,args):u.reg_write(reg,value)
                read=set();written=set();bad=[];trace=[];last=None
                def access(uc,kind,addr,size,value,_):
                    s=set(range(addr-OBJECT,addr-OBJECT+size))
                    allowed=expected_writes if kind==UC_MEM_WRITE else expected_reads
                    if not s<=allowed:bad.append("unexpected memory access");uc.emu_stop();return
                    (written if kind==UC_MEM_WRITE else read).update(s)
                def vread(reg):return u.reg_read(vids[reg])
                def status():return u.reg_read(ac.UC_ARM64_REG_FPSR)
                def step(uc,addr,size,_):
                    nonlocal last
                    if last is not None and not fp.check_output(last,vread,status()):
                        bad.append("outside FP output domain");uc.emu_stop();return
                    index=(addr-CODE)//4
                    if size!=4 or addr!=CODE+len(trace)*4 or index>=len(row["ops"]):
                        bad.append("unexpected trace");uc.emu_stop();return
                    trace.append(addr)
                    op=row["ops"][index];last=None
                    if op[0].startswith("fp_"):
                        if not fp.check_input(op,vread,(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15,lift.condition):
                            bad.append("outside FP input domain");uc.emu_stop();return
                        last=op
                u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
                u.hook_add(UC_HOOK_CODE,step)
                u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
                if bad or read!=expected_reads or written!=expected_writes or len(trace)!=len(row["words"]) or u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_X30)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_X0)!=OBJECT or u.reg_read(ac.UC_ARM64_REG_FPCR)!=0 or status()&~16:
                    raise AssertionError(f"native semantic contract mismatch {row['va']:x}/{seed}: {bad}, {read}, {written}")
                final=bytes(u.mem_read(OBJECT,SIZE))
                assert all(initial[k]==final[k] for k in range(SIZE) if k not in written)
                result=(vread(0)&0xffffffff) if font else 0
                yield seed,args,initial_status,bytes(initial),final,status(),result

def generate(artifact,catalog,manifest,out,verify):
    report=json.loads((artifact/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((artifact/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((artifact/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["call_pipeline_machine_lifts"] and set(rows)==set(oracle)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];count=0
    with (out/"font-particle-fixtures.txt").open("w") as fixture:
        fixture.write("gt403-font-particle-v1\n")
        for va,name,model,digest,reads,writes in REVIEWED:
            assert oracle[va]==2 and va not in existing or oracle[va]==2 and existing[va]==model
            row=rows[va];native=names[va]
            code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==len(code) and native["name"]==name
            assert hashlib.sha256(code).hexdigest()==digest
            decoded,reason=calls.decode_extent(va,[int(w,16) for w in row["words"]])
            assert not reason and not decoded[1] and [list(o) for o in decoded[0]]==row["ops"] and row["contains_fp"] and not row["targets"]
            for seed,args,initial_status,initial,final,status,result in capture(row,code,reads,writes,va==0xa1fc80):
                fields=[va,seed,*args,initial_status,status,result,*initial,*final]
                fixture.write("case "+" ".join(f"{x:x}" for x in fields)+"\n")
                count+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=CASE_COUNT,
                read_offsets=reads,write_offsets=writes))
        fixture.write(f"end {count:x}\n")
    assert count==len(REVIEWED)*CASE_COUNT
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith(("FontLineHeightModel::","ParticleModel::"))}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("font-particle-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="guarded_candidate_until_compiled_semantic_replay_pass")
    (out/"font-particle-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("artifact","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.artifact,a.catalog,a.manifest,a.out,a.verify_promoted)
