#!/usr/bin/env python3
"""Independent original-native return and FP status replay of two math bodies."""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf")]
import lift,fp_lift as fp,lift_calls as calls
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE
from unicorn import arm64_const as ac
REVIEWED=[
(0xa55e04,"ModNearestInt(float, float)","MathRoundingModel::ModNearestInt","533f3a20227e17045d46662368bf0e2fc44cf3dbdc3a5131ce12dc0994a5a287"),
(0xa56458,"GetFract(float)","MathRoundingModel::GetFract","dc8b64bb689eb30b655154f54f521483a6343975654729280cfb7a5b882b8c3b")]
VALUES=(-16777216.,-1024.125,-7.75,-2.5,-1.5,-0.5,-0.125,-0.,0.,0.125,0.5,1.5,2.5,7.75,1024.125,16777216.)
PERIODS=(-7.3,-2.,-0.125,0.125,0.3,1.,2.,7.3)
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def capture(row,code,a,b,initial):
    start=0x10000;stop=start+len(code);sp=0x70000800
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(start,4096);u.mem_write(start,code)
    u.reg_write(ac.UC_ARM64_REG_X30,stop);u.reg_write(ac.UC_ARM64_REG_SP,sp)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,initial)
    u.reg_write(ac.UC_ARM64_REG_Q0,a);u.reg_write(ac.UC_ARM64_REG_Q1,b)
    bad=[];trace=[];last=None
    def read(reg):return u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{reg}"))
    def status():return u.reg_read(ac.UC_ARM64_REG_FPSR)
    def memory(uc,*args):bad.append("data access");uc.emu_stop()
    def step(uc,addr,size,_):
        nonlocal last
        if last is not None and not fp.check_output(last,read,status()):
            bad.append("FP output domain");uc.emu_stop();return
        if size!=4 or addr!=start+len(trace)*4 or len(trace)>=len(row["ops"]):
            bad.append("trace");uc.emu_stop();return
        op=row["ops"][len(trace)];trace.append(addr);last=None
        if op[0].startswith("fp_"):
            if not fp.check_input(op,read,0,lift.condition):
                bad.append("FP input domain");uc.emu_stop();return
            last=op
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(start,stop,count=len(row["words"]))
    assert not bad and len(trace)==len(row["words"]) and u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp and u.reg_read(ac.UC_ARM64_REG_X30)==stop and u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and status()&~16==0,(row["va"],a,b,bad)
    assert read(0)<1<<32
    return read(0),status()
def generate(artifact,catalog,manifest,out,verify):
    report=json.loads((artifact/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((artifact/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((artifact/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["call_pipeline_machine_lifts"] and set(rows)==set(oracle)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];count=0
    with (out/"math-rounding-fixtures.txt").open("w") as fixture:
        fixture.write("gt403-math-rounding-v1\n")
        for va,name,model,digest in REVIEWED:
            assert oracle[va]==2 and (va not in existing or existing[va]==model)
            row=rows[va];native=names[va]
            code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==len(code) and native["name"]==name
            assert hashlib.sha256(code).hexdigest()==digest
            decoded,reason=calls.decode_extent(va,[int(w,16) for w in row["words"]])
            assert not reason and not decoded[1] and [list(o) for o in decoded[0]]==row["ops"] and row["contains_fp"] and not row["targets"]
            seed=0
            for x in VALUES:
                for period in (PERIODS if va==0xa55e04 else (1.,)):
                    for initial in (0,16):
                        a,b=bits(x),bits(period)
                        result,status=capture(row,code,a,b,initial)
                        fixture.write("case "+" ".join(f"{v:x}" for v in (va,seed,a,b,initial,result,status))+"\n")
                        seed+=1;count+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=seed))
        fixture.write(f"end {count:x}\n")
    assert count==288
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith("MathRoundingModel::")}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("math-rounding-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="guarded_candidate_until_compiled_semantic_replay_pass")
    (out/"math-rounding-summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("artifact","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.artifact,a.catalog,a.manifest,a.out,a.verify_promoted)
