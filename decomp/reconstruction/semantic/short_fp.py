#!/usr/bin/env python3
"""Original native replay of finite unsigned conversion and fused log polynomial.
Exact scoped executable literal, exact immutable readonly coefficients.
No overflow/saturation, exceptional FPSR, NaNs, denormals or nondefault FPCR.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
from code_literal import prove_word_literal,RootLiteralImage
ac=mc.ac
CASES=64
CATALOG=16523705501
INSPECTION=16517756256
ROOTS={0x1406b54:("ClockSteadyGetSecondsFromMilli",0),0x176d950:("BxLog",1)}

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    proof_literal=None;actual_immutable={};coeff=[]
    def constant(va,n):
        blob=image.immutable(va,n)
        assert blob is not None and len(blob)==n
        actual_immutable.update({va+i:v for i,v in enumerate(blob)})
        return list(struct.unpack("<"+"I"*(n//4),blob))
    if kind==0:
        proof_literal=prove_word_literal(image,root,raw,root+0x14,mc.IMAGE_SYMBOLS[1])
        assert proof_literal["va"]==root+len(raw)==0x1406b8c
        image=RootLiteralImage(image,proof_literal)
        coeff=constant(proof_literal["va"],4)+[0]*8
        assert gs.fval(coeff[0])>0 and math.isfinite(gs.fval(coeff[0]))
        values=[0,1,999,1000,1001,1999,2000,0xffffff,0x1000000,0x1000001,0xffffffff,0x100000000,
                10**9,10**12,3999999999999,4000000000000]
        value=values[seed%16]
        if seed>=16:value=(value+(seed//16)*7919) if value<3999999999999 else value-(seed//16)*1000003
        rounded=gs.fval(gs.fbits(float(value)))
        seconds=gs.fval(gs.fbits(rounded*gs.fval(coeff[0])))
        assert 0<=seconds<2**32
        args=[value];qargs={}
    else:
        coeff=constant(0x18b93ac,4)+constant(0x18b93b0,4)+constant(0x18b93e0,8)+constant(0x18b93e8,8)+constant(0x18b93f0,8)+constant(0x18102dc,4)
        assert all(math.isfinite(gs.fval(x)) for x in coeff)
        mantissas=[0,1,0x12345,0x3504f2,0x3504f3,0x3504f4,0x400000,0x7fffff]
        exponents=[1,2,64,126,127,128,190,254]
        value=(exponents[seed//8]<<23)|mantissas[seed%8]
        assert 0x00800000<=value<0x7f800000
        args=[];qargs={0:value}
    assert len(coeff)==9
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,{},set(),set(),set(),set(),qargs=qargs)
    assert not reads and not writes and not tls and not slots
    assert not proof["closure"] and not proof["bindings"]
    assert immutable==sorted(actual_immutable.items())
    assert trace==list(range(root,root+len(raw),4))
    if kind==0:
        assert proof_literal["site"] in trace and proof_literal["va"] not in trace
        result=u.reg_read(ac.UC_ARM64_REG_X0);assert result==int(seconds)
    else:
        result=u.reg_read(ac.UC_ARM64_REG_Q0)&0xffffffff
        assert math.isfinite(gs.fval(result))
    vals=[root,seed,kind,value,*coeff]
    return vals+[result],dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        tls=tls,immutable=immutable,code_literal=proof_literal,inputs=vals,result=[result],**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23570
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==64
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"short-fp-fixtures.txt").open("w") as f:
        f.write("gt403-short-fp-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ShortFpModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="positive normal log inputs and unsigned millis with finite in-range binary32 conversion; exact readonly coefficient bytes and root-scoped executable literal; FPCR 0")
    (a.out/"short-fp-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
