#!/usr/bin/env python3
"""Recover named avatar render properties using exact complete native bodies.

The model is deliberately independent of object layout and ABI. The exported
native name is retained; raw return words are not guessed enum types. Native
fixtures independently exercise all admitted predicate branches and verify
the original code has no writes or unexpected reads. The C++ test consumes
captured return values, not the Python recognizer's prediction.
"""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import re
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac

RET=("return",0,0,0,64)
ZERO=("move",0,31,0,32)
TRUE=("select",0,31,31,32,1,1) # CSINC ZR,ZR,NE = CSET EQ
FLAG=(("const",8,0,7230,32),("indexed",8,1,8,8,"load",8,3,0))
BIT=(("flagimm",31,8,1,32,"and"),TRUE,RET)
FLAG_BODY=FLAG+BIT
NULL_FLAG=(("comparebranch",1,0,6,64,False),)+FLAG_BODY+(ZERO,RET)
MATCH_FLAG=(("comparebranch",1,0,9,64,False),)+FLAG+(("testbranch",8,0,8,32,True,0),
    ("load",8,1,7372,32),("load",9,0,8,32),("flagreg",31,8,9,32,"sub",0,0),TRUE,RET,ZERO,RET,ZERO,RET)
BOOL=set("""NeedRenderPet HasDamagedTileEffect ShouldIgnoreOtherDamagedTileEffect NeedRenderOverride
NeedParticleEmitterPositionOverride HasDamagedTileStamp HasDestroyedTileEffect ShouldRenderShoesWithMermaidTail
IsCar IsSkateboard ShouldIgnoreOtherDestroyedTileEffect RenderWhenZombie ContainsAirBalloon
NeedRenderBareFeetWithShoesItem IsToRenderPants IsSurfboard IsVehicle NeedRender CastSmokeParticle
IsRoller IsAllowedToRender IsRv RenderWhenZombieSitting IsPetWithLight HasDamagedTileEffectWhenGrowBot
IsRidingBird IsComet IsBicycle IsMotorbike IsHorse RenderConditionalDamagedTileStamp DrawHandOverItem
IsToGlowing HasEffect IsCorrectPunchType IsUseAnim2 IsShadow IsRoyalItem""".split())
WORD=set("""GetTransformedCharFlag2019 AnimDuration GetStampParticleType GetPunchType GetProjectileParticleType
GetShardsParticleType GetBigShardsParticleType GetFrameRate GetSparksVariants GetCurrentAnimationFrameRate
GetAnimRateMs GetParticleType""".split())
FLOAT=set("""AppearanceTimeMs ClothingOffsetFromShoes GetUserNameOffset GetItemAngleOffset
GetMannequinBackArmAngle GetMiddleHaloOffset GetOutterHaloOffset""".split())

def identify(name,ops):
    match=re.fullmatch(r"\w*RenderObject(?:::\w+)*::(\w+)\((.*)\)(?: const)?",name)
    if not match:return None
    method,args=match.groups()
    if len(ops)==2 and ops[1]==RET:
        op=ops[0]
        if op==ZERO or op[:3]==("const",0,0) and op[4:]==(32,):
            value=0 if op==ZERO else op[3]
            if method in BOOL and value in (0,1):return "constant_bool",value
            if method in WORD:return "constant_word",value
        if method in FLOAT:
            if op==("v_gp",0,31,0,32,False):return "constant_float",0
            if op[:3]==("v_const",0,0) and op[4:]==(32,"set"):return "constant_float",op[3]
    if method not in BOOL:return None
    if args=="AvatarRenderData*":
        if ops==FLAG_BODY:return "flag",0
        if ops==NULL_FLAG:return "nullable_flag",0
        if ops==MATCH_FLAG:return "matching_flag",0
    if args in ("ePunchType","eBodyParts","eAvatarAction","unsigned int"):
        for off in (8,32):
            if ops==(("load",8,0,off,32),("flagreg",31,8,1,32,"sub",0,0),TRUE,RET):
                return "owner_equal",off
        if len(ops)==3 and ops[0][:3]==("flagimm",31,1) and ops[0][4:]==(32,"sub") and ops[2]==RET:
            for cond,rule in ((1,"argument_equal"),(0,"argument_not_equal"),(2,"argument_below")):
                if ops[1]==("select",0,31,31,32,cond,1):return rule,ops[0][3]
        if ops==(("load",8,0,32,32),("flagreg",31,8,1,32,"sub",0,0),("select",8,31,31,32,1,1),
                 ("flagimm",31,1,1,32,"sub"),("select",9,31,31,32,1,1),("regop",0,9,8,32,"or",0,0),RET):
            return "owner_or_one",0
    if args=="" and len(ops)==5 and ops[0]==("load",8,0,36,32) and ops[1][:3]==("const",9,0) and ops[1][4:]==(32,) and ops[2:]==(("flagreg",31,8,9,32,"sub",0,0),TRUE,RET):
        return "owner_constant_equal",ops[1][3]
    return None

def inputs(rule,param):
    # Flag bits cover all low two-bit combinations; match comparison tests
    # equal/unequal, null paths for nullable rules, and integer boundaries.
    cases=[]
    for seed in range(12):
        own8=(0x81234567+seed)&0xffffffff
        own32=(0x13572468+seed)&0xffffffff
        own36=param if seed%2==0 else (param+1)&0xffffffff
        argument=(param,(param-1)&0xffffffff,(param+1)&0xffffffff,0,1,0xffffffff,
                  own8,own32,2,0x80000000,own8,own32)[seed]
        flag=(0,1,2,3,1,3,0,2,255,254,1,0)[seed]
        equal=seed%3!=1
        dataword=own8 if equal else (own8+1)&0xffffffff
        present=not(rule in ("nullable_flag","matching_flag") and seed in (10,11))
        cases.append((own8,own32,own36,argument,flag,dataword,present))
    return cases

def native_case(row,spec,values):
    rule,param=spec
    own8,own32,own36,arg,flag,dataword,present=values
    CODE=0x10000
    OWNER=0x200000
    DATA=0x300000
    STACK=0x70000800
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address,size in ((CODE,4096),(OWNER,4096),(DATA,8192),(STACK&-4096,4096)):
        u.mem_map(address,size)
    u.mem_write(CODE,code)
    for addr,val,size in ((OWNER+8,own8,4),(OWNER+32,own32,4),(OWNER+36,own36,4),
                          (DATA+7230,flag,1),(DATA+7372,dataword,4)):
        u.mem_write(addr,val.to_bytes(size,"little"))
    pointer_rule=rule in ("flag","nullable_flag","matching_flag")
    u.reg_write(ac.UC_ARM64_REG_X0,OWNER)
    u.reg_write(ac.UC_ARM64_REG_X1,(DATA if present else 0) if pointer_rule else arg)
    u.reg_write(ac.UC_ARM64_REG_X30,CODE+len(code))
    u.reg_write(ac.UC_ARM64_REG_SP,STACK)
    u.reg_write(ac.UC_ARM64_REG_Q0,0xdeadbeefcafebabe12345678abcdef01)
    seen=set();bad=[];trace=[]
    allowed=set()
    if pointer_rule and present:
        allowed.add((DATA+7230,1))
        if rule=="matching_flag" and not(flag&1):
            allowed.update(((DATA+7372,4),(OWNER+8,4)))
    elif rule=="owner_equal":allowed.add((OWNER+param,4))
    elif rule=="owner_constant_equal":allowed.add((OWNER+36,4))
    elif rule=="owner_or_one":allowed.add((OWNER+32,4))
    def hook(uc,kind,addr,size,value,_):
        if kind==UC_MEM_WRITE or (addr,size) not in allowed:
            bad.append((kind,addr,size));uc.emu_stop()
        else:seen.add((addr,size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    u.hook_add(UC_HOOK_CODE,lambda uc,addr,size,_:trace.append((addr-CODE)//4))
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    if bad or seen!=allowed or u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_SP)!=STACK:
        raise AssertionError(f"native property access/return mismatch {row['va']:x}: {bad}, {seen}, {allowed}")
    result=u.reg_read(ac.UC_ARM64_REG_Q0) if rule=="constant_float" else u.reg_read(ac.UC_ARM64_REG_X0)
    if result>0xffffffff or rule not in ("constant_word","constant_float") and result>1:
        raise AssertionError("unexpected native property result width")
    return result,trace

def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={x["va"]:x["native_cases_passed"] for x in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r["name"] for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];counts=collections.Counter();cases=0
    with (out/"avatar-properties.inc").open("w") as cpp,(out/"avatar-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-avatar-properties-v1\n")
        for row in sorted(rows,key=lambda x:x["va"]):
            va=row["va"]
            if oracle[va]!=2:continue
            if va in existing and not existing[va].startswith("AvatarPropertyModel::"):continue
            name=names[va]
            words=[int(w,16) for w in row["words"]]
            decoded,reason=lift.decode_body(words)
            if reason or [list(o) for o in decoded]!=row["ops"] or len(words)*4!=row["size"]:raise ValueError("manifest mismatch")
            ops=tuple(map(tuple,decoded))
            spec=identify(name,ops)
            if not spec:continue
            rule,param=spec
            model="AvatarPropertyModel::"+rule
            traces=set()
            for seed,values in enumerate(inputs(rule,param)):
                result,trace=native_case(row,spec,values)
                traces.update(zip(trace,trace[1:]))
                fixtures.write("case "+" ".join(f"{int(v):x}" for v in (va,seed,*values,result))+"\n")
                cases+=1
            branches={(i,i+op[3]) for i,op in enumerate(ops) if op[0] in lift.BRANCHES}
            branches.update((i,i+1) for i,op in enumerate(ops) if op[0] in lift.BRANCHES and op[0]!="branch")
            if not branches<=traces:raise ValueError(f"uncovered native predicate branch at {va:x}")
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(name)},Rule::{rule},0x{param:x}U}},\n")
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,parameter=param,
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=12))
            counts[rule]+=1
        fixtures.write(f"end {cases:x}\n")
    assert len(accepted)>=300
    actual={int(r["elf_va"],16):r["model"] for r in accepted}
    assert len(actual)==len(accepted)
    if verify:
        committed={a:m for a,m in existing.items() if m.startswith("AvatarPropertyModel::")}
        assert actual==committed,"committed avatar address manifest differs"
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("avatar-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=cases,models=dict(counts),
                classification="candidate_until_compiled_semantic_replay_pass")
    (out/"avatar-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
