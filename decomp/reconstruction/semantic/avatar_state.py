#!/usr/bin/env python3
"""Reviewed exact field operations with independent original-native access replay.

Each accepted address is pinned to its complete original word hash, exact
symbol extent/name, and prior two-case machine evidence. Native execution
captures ordered byte reads/writes and the complete final fixture. Aliased
raw memory is tested, not claimed to be legal C++ object lifetime usage.
"""
import argparse,csv,hashlib,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
REVIEWED=[
(0xdb31ec,"NetAvatar::AddNetworkFlag(unsigned int)","AvatarStateModel::AddNetworkFlag","505071d7bda2bb2f1842a74badc36f37b3e720eff47c7fc71b6575e32a681ce3"),
(0xdbb8ec,"NetAvatar::SetFlagMay2019(unsigned int, bool)","AvatarStateModel::SetFlagMay2019","3fb64cb793e805b5f6770be0c2a411c16fe852e33a387633e4629c7fef7f8ed5"),
(0xdba09c,"NetAvatar::SetSecurityStates(bool, bool)","AvatarStateModel::SetSecurityStates","1ad05fbabef96d6797d36c8d12a0d152c949c4463608138c48b7536175b4a6dd"),
(0xdbae50,"NetAvatar::SetCharacterExtraMods(unsigned char*)","AvatarStateModel::SetCharacterExtraMods","e356a3d70422b66a8afd823a6250baa1f888f212db76fe8cec89aaa9a93b79c8"),
(0xdb5ea4,"NetAvatar::IsTransformed() const","AvatarStateModel::IsTransformed","b9349f160bac6b32feb582c7d27e72d155fa420e47cf33d9b4f7885cd9c4bb41"),
(0xdaa44c,"NetAvatar::GetClothingItems(bool)","AvatarStateModel::GetClothingItems","c4f5166f5f03a4538d3d22b53c351fc8afb322da0becd0e42e87d9e11120be04"),
(0xdbb05c,"NetAvatar::OnBadSmell()","AvatarStateModel::OnBadSmell","0a8a6c51ae3eecf0d84e37cc8d22f12b41107894d0d4265a6128ac6dc1a77bcc"),
(0xdbb088,"NetAvatar::OnGoodSmell()","AvatarStateModel::OnGoodSmell","56cfe3c7d190b9825e6ba2e99d93bf60b441b31be524a7520b3a849890bc4ecb"),
(0xdbd188,"AvatarData::operator=(AvatarData const&)","AvatarStateModel::AssignData","b414c5cdc3827d07259884f2ab92c8feebb4ec22963b6777f8dc40a52e0cdb2a"),
(0xdbd294,"AvatarData::GetClothingSetAsUint16(unsigned short*)","AvatarStateModel::GetClothingSetAsUint16","afe368935916abdc142b24c364324a5db1f3913b44b86aebda020bad13266bf3"),
(0xdbd2c0,"AvatarData::SetClothingSetWithItemIDs(unsigned short*)","AvatarStateModel::SetClothingSetWithItemIDs","ce81e7b2d2fadcc2b8049c0040222ed0900960482b1c93adf75439589cee6ef3"),
]
BASE=0x200000;SIZE=1536;SELF=BASE+512;CODE=0x10000;SP=0x70000800
CASES=12;MASK=(1<<64)-1
WORDS=(0,1,2,3,0xffffffff,0x80000000,0x7fffffff,0x12345678,0xdeadbeef,0x8000000000000000,0xffffffffffffffff,0xaabbccddeeff0011)
FP=(0,0x80000000,0x3f800000,0x7fc00001,0xff800000,0x7f800000,0x00000001,0x80000001,0x7fa00001,0xdeadbeef,0x7fffffff,0xffffffff)
def capture(row,seed):
    va=row["va"];a=WORDS[seed];b=WORDS[(seed+4)%CASES];c=WORDS[(seed+7)%CASES]
    output=BASE+1200;v0=FP[seed]
    initial=bytearray(((i*97+seed*37)^(i>>3)^(seed*11))&255 for i in range(SIZE))
    def put(off,n,value):
        start=SELF-BASE+off
        initial[start:start+n]=(value&((1<<(8*n))-1)).to_bytes(n,"little")
    if va==0xdb31ec:
        put(232,8,0 if seed%2==0 else WORDS[seed])
        put(252,4,WORDS[(seed+5)%CASES])
    elif va==0xdbb8ec:
        put(316,4,WORDS[(seed+1)%CASES]);put(320,4,WORDS[(seed+5)%CASES])
    elif va==0xdbae50:
        a=(BASE+1024,SELF+344,SELF+345,SELF+346,SELF+352,SELF,SELF+1,BASE+64,SELF+343,SELF+347,SELF+351,BASE+1200)[seed]
        initial[a-BASE]=(0,1,2,3,4,5,6,7,8,0x80,0xff,0x55)[seed]
    elif va==0xdb5ea4:
        put(318,1,8 if seed==0 else 0)
        put(320,4,(0,0,0x40,0x400,0x40000,0x80000,0x100000,0x200000,0x800000,0x400000,0x80000000,0xffffffff)[seed])
    elif va in (0xdbb05c,0xdbb088):
        put(548,2,3050 if seed%3==0 else 3051)
        put(540,2,4652 if seed%3==1 else 4653)
    elif va in (0xdbd188,0xdbd294,0xdbd2c0):
        dest=SELF if va==0xdbd188 else SELF+20
        a=(BASE+1024,SELF,dest,dest-1,dest+1,dest-8,dest+8,dest-16,dest+16,SELF+4,SELF-4,BASE+1200)[seed]
    initial=bytes(initial)
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (BASE,CODE,SP&-4096):u.mem_map(address,4096)
    u.mem_write(BASE,initial);u.mem_write(CODE,code)
    flags=(15 if seed&1 else 0)<<28
    for reg,value in ((ac.UC_ARM64_REG_X0,SELF),(ac.UC_ARM64_REG_X1,a),(ac.UC_ARM64_REG_X2,b),(ac.UC_ARM64_REG_X3,c),(ac.UC_ARM64_REG_X8,output),(ac.UC_ARM64_REG_SP,SP),(ac.UC_ARM64_REG_X30,CODE+len(code)),(ac.UC_ARM64_REG_NZCV,flags),(ac.UC_ARM64_REG_FPCR,0),(ac.UC_ARM64_REG_FPSR,16 if seed&1 else 0),(ac.UC_ARM64_REG_Q0,v0)):
        u.reg_write(reg,value)
    events=[];bad=[];trace=[]
    def access(uc,kind,addr,size,value,_):
        if not BASE<=addr<addr+size<=BASE+SIZE:
            bad.append((kind,addr,size));uc.emu_stop();return
        # Record byte-level ordered events (pair accesses may be reported
        # individually or as a larger contiguous access).
        events.extend((kind==UC_MEM_WRITE,addr-BASE+j) for j in range(size))
    def step(uc,addr,size,_):
        if size!=4 or not CODE<=addr<CODE+len(code) or (addr-CODE)%4:
            bad.append("trace");uc.emu_stop();return
        trace.append((addr-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    result=u.reg_read(ac.UC_ARM64_REG_X0)
    assert not bad and u.reg_read(ac.UC_ARM64_REG_PC)==CODE+len(code) and u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_X30)==CODE+len(code)
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and u.reg_read(ac.UC_ARM64_REG_FPSR)==(16 if seed&1 else 0)
    if va==0xdb5ea4:assert result in (0,1)
    elif va==0xdaa44c:assert result in (SELF+540,SELF+558)
    else:assert result==SELF
    final=bytes(u.mem_read(BASE,SIZE));written={i for w,i in events if w}
    assert all(initial[i]==final[i] for i in range(SIZE) if i not in written)
    return (SELF,a,b,c,output,v0,result),initial,final,events,trace
def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text());summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((leaf/"manifest.json").read_text())};oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"] and set(rows)==set(oracle)
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False);accepted=[];count=0
    with (out/"avatar-state-fixtures.txt").open("w") as fixture:
        fixture.write("gt403-avatar-state-v1\n")
        for va,name,model,digest in sorted(REVIEWED):
            assert oracle[va]==2 and (va not in existing or existing[va]==model)
            row=rows[va];native=names[va];words=[int(w,16) for w in row["words"]]
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==4*len(words) and native["name"]==name
            assert hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest()==digest
            ops,reason=lift.decode_body(words)
            assert not reason and [list(o) for o in ops]==row["ops"]
            reached=set()
            for seed in range(CASES):
                args,initial,final,events,trace=capture(row,seed);reached.update(trace)
                values=[va,seed,*args,len(events),*(a+SIZE*int(w) for w,a in events)]
                fixture.write("case "+" ".join(f"{v:x}" for v in values)+" "+initial.hex()+" "+final.hex()+"\n");count+=1
            assert reached==set(range(len(words)))
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=CASES))
        fixture.write(f"end {count:x}\n")
    assert count==len(REVIEWED)*CASES
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith(("AvatarStateModel::",))}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("avatar-state-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="candidate_until_compiled_semantic_replay_pass")
    (out/"avatar-state-summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
