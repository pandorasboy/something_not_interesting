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
(0xdb69e8,"NetAvatar::SetTileInfoForNextPacket(int, int, int)","NetAvatarFields::SetTileInfoForNextPacket","71f6a33cf5f6324881d43de84eaa01abc44f8923fbb649c96e678e295f5c78c6"),
(0xdb6c38,"NetAvatar::SetPacketReceiever(AvatarPacketReceiver*)","NetAvatarFields::SetPacketReceiever","68b2ad7f961c333b1b1fc625c9e050f731ab1d57d6d6575b764a084117c61195"),
(0xdb6c44,"NetAvatar::SetPacketSender(AvatarPacketSender*)","NetAvatarFields::SetPacketSender","5fbcf4367df38051d5638b9a1ef88ce5d6f46da30f35ae185e249eefe81970ed"),
(0xdbab48,"NetAvatar::SetEmotionWithTime(eAvatarEmotion, float)","NetAvatarFields::SetEmotionWithTime","711d0d8b1775317b48f7e37e5278535b48d3a637f5461d30d85066d0ea27c456"),
(0xdb8198,"NetAvatar::SetJumpKeyState(bool)","NetAvatarFields::SetJumpKeyState","1d7c6abda2b47ed73259c98c24a9d67c65fbfe2f40700278fe2503ee419d3b08"),
(0xdbd1f4,"AvatarData::GetClothing(int)","AvatarDataClothing::GetClothing","4520bb215b4c8b7cb456bb96d54b41940497332e7b6759cabc8e10ad0427fc96"),
(0xdbd280,"AvatarData::SetClothing(int, int)","AvatarDataClothing::SetClothing","bbd87de8c9b2d8d51b488f29a226820f800af70ccdb556d7daf189c0eceb509f"),
(0xd6305c,"WorldCamera::GetCamWorldPos()","WorldCameraFields::GetCamWorldPos","36da28959f6d5de525f519b9b62dd29680c3a732e168c04edb805948f3a68c0a"),
(0xd63068,"WorldCamera::SetCameraTargetCentered(CL_Vec2<float>)","WorldCameraFields::SetCameraTargetCentered","37077fcb9638693dc5e11603bb079f34ed459f7894e2bba1a49a192d1483e6ed"),
(0xd632dc,"WorldCamera::SetScreenPosOffset(CL_Vec2<float>)","WorldCameraFields::SetScreenPosOffset","c875d177402f50980679a68a57a5c3800fbc371879f63663f7b36cb24f329315"),
(0xd635f0,"WorldCamera::SetCamWorldPos(CL_Vec2<float>)","WorldCameraFields::SetCamWorldPos","dbbd3588d828cbdf2c22116d4285a1243e07ea02df3f952cf4850d5aef457ea9"),
]
BASE=0x200000;SIZE=1536;SELF=BASE+512;CODE=0x10000;SP=0x70000800
CASES=12;MASK=(1<<64)-1
WORDS=(0,1,2,3,0xffffffff,0x80000000,0x7fffffff,0x12345678,0xdeadbeef,0x8000000000000000,0xffffffffffffffff,0xaabbccddeeff0011)
FP=(0,0x80000000,0x3f800000,0x7fc00001,0xff800000,0x7f800000,0x00000001,0x80000001,0x7fa00001,0xdeadbeef,0x7fffffff,0xffffffff)
def capture(row,seed):
    va=row["va"];a=WORDS[seed];b=WORDS[(seed+4)%CASES];c=WORDS[(seed+7)%CASES]
    output=BASE+1200;v0=FP[seed]
    if va in (0xdbd1f4,0xdbd280):
        indices=(-32,-10,-1,0,1,8,9,10,11,100,127,255 if va==0xdbd1f4 else 0x7fffffff)
        a=(indices[seed]&0xffffffff)|((0xdeadbeef if seed&1 else 0x12345678)<<32)
    elif va in (0xdb6c38,0xdb6c44):
        offset=8 if va==0xdb6c38 else 128
        dest=232 if va==0xdb6c38 else 240
        a=(BASE+1024,SELF,SELF+dest-offset,SELF+dest-offset-4,SELF+dest-offset+4,BASE+64,
           SELF+8,SELF+16,SELF+dest,SELF+dest-8,SELF+dest+8,BASE+1152)[seed]
    elif va in (0xd63068,0xd632dc,0xd635f0,0xd6305c):
        dest={0xd63068:24,0xd632dc:48,0xd635f0:16,0xd6305c:16}[va]
        source=(BASE+1024,SELF+dest,SELF+dest-4,SELF+dest+4,SELF+dest-1,SELF+dest+1,
                SELF,SELF+4,BASE+64,SELF+dest-8,SELF+dest+8,BASE+1152)[seed]
        if va==0xd6305c:output=source
        else:a=source
    initial=bytes(((i*97+seed*37)^(i>>3)^(seed*11))&255 for i in range(SIZE))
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
    if va!=0xdbd1f4:assert result==SELF
    else:assert result<=65535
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
    with (out/"avatar-camera-fixtures.txt").open("w") as fixture:
        fixture.write("gt403-avatar-camera-v1\n")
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
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith(("NetAvatarFields::","AvatarDataClothing::","WorldCameraFields::"))}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("avatar-camera-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="candidate_until_compiled_semantic_replay_pass")
    (out/"avatar-camera-summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
