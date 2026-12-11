#!/usr/bin/env python3
"""Bounded original symbol evidence for small game-domain functions.

No interpretation or coverage credit. Preserve exact original instruction
words and disassembly for specifically selected unmodeled game methods.
Record direct branch targets and exact resolved local PLT identities only.
"""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16496750360
TARGETS={
 0x00b595e0:"ItemInfo::HasPlayModAndItemEffect()",
 0x00d98190:"NetAvatar::SetDeleteFlag()",
 0x00e27974:"AvatarRenderData::OnGotPacketThatWasntDeath()",
 0x00de2138:"AvatarRenderer::IsMagesOrbType2()",
 0x00d82a38:"WorldRenderer::ClearMusicFilename()",
 0x00dc7d54:"AvatarRenderer::ItemGoesInFront(int)",
 0x00b85984:"World::PlayerIDHasAccessToWorldLock(int)",
 0x00dd6d18:"AvatarRenderer::RenderFrontArm_CheckCustomizedPunchDisapearWeaponAsPunching(int)",
 0x00da7528:"NetAvatar::GetLinesPerScreen() const",
 0x00dba48c:"NetAvatar::GetDistanceFromWorldPos(CL_Vec2<float>)",
 0x00e2de30:"AvatarRenderData::IsNoArmByBCape()",
 0x00e254ac:"AvatarRenderData::SetColorOverride(int, unsigned int)",
 0x00df66a0:"AvatarRenderData::ResetStopDancingTimer(int)",
 0x010e3890:"AvatarRenderData::RecalculateHandPosWithOffset(CL_Vec2<float> const&, float, float, float, float)",
 0x010e38d0:"AvatarRenderData::RecalculateHandPosByDefaultSetting(CL_Vec2<float> const&, float, float)",
 0x00e2d0fc:"AvatarRenderData::CalculateRenderFrontArmHandSpotForLongHandItem(CL_Vec2<float> const&, CL_Vec2<float> const&, CL_Vec2<float> const&, bool, float)",
 0x00e2d86c:"AvatarRenderData::CheckRoboticWingsM4BackItemActive()",
 0x00b38868:"App::SetRightUIsOffsetSwitch(unsigned int)",
 0x00b38870:"App::SetLeftUIsOffsetSwitch(unsigned int)",
 0x00de732c:"AvatarRenderData::SetRoleSkin(eClientRoleClasses)",
 0x00dba1bc:"NetAvatar::SetClothingItem(eBodyParts, eItemID, bool)",
 0x00dba01c:"NetAvatar::SetDisguise(eItemID)",
 0x00df665c:"AvatarRenderData::StopDancingIfTimerIsUp()",
 0x00db81f0:"NetAvatar::CanPlayAudioAgain()",
 0x00dced30:"AvatarRenderer::GetBurritoBronchoChairFrame(int, int)",
 0x010e2a34:"AvatarRenderData::IsAffectedByPinchHat(NetAvatar*, float)",
 0x010e2b68:"AvatarRenderData::IsAffectedByHelmConquest(NetAvatar*, float)",
 0x010e2b7c:"AvatarRenderData::IsAffectedByDanceMaster(NetAvatar*, float)",
 0x010e29a8:"AvatarRenderData::CheckTurnOnDanceMaster(bool, bool)",
}
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23355
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    a.out.mkdir();rows=[];extra=set()
    def extract(va,name):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=next(iter(sizes));assert 4<=size<=1024 and size%4==va%4==0 and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert text[3]<=va<va+size<=text[3]+text[5]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[]
        for i,w in enumerate(words):
            if w&0x7c000000==0x14000000:
                at=va+4*i;target=at+4*lift.sign_value(w&0x3ffffff,26)
                if va<=target<va+size:continue
                rec=stubs.get(target)
                edges.append(dict(site=at,kind="call" if w&0x80000000 else "tail",target=target,binding=rec,
                    aliases=sorted({n for _,n in symbols.get(target,[])})))
                local=rec["target_va"] if rec and rec["kind"]=="defined_plt" else target
                if local in symbols and len({s for s,_ in symbols[local]})==1 and max(s for s,_ in symbols[local])<=256:
                    extra.add(local)
        # Limit disassembly to this exact symbol extent, never the full image.
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
        ins=list(dis.disasm(raw,va))
        assert sum(i.size for i in ins)==size
        asm="\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n"
        (a.out/f"{va:08x}.asm").write_text(asm)
        return dict(va=va,name=name,size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges)
    for va,name in TARGETS.items():
        row=native[va];assert row["name"]==name and row["defined_symbol"]=="1" and not row["semantic_model"] and not row["machine_lift"]
        rows.append(extract(va,name))
    deps=[]
    for va in sorted(extra-set(TARGETS)):
        deps.append(extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,roots=rows,first_level_local_dependencies=deps,coverage_credit=0)
    (a.out/"game-method-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(roots=len(rows),local_dependencies=len(deps),coverage_credit=0),indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
