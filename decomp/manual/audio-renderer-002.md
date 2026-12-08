# Manual batch 002 — native sheet timing, scanning and playback volume

Binary: see [STATUS.md](../STATUS.md), SHA-256 reverified. Method: llvm-objdump -d --demangle --start-address=VA --stop-address=VA+size, readelf -rW for vtable and GOT relocations, direct little-endian reads of the first LOAD segment (VA = file offset) for strings and IEEE-754 constants. All six normal-path bodies are lifted below. This is semantic pseudocode, not original C++ or a drop-in patch. Names prefixed by field offsets are neutral evidence-based labels. Compiler-generated stack guards, old GNU COW std::string cleanup and exception landing pads are noted but not reproduced line for line. Assume ordinary finite floats unless specified. No Android execution or equivalence test has been performed.

## 1. WorldRenderer::OnUpdate(CL_Vec2<float>, CL_Vec2<float>)

Entry 0xd6c210, size 1424 (0x590), end-exclusive 0xd6c7a0.

Normal-path pseudocode, using U8/I32/F32/PTR(offset) as typed fields of self and delta() as a fresh signed BaseApp+0x1e8 read divided by 1000. Do not hoist these reads across external calls. The original uses binary32 operations, with separate rounding for each operation.

```cpp
app = GetApp();
F32(0x3f5c) += app.U8(0x1e4) ? 0.f : app.F32(0x1ec)*1.2f;
F32(0x3f60) += delta();
WorldCamera_at_0x98.OnUpdate(copy(vec1),copy(vec2));
ParticleSystem_at_0xf8.Update();
SteamManager_at_0x70.Update(PTR(8));
FishList_at_0x2b00.Update();
if (PTR(0xe8)) {
    PTR(0xe8)->U64(0x20) = bits_of(vec1);
    virtual_call(PTR(0xe8),0x20);
}
F32(0x3ebc) += delta();
if (F32(0x3ebc)>1.f) { F32(0x3ebc)-=1.f; U8(0x3ec0)=1; }
F32(0x3ec4) += delta();
if (F32(0x3ec4)>0.3f) { F32(0x3ec4)-=0.3f; U8(0x3ec8)=1; }
F32(0x2af8) += delta()*20.f;
while (F32(0x2af8)>=360.f) F32(0x2af8)-=360.f;
int v=max(0,I32(0x2af4)+RandomRange(-5,5));
if (v<200) v+=3;
I32(0x2af4)=min(v,255);
if (Random(30)==0) I32(0x2af4)=RandomRange(200,255);
lock = PTR(8)->PTR(0x180);
if (lock && !(lock->PTR(0x28)->U8(9)&0x10)) {
    F32(0x16c)+=delta();
    I32(0x160)=I32(0x15c);
    if (F32(0x16c)>2*F32(0x174)) F32(0x16c)=2*F32(0x174);
    if (F32(0x16c)>=F32(0x174)) {
        AdvanceSong();
        // Reload all three fields after AdvanceSong.
        F32(0x16c)-=F32(0x174);
        F32(0x170)-=F32(0x174);
        if (F32(0x170)<=0.f) {
            F32(0x170)+=3.f;
            CalculateSongEnds();
        }
    }
} else {
    I32(0x164)=-1;
    I32(0x15c)=-1;
}
if (F32(0x184)<0.f) {
    if (U8(0x188)) { U8(0x188)=0; F32(0x184)+=0.1f; }
    F32(0x184)-=delta();
} else if (!U8(0x188)) F32(0x184)-=delta();
// Actual subtraction is division by -1000 followed by addition.
F32(0x17c) += float(GetBaseApp()->GetDeltaTick()) /
                 (C_ONE_THOUSAND[0] - 0.5f*C_ONE_THOUSAND[3]);
if (F32(0x17c)>=1.f) { F32(0x17c)-=1.f; CountObelisks(); }
F32(0x180)-=delta();
if (F32(0x180)<=0.f) {
    if (!PTR(0x190)) F32(0x180)=0.f;
    else {
        info=GetItemInfoManager()->GetItemByIDSafe(PTR(0x190)->GetItemID()&0xffff);
        if (info && info->I32(0x28)==18) {
            F32(0x180)+=RandomRangeFloat(10.f,240.f);
            float x=PTR(0x190)->GetCenterInWorldCoordinates().x;
            float y=PTR(0x190)->GetCenterInWorldCoordinates().y;
            ParticleSystem_at_0xf8.Add(106,x,y,0.f,1.f,0.f,0);
        }
    }
}
for (uint32_t i=0;i<GetClientPetBattleList().size();++i)
    GetClientPetBattleList()[i].Update(); // elements inline, stride 0x5ec0
for (uint32_t i=0;i<GetClientPvpCardBattleVisualsList().size();++i)
    if (GetClientPvpCardBattleVisualsList()[i])
        GetClientPvpCardBattleVisualsList()[i]->Update();
GetClientNPCList()->Update();
GetClientPvp()->Update();
RobotSystem_at_0x3fb0.Update(0);
RobotProjectileSystem_at_0x3fd0.Update(0.f);
if (CheckServerProtocol()>131)
    UpdateChannelRectsTiles(vector_at_0x41b0,empty_rect_vector);
```

Instruction evidence by phase: d6c244–d6c294 clocks; d6c298–d6c2f4 camera and subsystem updates; d6c2f8–d6c418 animation counters and random intensity; d6c41c–d6c4c4 native music; d6c4c8–d6c638 timers, obelisks and particle dispatch; d6c638–d6c754 battle/NPC/robot/channel updates. d6c754–d6c79c stack guard and vector cleanup/unwind. BaseApp::GetDeltaTick at a6d288 is exactly ldr w0,[x0,#0x1e8]; ret. GOT relocation at 0x1dfa560 identifies C_ONE_THOUSAND; its array-like indexing above is byte-level evidence, not a verified declaration.

Constants: VA 0x17f4084 = 1.2f; 0x17e8fc4 = 1000.f; 0x17e4acc = 0.3f; 0x17fa55c = -0.3f; 0x17e3cec = 360.f; 0x17e3cf0 = -360.f; 0x17e4b14 = 0.1f; 0x17fdd44 = -1000.f; 0x17fbee0 = 240.f.

Key verified behavior: sheet advancement occurs at most once per renderer update, and excess elapsed time is capped at two intervals. The original uses its own BaseApp delta. A lock-extra flag at byte 9 bit 4 bypasses music and clears two index fields. No optimized timer or cache has been inserted.

## 2. GameLogicComponent::PlaySoundAsMusic(std::string,float)

Entry 0xbdeab8, size 948 (0x3b4), end 0xbdee6c.

```cpp
v = GetApp()->GetVar("music_vol");
if (v->type_at_0 == 0) {
    v->type_at_0 = 1;
    v->float_at_0x10 = 0.f;
    if (v->ptr_at_0x28) notify_variant_change(v);
}
gain = ARM_FMIN(v->float_at_0x10 * inputGain, 1.f);
if (GetEmulatedPlatformID()==0) {
    gain *= 0.5f;
    if (IsInString(filename,"bass_")) gain *= 0.7f;
}
if (gain<=0.f) return; // ordinary finite inputs
audio = GetAudioManager();
slot = audio->vtable[0x20/8]; // captured BEFORE resolving smart filename
resolved = GetApp()->GetSmartFileName(copy(filename));
handle = slot(audio,resolved,false,false,false,false);
destroy(resolved); destroy(filename_copy);
GetAudioManager()->vtable[0x90/8](handle,gain);
```

Evidence: bdeaf0–bdeb44 string and variant initialization; bdeb50–bdebb4 multiplication, FMIN, platform-dependent attenuation; bdebb8–bdec40 two virtual calls. bdec70–bdee68 contains reference count and unwind paths for old GNU std::string. Strings at 0x17ebc89 ("music_vol"), 0x17f55c1 ("bass_"); 0x17e469c = 0.7f. The FMIN instruction propagates NaN rather than behaving like C fminf when one operand is NaN. On the nonzero platform branch b.hi allows unordered gain; the zero platform branch b.ls rejects only ordered <=0. Preserve that distinction in an exact lift.

Android vtable symbol 0x1d27fb0 has address point +0x10. R_AARCH64_ABS64 at 0x1d27fe0 resolves slot +0x20 to AudioManagerAndroid::Play at 0x9ef7cc; relocation 0x1d28050 resolves slot +0x90 to AudioManagerAndroid::SetVol at 0x9f1030. The function never reads self. These are exact call identities for Android, not a guarantee for all derived audio managers.

## 3. WorldRenderer::FindMusic(bool)

Entry 0xd6be68, 508 bytes (0x1fc), end 0xd6c064. The self argument is unused. Reads width and height from GameLogicComponent::GetTileMap()+8 and +0xc; scans 14-row staves, each column, then each row within that staff. Returns the linear index of the staff's top-row column, not the individual note row.

```cpp
bool musicalBackground(uint16_t id) {
    return (id>=412 && id<=426) || id==4192 || id==5370 ||
           id==4634 || id==4635 || id==4636 || id==4637 ||
           id==4638 || id==4640 || id==4642 ||
           (id>=5726 && id<=5730) || (id>=6030 && id<=6034) ||
           (id>=6808 && id<=6812) || (id>=7218 && id<=7222) ||
           (id>=10528 && id<=10532) || (id>=10828 && id<=10832);
}
int FindMusic(bool last) {
    int width=GetGameLogic()->GetTileMap()->I32(8);
    int height=GetGameLogic()->GetTileMap()->I32(12);
    int result=-1;
    for (int y=0;y<height;y+=14)
        for (int x=0;x<width;++x)
            for (int row=y;row<height && row<y+14;++row) {
                Tile* t=GetGameLogic()->GetTileMap()->GetTileSafe(x,row);
                bool found=musicalBackground(t->U16(6));
                if (!found) {
                    auto* info=GetItemInfoManager()->PTR(8)+1136*t->U16(4);
                    found=info->I32(4)==99 && t->PTR(0x28) &&
                          t->PTR(0x28)->I32(0x34)>=1;
                }
                if (found) {
                    result=y*width+x;
                    if (!last) return result;
                }
            }
    return result;
}
```

Evidence d6be88–d6bea8 dimensions; d6beb8–d6bef4 staff and column loops; d6befc–d6bfd0 background predicate (bit mask 0x15f for 4634..4642); d6bfd4–d6c010 alternative foreground-item predicate; d6c014–d6c040 scan advance and return. Item table stride 0x470. No null check on GetTileSafe return or bounds check on item index occurs here. High-level loop assumes normal positive dimensions with no 32-bit overflow. The first matching note short-circuits for false; for true the scan continues even after finding another note in the same staff column.

## 4. WorldRenderer::CalculateSongEnds()

Entry 0xd6c064, 220 bytes (0xdc), end 0xd6c140.

```cpp
I32(0x164)=FindMusic(false);
if (I32(0x164)!=-1) {
    I32(0x168)=FindMusic(true);
    if (I32(0x15c)==-1) {
        I32(0x160)=I32(0x164);
        I32(0x15c)=I32(0x164);
    }
} else {
    I32(0x15c)=I32(0x160)=-1;
    memset(self+0x3eec,0,0x70);
}
Tile* t=PTR(8)->PTR(0x180);
if (t && t->IsLock() && t->PTR(0x28)) {
    int index=t->PTR(0x28)->GetNegativeIDOfAccess();
    if (index==-1) F32(0x174)=0.15f;
    else {
        int value=t->PTR(0x28)->GetIDOfPersonWithAccessToLock(index);
        F32(0x174)=-60.f/(float(value)*4.f);
    }
}
```

Evidence d6c070–d6c0cc first/last indices and 112-byte clear; d6c0d0–d6c130 lock/extra lookup and interval assignment. Constants at 0x17f4060 = -60.f, 0x17e4b04 = 0.15f. No zero-divisor guard. The call at d6c08c does not reload x0 after the first FindMusic; this is consistent with the fact that the target never reads the self argument. Preserve that observation rather than treating it as a new pointer. The conceptual method notation here expresses intended behavior without asserting standard ABI for the second call. Interpretation as negative stored BPM is plausible but requires inspecting TileExtra access methods. If no note exists, the last index at 0x168 is not explicitly cleared by this function.

## 5. AudioManagerAndroid::SetVol(unsigned long,float)

Entry 0x9f1030, 260 bytes (0x104), end 0x9f1134.

```cpp
if (handle==U64(0x20)) {
    virtual_SetMusicVol(gain);
    return;
}
if (handle==0) return;
if (handle==UINT64_MAX) {
    F32(0x68)=gain;
    virtual_SetMusicVol(F32(0x38));
    return;
}
env=GetJavaEnv();
if (!env) return;
cls=env->FindClass(GetAndroidMainClassName());
mid=env->GetStaticMethodID(cls,"sound_set_vol","(IFF)V");
double scaled=double(F32(0x68)*gain);
env->CallStaticVoidMethod(cls,mid,int32_t(handle),scaled,scaled);
```

Evidence 9f1048–9f109c: music channel equality precedes zero and all-ones sentinel checks, slot +0xb8 tailcall. 9f10a0–9f111c: JNI FindClass, GetStaticMethodID and variadic invocation; duplicate double-precision scaled float in d0/d1. No null checks for class/method IDs here. Strings at 0x17e14c5 and 0x17e14d3. Relocation at 0x1d28078 resolves +0xb8 to SetMusicVol. Handle truncated to low 32 bits for Java.

## 6. AudioManagerAndroid::SetMusicVol(float)

Entry 0x9f1134, 188 bytes (0xbc), end 0x9f11f0.

```cpp
if (IsMainMenuMusic()) gain*=F32(0x50);
F32(0x38)=gain;
env=GetJavaEnv();
if (!env) return;
cls=env->FindClass(GetAndroidMainClassName());
mid=env->GetStaticMethodID(cls,"music_set_volume","(F)V");
env->CallStaticVoidMethod(cls,mid,double(gain*F32(0x68)));
```

Evidence 9f1150–9f1160 main-menu multiplier and stored volume; 9f1164–9f11d8 Java bridge. Strings at 0x17e1546 and 0x17e1557. C vararg promotion explains conversion to double. The function does not clamp gain or check class/method IDs. Storage at 0x38 is updated even if Java environment is absent.

## Layout evidence and remaining work

| Object | Offset | Recovered evidence |
|---|---:|---|
| BaseApp | 0x1e8 | signed millisecond delta |
| WorldRenderer | 0x15c / 0x160 | current column / copied previous column |
| WorldRenderer | 0x164 / 0x168 | first / last detected music column |
| WorldRenderer | 0x16c / 0x170 / 0x174 | elapsed phase / rescan countdown / interval |
| WorldRenderer | 0x3eec | 112-byte zeroed region when no music found |
| World | 0x180 | candidate lock tile pointer |
| Tile | 0x4 / 0x6 | foreground / background 16-bit item IDs (inferred from use) |
| Tile | 0x28 | extra pointer |
| AudioManagerAndroid | 0x20 / 0x38 | music channel / stored music volume |
| AudioManagerAndroid | 0x50 / 0x68 | main-menu gain multiplier / overall volume multiplier |

No new QoL code or hook is added. Next: inspect AdvanceSong and the native Play/Preload bodies. Verification status: disassembly and relocation evidence inspected; C++ type recovery and runtime equivalence remain open. No Ghidra output claimed.
