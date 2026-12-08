# Manual batch 001 — Android audio and world renderer

Input identity: see [STATUS.md](../STATUS.md). Evidence obtained with llvm-objdump -d --start-address=... --stop-address=... on the supplied AArch64 ELF. Addresses are ELF virtual addresses, not ASLR process pointers. ARM64 x0 is the incoming this pointer for these member functions; x1 is the first integer/pointer argument. Pseudocode expresses effects only; exact return types are not encoded by ordinary Itanium C++ symbol names. Not compilable drop-in source; no runtime test performed.

| Symbol | VA | Size | Instruction evidence | Recovered behavior |
|---|---:|---:|---|---|
| AudioManagerAndroid::Init() | 0x9ee298 | 8 | 320003e0 orr w0,wzr,#1; d65f03c0 ret | Returns integer/boolean bit value 1. No object access. |
| AudioManagerAndroid::SetPriority(unsigned long,int) | 0x9f11f0 | 4 | d65f03c0 ret | No side effects; return register unchanged. |
| AudioManagerAndroid::GetMusicChannel() | 0x9f0974 | 8 | f9401000 ldr x0,[x0,#0x20]; d65f03c0 ret | Returns 64-bit value stored at this+0x20. Handle/pointer type unverified. |
| AudioManagerAndroid::GetMemoryUsed() | 0x9f0d38 | 8 | 2a1f03e0 mov w0,wzr; d65f03c0 ret | Returns zero, with x0 zero-extended. |
| AudioManagerAndroid::Update() | 0x9f08b8 | 4 | d65f03c0 ret | No side effects; return register unchanged. |
| WorldRenderer::GetTileMap() | 0xd67c94 | 12 | f9400408 ldr x8,[x0,#8]; 9101e100 add x0,x8,#0x78; d65f03c0 ret | Loads world-like pointer at this+8, returns its address plus 0x78; no null check. |
| WorldRenderer::SetWorld(World*) | 0xd82a30 | 8 | f9000401 str x1,[x0,#8]; d65f03c0 ret | Stores incoming World* at this+8. |
| WorldRenderer::CheckTileItemAndForceToAlwaysAnimate(Tile*) | 0xd854e0 | 4 | d65f03c0 ret | No side effects; return register unchanged. |
| WorldRenderer::OnPostUIRender(CL_Vec2<float>) | 0xd80788 | 4 | d65f03c0 ret | No side effects; return register unchanged. |

## Recovered layout evidence

- WorldRenderer +0x08: World* (strong evidence from SetWorld argument and GetTileMap load).
- World +0x78: address returned by GetTileMap, likely embedded map field; type and extent unverified.
- AudioManagerAndroid +0x20: 64-bit value returned by GetMusicChannel; type and ownership unverified.
- No calls or branches other than return appear in these nine symbol extents. Incoming argument registers may remain unchanged in empty methods; do not infer a semantic return value.

## Pseudocode

```cpp
// Illustrative recovered effects, not original declarations.
Init()                         => 1
SetPriority(handle, priority)  => no_op
GetMusicChannel(self)          => load_u64(self + 0x20)
GetMemoryUsed()                => 0
Update()                       => no_op
GetTileMap(self)               => load_pointer(self + 8) + 0x78
SetWorld(self, world)          => store_pointer(self + 8, world)
CheckTileItemAndForceToAlwaysAnimate(tile) => no_op
OnPostUIRender(vec)            => no_op
```

Status: instruction evidence verified; ABI declarations and runtime integration not verified. Next: inspect the five larger functions listed in STATUS.md.
