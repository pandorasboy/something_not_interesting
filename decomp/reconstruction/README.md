# Growtopia 4.03 reconstruction — semantic batch 001

This independent C++17 library translates assembly-backed notes into buildable semantic models. It is not the original source, an ABI-compatible replacement library, a complete Android application, or a claim of behavioral equivalence. The original ELF and raw Ghidra exports are not included. QoL source and existing reconstruction headers remain untouched.

## Build and test

```sh
cmake -S decomp/reconstruction -B build/reconstruction -DCMAKE_BUILD_TYPE=Release
cmake --build build/reconstruction
ctest --test-dir build/reconstruction --output-on-failure
```

The fixtures exercise branch order, volume sentinels, signed handle conversion, state updates without JNI, menu attenuation, staff scanning order, item predicates, first/last column updates, tempo and cleared state. They are derived from the manual notes, not differential tests against the ELF. Host tests do not establish AArch64 ABI or JNI integration.

## Evidence and scope

Input SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`. Ghidra base is 0x100000. Addresses below are ELF VAs. Sources: [batch 001](../manual/audio-renderer-001.md), [batch 002](../manual/audio-renderer-002.md). No fresh disassembly was examined for this batch.

| Native entry | ELF VA | Implemented semantic model |
|---|---|---|
| AudioManagerAndroid::Init | 0x9ee298 | returns true |
| AudioManagerAndroid::SetPriority | 0x9f11f0 | no-op |
| AudioManagerAndroid::GetMusicChannel | 0x9f0974 | 64-bit handle |
| AudioManagerAndroid::GetMemoryUsed | 0x9f0d38 | returns zero |
| AudioManagerAndroid::Update | 0x9f08b8 | no-op |
| AudioManagerAndroid::SetVol | 0x9f1030 | volume routing and scaling |
| AudioManagerAndroid::SetMusicVol | 0x9f1134 | menu gain and bridge dispatch |
| WorldRenderer::FindMusic | 0xd6be68 | staff scan and predicates |
| WorldRenderer::CalculateSongEnds | 0xd6c064 | song state and tempo |

All nine are semantic implementations with provisional C++ signatures. No native class size, offset, virtual slot or ownership is asserted by the model layout; the documented offsets identify evidence only. JNI class/method resolution and string lifetime are delegated to a bridge and not yet reproduced. Tile reads are value snapshots, not native pointer accesses; map/item bounds, concurrent changes and exceptional cases are not modeled. The float operations assume ordinary binary32 host semantics. No-op methods have no inferred return value.

## Next milestones

1. Preserve and inspect the actual Ghidra exports for AdvanceSong, Preload and Play; compare with ARM64 instructions before implementing.
2. Recover real class/struct layouts and dependency signatures; keep uncertain fields identified by offset.
3. Add Android AArch64 compilation and native fixture/differential tests against the authorized original.
4. Only promote independently verified components into an integrated replacement. Defer giant particle switch and probable PNG parser to their own modules.

## Recovery checkpoint

Run 48251230354 produced all seven shard archives and summary artifact 16262232972: 710/711 attempted; 708 C candidates plus one verified-target-set C candidate (Particle::Render, 296/296); one failed C export and one unattempted (ParticleEmitter::EmitParticle, native decompiler memory guard). Summary assertion correctly failed. Neither recovered instruction ranges nor C candidates are validated source. Keep baseline artifact 16220482986 and all shard artifacts intact. No rerun required to begin this semantic batch.
