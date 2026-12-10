# CL_Vec2 geometry semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 51, workflow run `48499518208`, artifact `16379496932`.
- Native/compiled replay: workflow run 6, run ID `48501624533`, artifact `16379209123`.
- Artifact digest: `sha256:5f739ddfe41dbe3bdd85ecfff398f7609a4c7768e28601d48ce7e1aff4caeef9`.
- Implementation commit: `aa5ac0b3f2b4ade5c8a4125634b3f5876a2535f9`.

The replay re-hashed the authorized ELF, checked each exact catalog symbol and extent, executed the original AArch64 instruction words under Unicorn, and emitted compiled C++ fixtures. The catalog builder now validates the artifact's symbol evidence, fixture counts, semantic model names, and per-body SHA-256 before promoting entries.

## Promoted semantic models

| ELF VA | Native function | Extent | Semantic model | Native cases |
|---|---|---:|---|---:|
| `00a04dc4` | `CL_Vec2<double>::round(CL_Vec2 const&)` | 32 | `VectorGeometryModel::round` | 16 |
| `00a04de4` | `CL_Vec2<double>::round()` | 32 | `VectorGeometryModel::round_in_place` | 16 |
| `00a0146c` | `CL_Vec2<double>::length() const` | 40 | `VectorGeometryModel::length` | 16 |
| `00a01494` | `CL_Vec2<float>::length() const` | 40 | `VectorGeometryModel::length` | 16 |
| `00a04634` | `CL_Vec2<float>::CL_Vec2(CL_Pointx<double> const&)` | 28 | `VectorGeometryModel::from_double_point` | 16 |

**80/80** original-body executions passed and **80/80** compiled C++ output comparisons passed. The CMake semantic test suite also passed (Actions run 179).

## Exact semantic scope

- Both round overloads perform double-to-float narrowing, add binary32 0.5, round each lane toward negative infinity, then widen to binary64. The first writes a result through the native indirect-result pointer; the second mutates its receiver. No ABI or return-type declaration is inferred.
- Both length overloads perform two separately rounded component squares, one addition, then square root. The self-compare/conditional branch confirms the native NaN fallback path; this batch verifies only the finite path and does not execute or model the external `sqrt`/`sqrtf` PLT fallback.
- The conversion constructor narrows both binary64 point components to binary32.
- For all targets, FPCR=0; inputs, intermediates and outputs are finite normal values or signed zeros. No subnormal, infinity, NaN, overflow, underflow, or alternate-rounding-mode behavior is claimed.
- FPSR.IXC was compared in compiled C++ for the 32 length and point-conversion cases. Round outputs were bit-compared; compiled FPSR comparison is deliberately not claimed for FRINTM because host floor exception signaling is not used as an oracle.
- Exact memory read/write sets, unchanged GPRs and SP, NZCV behavior, FPCR, permitted FPSR flags, instruction traces, and guard bytes were checked in native emulation.

These are named semantic reconstructions only. **No machine-lift coverage credit is added.** Original class layout, member offsets, object lifetime, calling convention, and aggregate ABI are not asserted.


## CL_Vec2 distance semantic replay

Two additional distance overloads were promoted after exact-ELF AArch64 emulation and compiled C++ replay:

| ELF VA | Native function | Extent | Native cases |
|---|---|---:|---:|
| `00a014bc` | `CL_Vec2<float>::distance(CL_Vec2<float> const&) const` | 44 bytes | 16 |
| `00a014e8` | `CL_Vec2<double>::distance(CL_Vec2<double> const&) const` | 52 bytes | 16 |

The model subtracts corresponding components, squares the differences, adds the squared values, and takes the square root. **32/32** original-body executions and **32/32** compiled C++ output comparisons passed, including FPSR.IXC comparison.

The native NaN-only external `sqrtf`/`sqrt` fallback is excluded. Inputs, intermediates and outputs are finite normal values or signed zeros under FPCR=0. No subnormal, infinity, overflow, underflow, alternate rounding mode, original object layout or ABI behavior is claimed. The two entries add no machine-lift coverage credit.

The combined geometry batch now contains seven functions and 112 replay cases. Distance evidence artifact: `16382701367`, workflow run `48504628916`, SHA-256 `3a43969811f19fed0dc19e774983dedae1696220cd855d1e67834e5eee0d6509`.
