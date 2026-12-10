# CL_Vec2 integer distance semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 56, workflow run `48506800020`, artifact `16384846038`.
- Native/compiled replay: workflow run 2, run ID `48507715281`, artifact `16383488067`.
- Artifact digest: `sha256:6ddcd8022b21e15434069859e06a3ef174e9434317799c5a83d2871cefc579c3`.
- Implementation commit: `f075efca7a9faf5b57529d051b644dfb9f54d5d3`.

The workflow re-hashed the authorized ELF, checked each run-56 candidate name, symbol extent and exact instruction words, executed the original AArch64 body under Unicorn, and checked the finite branch path, memory reads, guard bytes, GPR/SP/NZCV state, FPCR and permitted FPSR flags. Compiled C++ output comparisons passed for every fixture.

## Promoted semantic models

| Native overload | ELF VA | Extent | Native cases | Compiled comparisons |
|---|---|---:|---:|---:|
| `CL_Vec2<int>::distance()` | `00a04360` | 76 | 16 | 16 |
| `CL_Vec2<unsigned int>::distance()` | `00a03c30` | 76 | 16 | 16 |
| `CL_Vec2<short>::distance()` | `00a03454` | 100 | 16 | 16 |
| `CL_Vec2<unsigned short>::distance()` | `00a02b9c` | 100 | 16 | 16 |
| `CL_Vec2<char>::distance()` | `00a02308` | 96 | 16 | 16 |
| `CL_Vec2<unsigned char>::distance()` | `00a01aac` | 96 | 16 | 16 |
| **Total** | | | **96** | **96** |

**96/96** original-body executions and **96/96** compiled C++ output comparisons passed.

## Exact semantic scope

- The 32-bit overloads load two 32-bit lanes, subtract in 32-bit lanes, convert using `SCVTF` for signed int or `UCVTF` for unsigned int, square each lane in binary32, and pairwise-add in binary32.
- The 16-bit overloads load/sign-extend or zero-extend both lanes, subtract in 32-bit lanes, use signed binary32 conversion, square and pairwise-add in binary32.
- The byte and char overloads use `LDRB`, subtract each lane as a 32-bit integer, convert signed deltas to binary32, square and add in binary32.
- All six widen the binary32 sum to binary64, execute `FSQRT`, add binary64 0.5, then convert to W0. The unsigned-int overload uses `FCVTMU`; the others use `FCVTMS`.
- Fixture deltas are bounded to +/-2048. Unsigned 32-bit subtract-underflow/wrap, larger deltas and all integer wrap cases are excluded.
- The native NaN-only external `sqrt@plt` fallback is not executed. Inputs/intermediates are finite under FPCR=0. Native FPSR is constrained to IXC only; host C++ FPSR equivalence is not claimed.

These are named semantic source models only. **No machine-lift coverage credit is added.** Original object layout, calling convention and ABI remain unclaimed.
