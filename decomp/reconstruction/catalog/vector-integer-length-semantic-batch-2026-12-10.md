# CL_Vec2 integer length semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 54, workflow run `48505306152`, artifact `16383900691`.
- Native/compiled replay: workflow run 2, run ID `48506502540`, artifact `16383372028`.
- Artifact digest: `sha256:208a6b348f955bf2c63739ab1f51665173f584862a0ab624510830e18ac0b2ba`.
- Implementation commit: `e4449a6234ea8120ceab4f166f476281e66a3d0f`.

The replay re-hashed the authorized ELF, checked the run-54 candidate name, dynamic symbol extent and exact instruction words, executed each original AArch64 body under Unicorn, and checked the finite path, memory read set, guard bytes, GPR/SP/NZCV state, FPCR and permitted FPSR flags. The compiled C++ runner compared the return value for every fixture.

## Promoted semantic models

| Native overload | ELF VA | Extent | Native cases | Compiled comparisons |
|---|---|---:|---:|---:|
| `CL_Vec2<int>::length()` | `00a0421c` | 68 | 16 | 16 |
| `CL_Vec2<unsigned int>::length()` | `00a03aec` | 68 | 16 | 16 |
| `CL_Vec2<short>::length()` | `00a032e0` | 72 | 16 | 16 |
| `CL_Vec2<unsigned short>::length()` | `00a02a28` | 72 | 16 | 16 |
| `CL_Vec2<char>::length()` | `00a021b0` | 72 | 16 | 16 |
| `CL_Vec2<unsigned char>::length()` | `00a01954` | 72 | 16 | 16 |
| **Total** | | | **96** | **96** |

**96/96** original-body executions and **96/96** compiled C++ output comparisons passed.

## Exact semantic scope

- All six bodies use 32-bit `MUL`/`MADD` for the sum of component squares.
- The unsigned-int overload uses `UCVTF`; the other five use `SCVTF`. Each converts to binary32, widens to binary64, performs `FSQRT`, adds binary64 0.5 and converts to W0 with `FCVTMS` or `FCVTMU`.
- The char and unsigned-char overloads both use `LDRB`, so this bounded model treats both as unsigned-byte lanes.
- Inputs are constrained so the 32-bit square/sum does not overflow and the sum is at most 2^24, making the binary32 integer conversion exact.
- The native NaN-only external `sqrt@plt` fallback is not executed. Inputs and intermediates remain finite and nonnegative under FPCR=0.
- Native FPSR was constrained to IXC only; comparison against host C++ FPSR is deliberately not claimed for integer conversion.

These are named semantic source models only. **No machine-lift coverage credit is added.** Original object layout, calling convention and ABI remain unclaimed.
