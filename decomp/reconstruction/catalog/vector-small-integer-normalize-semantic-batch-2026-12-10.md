# CL_Vec2 byte and short normalize semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 61, workflow run `48510110886`, artifact `16387550089`.
- Native/compiled replay: workflow run 1, run ID `48510963303`, artifact `16387265178`.
- Artifact digest: `sha256:eeb50d6cb0047bfcb4d25f3aa96fdb5c33b4074a3b18db2848ad8295c3b71130`.
- Implementation commit: `811711a967ebd87517b85391c10b0a6576b18387`.

The replay re-hashed the authorized ELF, checked exact catalog candidates, dynamic symbol extents and instruction words, executed each original AArch64 body under Unicorn, and verified the finite path, stack preservation, input memory access sets, guard bytes, GPR/SP/NZCV state, FPCR and permitted FPSR flags. Compiled C++ output comparisons passed for every fixture.

## Promoted semantic models

| Native function | ELF VA | Extent | Native cases | Compiled comparisons |
|---|---|---:|---:|---:|
| `CL_Vec2<unsigned char>::normalize()` | `00a0163c` | 116 | 16 | 16 |
| `CL_Vec2<char>::normalize()` | `00a01e98` | 116 | 16 | 16 |
| `CL_Vec2<unsigned short>::normalize()` | `00a026f4` | 116 | 16 | 16 |
| `CL_Vec2<short>::normalize()` | `00a02f7c` | 116 | 16 | 16 |
| **Total** | | | **64** | **64** |

**64/64** original-body executions and **64/64** compiled C++ output comparisons passed.

## Exact semantic scope

- The byte overloads use `LDRB` for both lanes, including the native `char` specialization. Both are modeled as unsigned-byte components.
- The unsigned-short overload uses `LDRH`; the signed-short overload uses `LDRSH`.
- Each computes 32-bit component squares and sum, converts with `SCVTF` to binary32, widens to binary64, takes `FSQRT`, adds binary64 0.5 and converts to a 32-bit divisor.
- A zero divisor preserves the original component bytes and performs no component stores.
- A nonzero divisor uses `UDIV` for byte/unsigned-short and `SDIV` for signed-short, then stores the low 8- or 16-bit results.
- Fixtures constrain the square/sum to be wrap-safe and at most 2^24. The NaN-only external sqrt fallback is not executed. Native FPSR is constrained to IXC only; host C++ FPSR equivalence is not claimed.

These are named semantic source models only. **No machine-lift coverage credit is added.** Original object layout, calling convention and ABI remain unclaimed.
