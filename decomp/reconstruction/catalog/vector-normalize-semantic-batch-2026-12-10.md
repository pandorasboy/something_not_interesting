# CL_Vec2 float and double normalize semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 58, workflow run `48508021494`, artifact `16384572373`.
- Native/compiled replay: workflow run 1, run ID `48508858569`, artifact `16384887892`.
- Artifact digest: `sha256:11bf002988f62541f40256d44b8bcb6ccc61ca60a4e36913fcb0a31362d5af2f`.
- Implementation commit: `09fb96f49e81351ec1d080e69013730a73455ecc`.

The workflow re-hashed the authorized ELF, checked exact dynamic symbol extents and instruction words, executed each original AArch64 body under Unicorn, and verified stack save/restore, input read/write sets, zero-vector branch behavior, guard bytes, GPR/SP/NZCV state, FPCR and permitted FPSR flags. The compiled C++ runner compared both output component bit patterns.

## Promoted semantic models

| Native function | ELF VA | Extent | Native cases | Compiled comparisons |
|---|---|---:|---:|---:|
| `CL_Vec2<float>::normalize()` | `00a046c4` | 104 | 16 | 16 |
| `CL_Vec2<double>::normalize()` | `00a04d44` | 104 | 16 | 16 |
| **Total** | | | **32** | **32** |

**32/32** original-body executions and **32/32** compiled C++ output comparisons passed.

## Exact semantic scope

- Both bodies compute the two component squares separately, add in the source precision, then execute precision-specific `FSQRT`.
- The zero-magnitude path preserves the original component bits and performs no vector write.
- The nonzero path divides both components by the computed magnitude and stores the normalized vector.
- Fixtures include finite normal inputs and signed zeros, with finite normal/zero squared intermediates, magnitude and outputs under FPCR=0.
- The NaN-only external `sqrtf@plt`/`sqrt@plt` fallback is not executed. Infinity, NaN, subnormal, overflow/underflow and non-default FPCR cases are excluded.
- Native FPSR is constrained to IXC only; host C++ FPSR equivalence is deliberately not claimed.

These are named semantic source models only. **No machine-lift coverage credit is added.** Original object layout, calling convention and ABI remain unclaimed.
