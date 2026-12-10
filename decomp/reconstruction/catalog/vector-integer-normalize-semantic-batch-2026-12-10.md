# CL_Vec2 signed and unsigned integer normalize semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 59, workflow run `48509167061`, artifact `16383744445`.
- Native/compiled replay: workflow run 1, run ID `48509876226`, artifact `16386210278`.
- Artifact digest: `sha256:25def38bdc8521d4de4faead4c3867cc01ef64cb88c52bd46da825c05ea57f8b`.
- Implementation commit: `a3d3c1f94f7f66d20a96bfe77ed6fa9a23d6f905`.

The replay re-hashed the authorized ELF, checked each run-59 candidate name, symbol extent and exact instruction words, executed the original AArch64 bodies under Unicorn, and checked branch traces, input/stack read-write sets, guard bytes, working GPRs, SP/NZCV, FPCR and permitted FPSR flags. Compiled C++ output comparisons passed for all fixtures.

## Promoted semantic models

| Native function | ELF VA | Extent | Native cases | Compiled comparisons |
|---|---|---:|---:|---:|
| `CL_Vec2<unsigned int>::normalize()` | `00a03818` | 104 | 16 | 16 |
| `CL_Vec2<int>::normalize()` | `00a03f3c` | 104 | 16 | 16 |
| **Total** | | | **32** | **32** |

**32/32** original-body executions and **32/32** compiled C++ output comparisons passed.

## Exact semantic scope

- Both bodies compute 32-bit component squares and sum, convert the sum to binary32 with `UCVTF` for unsigned int or `SCVTF` for signed int, widen to binary64, take `FSQRT`, add binary64 0.5 and convert to a 32-bit divisor with `FCVTMU` or `FCVTMS`.
- A zero divisor preserves the original two components and performs no vector store.
- A nonzero divisor triggers `UDIV` for unsigned int or `SDIV` for signed int, followed by a two-lane store.
- Inputs are bounded so the 32-bit square/sum does not overflow and the sum is at most 2^24, making the binary32 conversion exact.
- The NaN-only external `sqrt@plt` fallback is not executed. Native FPSR is constrained to IXC only; host C++ FPSR equivalence is not claimed.

These are named semantic source models only. **No machine-lift coverage credit is added.** Original object layout, calling convention and ABI remain unclaimed.
