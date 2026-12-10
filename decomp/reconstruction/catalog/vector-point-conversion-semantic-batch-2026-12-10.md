# CL_Vec2 integer point-conversion semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Source catalog: run 52, workflow run `48501902653`, artifact `16380423565`.
- Native/compiled replay: workflow run 2, run ID `48502771935`, artifact `16381240410`.
- Artifact digest: `sha256:e89fc0ee826f03645594a536268af473e226d9e3ed3bf3a0feb4bb26f93b3476`.
- Implementation commit: `b68415d31c72ac71c3c1def197b8fbd9cc5265bc`.

The workflow re-hashed the authorized ELF, checked each exact run-52 catalog symbol and extent, executed the original AArch64 instruction bodies under Unicorn, and compared the resulting destination bytes with compiled C++ fixtures. It also checked exact memory accesses, guard bytes, the final W8 conversion result, GPR/SP/NZCV state, FPCR and permitted FPSR flags.

## Promoted semantic models

| Output type | Source point | Functions | Native cases |
|---|---|---:|---:|
| `int32` | float / double | 2 | 32 |
| `uint32` | float / double | 2 | 32 |
| `int16` | float / double | 2 | 32 |
| `uint16` | float / double | 2 | 32 |
| `int8` | float / double | 2 | 32 |
| `uint8` | float / double | 2 | 32 |
| **Total** | | **12** | **192** |

**192/192** original-body execution fixtures passed and **192/192** compiled C++ output comparisons passed. The CMake semantic test suite also passed (Actions run 182).

## Exact semantic scope

- Each component adds binary32 or binary64 0.5 in the original source precision, then applies floor via FCVTMS or FCVTMU.
- The original store width is retained: 32-bit, 16-bit, or 8-bit per component.
- The unsigned 32-bit overloads use FCVTMU; the other overloads use FCVTMS followed by their native store width.
- Fixtures stay inside the exact destination range. Native saturation behavior and out-of-range conversion cases are excluded.
- Inputs and biased intermediates are finite normal values or signed zeros. FPCR=0; only FPSR.IXC is admitted. FPSR was checked in native emulation but is not compared against host C++ conversion flags.
- No original object layout, class ABI, constructor calling convention, or behavior for NaN, infinity, subnormal or non-default FPCR inputs is claimed.

These are named semantic source models only. **No machine-lift coverage credit is added.**
