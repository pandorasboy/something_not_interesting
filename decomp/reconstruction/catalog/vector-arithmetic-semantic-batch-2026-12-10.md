# CL_Vec2 arithmetic semantic batch — 2026-12-10

## Provenance

- Authorized ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.
- Candidate catalog: run 50, workflow run `48476731125`, artifact `16367318513`.
- Native/compiled semantic replay: workflow run 2, run ID `48498764290`, artifact `16380630048`.
- Semantic replay artifact digest: `sha256:4096645487a2f61c7dbbbe9590e98d99bdd634a967e593ccaaf652d12d950787`.
- Source commits: `0a760e75068b23aa8d5293d0475e2140781c1daf` and conservative signature-scope correction `4f5a777ed82b47fc506c16bd1eff857d24f476fe`.

The workflow re-hashed the exact ELF, checked each symbol name and extent against the run-50 candidate catalog, extracted the exact original bytes, and checked the pinned instruction words. The evidence table records each original-body SHA-256.

## Promoted semantic models

| ELF VA | Native function | Extent | Semantic model | Native cases |
|---|---|---:|---|---:|
| `00a04dac` | `CL_Vec2<double>::dot(CL_Vec2 const&, CL_Vec2 const&)` | 24 | `VectorArithmeticModel::dot` | 16 |
| `00a05014` | `CL_Vec2<double>::dot(CL_Vec2 const&) const` | 24 | `VectorArithmeticModel::dot` | 16 |
| `00a0521c` | `CL_Vec2<double>::operator*(CL_Vec2 const&) const` | 24 | `VectorArithmeticModel::componentwise_multiply` | 16 |
| `00a04b10` | `CL_Vec2<float>::operator*=(CL_Vec2 const&)` | 32 | `VectorArithmeticModel::multiply_assign` | 16 |
| `00a051ec` | `CL_Vec2<double>::operator*=(CL_Vec2 const&)` | 32 | `VectorArithmeticModel::multiply_assign` | 16 |

**80/80** original-instruction execution fixtures passed, followed by **80/80** compiled C++ comparisons. The semantic unit test suite also passed in Actions run 172.

## Exact semantic scope

- Dot product preserves the original order: two separately rounded multiplications followed by addition.
- Component-wise multiplication produces the two component results.
- Multiply-assignment mutates the two destination components in the original instruction order. Its source-level return type is deliberately not inferred.
- FPCR is zero. Inputs and outputs are finite normal values or signed zeros. Only cumulative FPSR.IXC is admitted.
- For scalar dot, only the low D0 result is part of the checked return value; the unused high half is not asserted.
- Memory read/write sets, unchanged GPRs, SP, NZCV and FPCR, exact instruction trace, guard bytes and FPSR restrictions were checked.

These are named semantic reconstructions. **No general machine lift was promoted and machine-lift coverage credit is zero.** The models do not assert the original class layout, calling convention, aggregate ABI, ownership, or behavior outside the guarded FP domain.
