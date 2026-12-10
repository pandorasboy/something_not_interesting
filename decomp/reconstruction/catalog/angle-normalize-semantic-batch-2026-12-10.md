# CL_Angle normalization semantic batch — 2026-12-10

The named source models for `CL_Angle::normalize()` and `CL_Angle::normalize_180()` passed exact-body native replay and compiled C++ comparison on the hash-pinned ELF (`594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`). Runs `48591268591` and `48591295895` passed; the regression run `48591267813` passed as well.

The successful native artifact is run `48591268591`, artifact `16427081206`, ZIP SHA-256 `d9b020a435ecf6ad63ce0be192820ef30ad9d9e6a8d9beb92c4b475907642cad`. Its fixture TSV SHA-256 is `024959953fdb02548bf495b701ab25f818aaa620b0927691508b52839aeeb384`; the compiled runner reports `104 native/compiled CL_Angle normalization cases passed`.

| Method | ELF VA | Extent | Exact body SHA-256 | Model | Cases |
|---|---:|---:|---|---|---:|
| `normalize` | `0x009f1530` | 80 bytes | `f5a238ea65daf40cf3ba6686edaaada3d2aa6b90ba8668773e9228e0191a5f9b` | `AngleNormalizeModel::normalize` | 52 |
| `normalize_180` | `0x009f1580` | 108 bytes | `39ad2a2cee9e51fb82eb09c07014d9f9008e95bbeb4d8ddc95564e173a3a8bfb` | `AngleNormalizeModel::normalize_180` | 52 |

Each method was executed for the same 26 finite binary32 angle values (including both signed zeros), with two register/stack seeds. `FPCR=0`; the admitted status domain is cumulative `FPSR.IXC` only. The model widens the binary32 angle and the widened binary32 period to binary64 for `fmod`, narrows the remainder to binary32, then applies the decoded conditional adjustment. Both methods execute their float addition candidates unconditionally before conditional select, so discarded candidates can still set IXC. `normalize_180` first conditionally adds one period for a negative remainder, then conditionally adds the negative period when the value exceeds the binary32 π literal.

The replay executed the exact method bodies and exact 16-byte `.plt` stub. The stub's GOT slot is `0x01de1d58`, backed by JUMP_SLOT relocation type 1026, symbol index 41628, undefined import `fmod`, addend 0. The import was redirected to a bounded synthetic binary64 `fmod` callback only after that identity was verified. Each case made one callback, read and wrote object bytes 0–3, and followed a 24-instruction (`normalize`) or 31-instruction (`normalize_180`) trace including the PLT stub. Both methods returned the original `this` pointer in X0; final S0 matched the stored binary32 result. Two replay seeds returned their respective input pointer values.

This records named semantic models and bounded native oracle coverage only. It adds no machine-lift coverage and does not claim full class layout, process-loader behavior, or behavior outside the listed finite angle grid and FP domain. Implementation and fixture protocol are in [the C++ model](../include/gt403/angle_normalize.hpp), [the bounded replay runner](../semantic/angle_normalize.py), and [the compiled comparison](../tests/angle_normalize_native.cpp).
