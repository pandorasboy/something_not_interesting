# Bulk native leaf reconstruction

This is a deliberately conservative independent source-generation stage. It reads the SHA-256-verified original ELF, not pseudocode. It selects distinct dynamic function symbol starts in .text with identical alias sizes, no interior dynamic symbol starts, 4–64 byte aligned extents and a terminal RET X30. Every other instruction must match a supported integer MOV, non-flag-setting arithmetic/logical/shift/bitfield instruction, division, multiply-add, or supported no-writeback integer memory access. Unknown instructions are rejected, not stubbed.

The generated C++17 functions operate on explicit x0–x17 registers and a memory abstraction. They reproduce the supported instruction effects on a successful normal return, including 32-bit zero extension and little-endian accesses. They are **not** native classes or ABI-compatible functions. RET-only entries leave modeled registers unchanged; this does not assert a return type. Memory exceptions, alignment faults, timing, concurrency, volatile behavior and hidden entry points are not established. Symbol ranges do not prove all control-flow boundaries; use additional evidence before promotion to named source.

The manifest records ELF virtual address, original mangled aliases, extent, instruction words and decoded operations. Generated fixtures compare the compiled C++ against a Python instruction-effect reference for two deterministic input states per function. These are translation-consistency tests. A separate Unicorn oracle runs the exact original symbol words against two deterministic native register states; it reports verified and skipped cases separately. It is an independent check of modeled instruction effects, not a test of native C++ ABI or complete game behavior. Counts are separate from manually reconstructed native function behaviors and must not be added without deduplicating addresses.

Run with an authorized local copy of the exact library:

    python3 decomp/reconstruction/leaf/lift.py --elf /path/to/libgrowtopia.so --out /tmp/gt403-leaf-source
    cmake -S /tmp/gt403-leaf-source -B /tmp/gt403-leaf-build
    cmake --build /tmp/gt403-leaf-build --parallel 2
    ctest --test-dir /tmp/gt403-leaf-build --output-on-failure

GitHub Actions uses the existing authorized URL secret and publishes only the generated source, manifest, and coverage report; it never uploads the original library. Existing baseline artifacts and native sources remain unchanged.


The current decoder also supports the read-only `MRS Xt, TPIDR_EL0` encoding. Its value is an explicit extra fixture state, separate from the architectural GP register file. Native oracle cases initialize the Unicorn system register to two deterministic thread-pointer contexts; this is not a claim about the process's real Android TLS layout, any reserved offset, stack guards, or concurrency. `MSR TPIDR_EL0` and other system-register accesses remain unsupported.


`LDAR` and `LDAXR` byte/halfword/word/doubleword loads are represented as ordinary reads for deterministic single-threaded fixtures. The exclusive monitor and acquire ordering across concurrent threads are not modeled; `STXR`/`STLXR` remain unsupported. Therefore this support does not establish atomic read-modify-write or concurrent runtime semantics.
