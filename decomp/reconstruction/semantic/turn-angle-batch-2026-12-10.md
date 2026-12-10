# TurnAngleToward_Degrees bounded semantic replay

The candidate model at `TurnAngleModel::turn_toward` is tested against the exact original 148-byte body at ELF VA `0xa55e6c`. The runner hash-gates the authorized ELF, verifies the exact function extent and instruction digest, reads immutable constants only from non-relocated read-only ELF bytes, and checks the observed memory accesses during replay.

The replay covers 5,184 executions from current and target angles around negative, positive, and wrap boundaries, eight nonnegative finite step values, and two independent image biases. It admits finite normal binary32 values and signed zero under FPCR 0. It bounds each original execution to 8,192 instructions and records the FP status, trace length, exact pointer read/write byte sets, and immutable read addresses.

A successful compiled comparison is required before this batch can be promoted. The selected grid does not claim arbitrary binary32 inputs, unusual FP environments, caller-specific object state, or full ABI behavior.

## Replay attempt history

Actions run `48581533824` fetched and hash-checked the authorized ELF but stopped before generating fixtures. The first harness version recreated Unicorn for the second image bias but then reused that machine for the next first-bias case, leaving the pointer page unmapped. The harness now creates and maps a fresh machine for every execution. This run provides no semantic pass/fail evidence for the candidate C++ model.

Actions run `48581961911` generated all 5,184 native fixtures and three observed read/write-set shapes. Compiled comparison failed on the first fixture because the candidate normalized an unchanged angle from `-721` to `[0,360)`, while native preserves the current value when the wrapped delta or maximum step is zero. The model now returns the original current value on those guards. The runner also prints expected and actual bit patterns for the first mismatch.

Actions run `48582366513` then failed at `current=-721`, `target=-360`, `step=0`: native produced `-361` while the candidate returned `-721`. This shows zero step can still apply one range correction when the wrapped delta is nonzero. The model now corrects by at most one full turn across `[-360,360]`, and only returns early for a zero wrapped delta. This correction remains provisional until the grid passes.
