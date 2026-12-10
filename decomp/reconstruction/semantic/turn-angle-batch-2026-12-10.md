# TurnAngleToward_Degrees bounded semantic replay

The candidate model at `TurnAngleModel::turn_toward` is tested against the exact original 148-byte body at ELF VA `0xa55e6c`. The runner hash-gates the authorized ELF, verifies the exact function extent and instruction digest, reads immutable constants only from non-relocated read-only ELF bytes, and checks the observed memory accesses during replay.

The replay covers 5,184 executions from current and target angles around negative, positive, and wrap boundaries, eight nonnegative finite step values, and two independent image biases. It admits finite normal binary32 values and signed zero under FPCR 0. It bounds each original execution to 8,192 instructions and records the FP status, trace length, exact pointer read/write byte sets, and immutable read addresses.

The compiled C++ candidate now passes all 5,184 saved exact native fixtures locally. The selected grid does not claim arbitrary binary32 inputs, unusual FP environments, caller-specific object state, or full ABI behavior. The exact body computes `target-current`, takes its absolute value, and selects the smaller of that distance and the step. Distances below 180 use the direct signed step branch. At and above 180, the `current <= target` path subtracts the step and adds 360 once if the result is negative; the other path adds the step and repeatedly subtracts 360 while the result is at least 360. Replay preserves the full result and write set.

## Replay attempt history

Actions run `48581533824` fetched and hash-checked the authorized ELF but stopped before generating fixtures. The first harness version recreated Unicorn for the second image bias but then reused that machine for the next first-bias case, leaving the pointer page unmapped. The harness now creates and maps a fresh machine for every execution. This run provides no semantic pass/fail evidence for the candidate C++ model.

Actions run `48581961911` generated all 5,184 native fixtures and three observed read/write-set shapes. Compiled comparison failed on the first fixture because the first candidate normalized an unchanged angle from `-721` to `[0,360)`. The runner was enhanced to print expected and actual bit patterns on mismatch.

Actions run `48582366513` failed at `current=-721`, `target=-360`, `step=0`: native produced `-361` while the candidate returned `-721`. The exact cached machine lift clarified that, on this large-delta branch, a negative result is adjusted once after subtracting the step; the positive branch wraps repeatedly. The next candidate matched all 5,184 rows from that native fixture locally; an Actions replay is queued to reproduce the comparison from the hash-gated ELF.
