# TurnAngleToward_Degrees bounded semantic replay

The candidate model at `TurnAngleModel::turn_toward` is tested against the exact original 148-byte body at ELF VA `0xa55e6c`. The runner hash-gates the authorized ELF, verifies the exact function extent and instruction digest, reads immutable constants only from non-relocated read-only ELF bytes, and checks the observed memory accesses during replay.

The replay covers 5,184 executions from current and target angles around negative, positive, and wrap boundaries, eight nonnegative finite step values, and two independent image biases. It admits finite normal binary32 values and signed zero under FPCR 0. It bounds each original execution to 8,192 instructions and records the FP status, trace length, exact pointer read/write byte sets, and immutable read addresses.

A successful compiled comparison is required before this batch can be promoted. The selected grid does not claim arbitrary binary32 inputs, unusual FP environments, caller-specific object state, or full ABI behavior.
