# Terminal failure and recovery after frame reuse

The [E07-G5 driver](../../experiments/support/runner/e07_g5_p4.py) runs terminal and recovery checks under the reclaim and retain policies. Its `verify` action rechecks an existing run directory. A passing run writes `verification.json` with `status=PASS` after checking the expected terminal and the subsequent recovery. [G5 experiment and frame checks](../../experiments/e07-conditional-sharing/README.md#frame-reuse-fixture-validation)

The full five-scene quick matrix uses the byte-identical P2 canary BPA, under
the frozen common budget. This separate BPA adds root entries for terminal
checks; it does not replace or alter the P2 workload artifact.

Each entry first runs the complete ordinary graph and all P2 data/bss/actual
heap/stack canaries. The terminal schedule uses actual argument `3`:
A→B return, A→C return, A→B return, with 16 private-page touches per nonroot
activation. Only after this completed **Depth2 (N=3, D=2)** scene:

- `panic_after` invokes the real panic KCALL with error 77 (UserPanic).
- `fault_after` issues a real USER `lw` at a runtime-derived protected KERNEL
  address (UserTrap). Rust invalid-pointer reads and null jumps are avoided.
- `oog_after` spins until the explicit 700,000 Gas control is exhausted.
- `deny_after` emits a real candidate event after the complete scene; the fixed
  final policy rejects it with 77. Warmup/recovery emit no event and pass the
  same unchanged configuration.

The original entry `run` is used before and after the failure in the SAME
process/ledger/Factory. Warmup establishes actual Factory leases; recovery
checks baseline reconstruction and complete post-reclaim reset. Repetition
purposes and actual complete N/D are recorded per step. Other document scenes
are not terminal-sampled by this fixture. P3 Depth2 (N=3, D=2) UPDATE/CREATE/old-frame LINEAGE samples remain separately
frozen; the P4 root event control does not expand that specialized coverage.

Native P4 tests separately inject a real fallible response allocation, enforce
the same 8-page allocator budget on both policies, exercise all VM terminal
classes with real leased pages, and retry begin/finish guard/finish reclaim.
Native injected controls do not count as real guest scene coverage or node OOM
samples. No formal performance sampling is performed.
