# E1 orthogonal compute fixture

Experimental workload only; not a replacement for Fib or a Stable acceptance
fixture. One module, one entry `orthogonal::compute(iterations: u32, seed: u32)`.
Returns one little-endian u32 checksum. Iteration bound is 65,536, with no loop
allocation, HCALL, object access, recursion or printing. The rolling recurrence
prevents a constant empty loop from being optimized away; actual retired counts
and disassembly must still confirm this for each toolchain/artifact.

Build with `make verify-bpa` using the repository's metadata and BPA tools.
The separate `txplane-orthogonal-pilot` binary requests one backend explicitly,
deploys once and calls K=0/16384/65536 with fixed seed 0x12345678. It validates
the returned checksum through the existing canonical result trace.

The pilot requires `host-mmu-lifecycle-counts,software-mmu`, records per-thread
counter deltas around synchronous transactions, and does not report TPS. Normal
software/Host builds compile these counters out. Experimental costs do not represent the instruction mix of Fib.

For current execution and evidence boundaries see the [E06 guide](../../experiments/e06-cost-breakdown/README.md).
