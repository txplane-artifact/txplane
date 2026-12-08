# Mixed arithmetic and branch guest

`loop_mix.run(rounds)` executes dependent 32-bit shifts/addition/multiplication and branches in RV32.
The guest rejects more than 1,000,000 rounds; zero returns the fixed seed. Host selects/freezes inputs
and does not compute the guest result. This workload is independent of Fib.

Build with `make -C contract-examples/txplane_loop_mix verify-bpa`. `make -C
contract-examples/txplane_loop_mix test-algorithm` checks eight independent integer-model vectors
from zero to 100,000 rounds; Host vectors do not replace Guest execution.

Inspect the actual artifact's instruction mix. A source loop is not a performance result, and
multiplication may compile to a guest helper rather than one MUL per round. Loadgen's
`--guest loop-mix` fixes 100,000 rounds and requires `TXPLANE_LOOP_MIX_BPA`. E06/E08 use
`--loop-workload loop-mix` with two matching release runners and one identical BPA. A diagnostic,
Host-model pass or single-arm run does not establish paired performance benefit.
