# Fixed-byte calls and declared-heap acceptance

This fixture uses the actual SDK, metadata collector, BPA packer, deployment conversion, Kernel and
VM. `bytes_caller` and `bytes_group` share a domain; `bytes_echo` is in another domain.

- Echo accepts/returns one or 64 `bytes256` positions (16 KiB). Every byte is XORed with `0xa5`;
  the caller independently checks all returned bytes, calls each entry twice and emits
  `bytes-roundtrip-ok`. Chain tests alternate short and long transactions.
- The group member is first reached by direct group entry. Two allocations check lazy allocator
  initialization and that a later allocation does not overwrite live memory.
- `heap_probe` declares 128 KiB: allocating 100,000 bytes succeeds; 130,000 exceeds usable space
  after reservation and must fail. The following activation must recover. Other members use 64 KiB.
- The caller's USER metadata deliberately sets `instruction_budget = 1`; it is not the execution
  limit. Actual work exceeds one instruction. Echo omits that metadata field.
- Root tests check complete 16 KiB input/return, malformed fixed lengths, insufficient return windows
  and cumulative child-copy limits. Thirty-two 16 KiB CALL/RETURN pairs exactly consume 1 MiB;
  root input/reserved return capacity do not count again, but actual root RETURN bytes sent to STAGE
  share that budget. A nonempty root return after exhaustion must reject.

The chain removes the root selector; fixed-byte SDK decoding consumes the declared canonical value
area after the four-byte CallEnvelope, without guessing whether business bytes look like a selector.
Scalar root calls still check the declared member/function names. `copy_budget` reuses request scratch
so heap exhaustion does not mask copy limits. Check every return byte, discard staged events on
failure and require a successful short transaction afterward.

From the repository root, [prepare and activate the pinned environment](../../scripts/README.md) and cache the locked dependencies. Build the Kernel and fixture, then run the Chain tests through the configuration wrapper:

```sh
CARGO_NET_OFFLINE=true make -C kernel
CARGO_NET_OFFLINE=true make -C contract-examples/txplane_bytes_roundtrip verify-bpa
TXPLANE_RISCV32_KERNEL="$PWD/kernel/kernel.elf" \
TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 \
python3 -B scripts/txplane-build.py run cargo test --offline --locked -p txplane-chain --features software-mmu-only \
  --test toolchain_roundtrip -- bpa_fixed_bytes_roundtrip_and_declared_heap_are_executable \
  opt010_l02:: opt010_l03:: --test-threads=1
```

Expect `6 passed; 0 failed` on Software-MMU. The three filters select this fixture’s roundtrip, fixed-byte and dynamic-value cases. The full test binary also contains loading-capacity cases that require a separate resolved fixture.

Repeat with `--features host-mmu-only` on a supported Host platform. Each run must use matching
source-built Kernel and BPA. Cache directories can be set with `CARGO_TARGET_DIR`,
`GEN_CONTRACT_META_BUILD_TARGET_DIR` and `RUST_BPA_PACK_BUILD_TARGET_DIR`.
`python3 scripts/diagnostics/check-rv32im-codegen.py` checks the actual instruction set.

The fixed-byte and heap tests are `bpa_fixed_bytes_roundtrip_and_declared_heap_are_executable`,
`opt010_l02::real_l02_root_value_boundaries_and_recovery` and
`opt010_l02::real_l02_child_copy_budget_and_root_return_charge`. The same target also runs the `opt010_l03` fixed/dynamic value and mixed-object tests. The fixed-byte tests cover child calls/heap/recovery,
small-large-small root returns, 16 KiB ±1 malformed input, root/child overflow, 31/32-pair success,
33-pair rejection and exact failure stages. Kernel unit tests separately check exact addition and
unchanged counters after rejection. `MAX_RETURN_BYTES` comes from the shared ABI; BPA/access-plan
preflight also applies. Receipt `resource_usage.copied_bytes` is Host transport accounting, not a
measurement of the Kernel's private 1 MiB quota. These are functional receipts, not performance samples.
