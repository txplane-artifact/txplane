These opt-in host tests exercise the actual runtime sources with a thread-local
counting wrapper around the host allocator. The default test inventory is
unchanged. Disable the guest allocator when enabling these tests.

From the repository root:

```sh
python3 -B scripts/txplane-build.py run cargo test --manifest-path sdk-and-tools/Cargo.toml --offline -p txplane-runtime --no-default-features --features request-encoding-tests --lib call::request_encoding_tests -- --nocapture
```

These tests cover request construction, compact events, host fail-closed behavior
and BCS streaming encoding (wire goldens, derived types, shared and reusable
buffers, one-allocation bytes/nested values), plus decoding (canonical lengths,
exact consumption, borrowed views, allocations
and cleanup on malformed input), plus compile-time checks that transaction-local
object handles cannot be stored or reconstructed using ordinary BCS decoding.
They do not establish RV32 Kernel execution,
gas costs, or end-to-end performance. The SDK regression script runs this opt-in
suite, and discovers `scripts/tests/test_sdk_print_lifetimes.py` for formatter lifetime
compile-fail checks against the real formatter source.
