# VM test inputs

The [fixture builder](../fixtures/build.py) assembles a PIC Fibonacci ELF, packages a named-entry Fib contract, and builds two shared libraries for prelink tests. The test `libc.so` uses string functions from the bundled musl source. The [genesis runtime](../../../sdk-and-tools/crates/system-bpa/README.md) embeds its required musl functions.

For the standalone CLI tests, [build the Kernel and Fib contract](../../README.md#build) before [running the tests](../../README.md#verify-and-extend).

The [release input check](../../../scripts/check-release-inputs.py) verifies the
[MIT notice](LICENSE-MIT) and checks this directory for prebuilt test binaries.
