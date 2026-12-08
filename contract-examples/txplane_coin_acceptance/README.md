# Concrete TX Coin examples and acceptance

The default build selects `modules/basic_probe` and writes
`out/txplane_coin_acceptance.bpa`, matching the current basic Coin gate:

```bash
make -C contract-examples/txplane_coin_acceptance all verify-bpa
bash scripts/regression/regression-coin.sh
```

`regression-coin.sh` delegates to `regression-basic-coin.sh`. The gate builds the
Kernel and basic-probe BPA, runs ABI/Coin unit checks, then executes two positive
entrypoints (including a three-transaction persistence check) and eleven negative
entrypoints. It checks committed amounts, ownership, lifecycle, rejection kinds
and durable rollback. It runs no performance workload. `--skip-build` requires
source-matching artifacts, including the BPA containing `basic_probe`.

The configured default is `kernel-builtin`. Check it with
`python3 -B scripts/configure.py value --field kernel.function_location`.
Placement is compiled into the Kernel. The gate's `COIN_PATH` selects the runner setup;
setting it alone cannot switch the provider in an existing ELF.

From the repository root, choose one placement and run the matching gate:

```bash
placement=kernel-builtin    # alternatives: host-reference or kernel-module
make -C kernel FUNCTION_LOCATION="$placement" all check-layout
make -C contract-examples/txplane_coin_acceptance MODULES=modules/basic_probe all verify-bpa
if [ "$placement" = kernel-module ]; then
  make -C sdk-and-tools/crates/system-bpa/coin-service check
fi
COIN_PATH="$placement" bash scripts/regression/regression-coin.sh --skip-build
```

Keep the Kernel build log (the selected Cargo feature is `coin-builtin`, `coin-host` or
`coin-module`) and record `sha256sum kernel/kernel.elf` with the result. Module placement
also requires the matching FUNCTION TXAR; `COIN_FUNCTION_MODULE` overrides its location.
Look for `BASIC_COIN status=PASS functional_cases=13` and the printed results directory.
The positive amounts and negative rollback checks establish behavior for that build.
[Provider builds and explicit runner invocations](../../sdk-and-tools/README.md#coin-placement)

## Historical extension probes

`coin_probe` and `native_probe` preserve earlier Balance/Supply, regulatory,
dynamic-field, share/freeze and epoch experiments. Several of those SDK APIs now
abort because their backends are unavailable; these modules are not current
basic Coin acceptance or supported application examples. Current supported APIs are listed in the
[runtime boundary](../../sdk-and-tools/crates/txplane-runtime/README.md#basic-coin-services-versus-compatibility-extensions).

Select historical modules explicitly when inspecting or rebuilding them:

```bash
make -C contract-examples/txplane_coin_acceptance \
  MODULES="modules/coin_probe modules/native_probe" all verify-bpa
```

This writes `out/txplane_coin_acceptance-historical.bpa`. Mixed selections also
use that separate output; they do not replace the current basic BPA. A custom
`BUNDLE_STEM` or `BPA_OUTPUT` must keep historical builds separate from
`out/txplane_coin_acceptance.bpa`. Building or packing these probes does not
establish successful execution of their historical services.

Package-selection regression, without a guest build:

```bash
python3 -B scripts/tests/test_sdk_coin_example_build.py
```
