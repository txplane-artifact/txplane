# T8 SECURITY Kernel Upgrade

This fixture proves that the same SECURITY TXAR continues to run
unchanged across a compatible Kernel release upgrade.  The same artifact,
`ModuleRefV1`, configuration row, and event binding are used before and after
the upgrade.  The repository E2E gate runs the fixture for `CALL_ENTER`,
`KCALL_REQUEST`, and `TX_EFFECT_CHECK`; the effect path also exercises the
typed `observe_effect_writes` helper through the invocation's `a2` table.

Build and validate the fixture with:

```bash
make -C contract-examples/txplane_t8_security_kernel_upgrade check
```

The complete cross-Kernel acceptance is driven by
`vm/scripts/e2e-txplane-t6-t8.sh` because it needs two independently built
Kernel release images and historical replay state. The repository-wide
`vm/scripts/e2e-txplane-t1-t8.sh` entry invokes that T6-T8 stage, so this case
is also part of the complete T1-T8 gate as `T8SecuritySurvivesKernelUpgrade`.

The fixture selects its Rust version through the adjacent
`rust-toolchain.toml`; its build commands deliberately use plain `cargo`.
