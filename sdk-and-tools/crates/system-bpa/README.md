# Genesis system BPA

After [activating the pinned toolchains](../../../scripts/README.md#build-and-test-environment), run from the repository root:

```sh
make -C sdk-and-tools/crates verify-system-bpa
```

This builds the runtime ELF, collects its ABI and layout, and packs them into
`sdk-and-tools/crates/assets/0x1.bpa`. Look for `verify ok` from the packer and
`libtxplane_runtime.so: OK` from the checksum check. The public archive supplies
the source and ABI catalogue. This command generates the BPA locally.

The genesis runtime ELF embeds the required functions from the RISC-V musl
`libc.a` and exports their stable C ABI names. It has no `DT_NEEDED` entries.
Ordinary contract members consume `txplane-runtime` as an `rlib`, so their
Logical Module ELFs are self-contained and do not load this ELF. PackageId
`0x1` remains an ABI/type-address dependency in the BPA header.

The Chain pins the stripped SDK runtime by length and [SHA-256](runtime.sha256).
To verify the exact ELF without building the full BPA, run from the repository root:

```sh
make -C sdk-and-tools/crates build
(cd sdk-and-tools/crates/prebuilt && sha256sum -c ../system-bpa/runtime.sha256)
python3 -B scripts/txplane-build.py run cargo test --locked --offline -p txplane-chain --lib trusted_system_library -- --include-ignored
```
