# Domain-local member calls

This fixture has group_callee exporting `add_one`, group_caller invoking it with `group_call!`,
and an unreferenced group_isolated member in the same domain. Source annotations are collected into
ABI/layout/manifest, validated against actual ELF group symbols and packaged into BPA.
Chain builds a minimal DomainLoadPlan; VM/Kernel install the real link table for RV32 jalr calls.
Collector derives canonical ImportID/GroupExportID/ABI; do not duplicate numeric interfaces in Cargo.

```toml
[workspace.metadata.txplane.contract_manifest]
domain_id = 70
members = ["group_callee", "group_caller", "group_isolated"]
```

Local domain declaration 70 is neither a type ID nor the final runtime DomainID. Another BPA using
70 gains no mutual trust. All members keep separate ContractHandles and frozen MemberIndices.
For group_caller, the closure contains members 0/1; member 2 stays unmapped and its address hole
remains. A new member must explicitly join the workspace member declaration or choose a separate domain.

Interfaces are declared in Rust using `group_export` and `group_call!`. The common scanner respects
`[lib].path`, referenced modules and path attributes, ignores unreferenced/test branches, and rejects
unresolved conditional or macro-generated group interfaces. Final verification checks actual ABI/ELF,
not guessed IDs. Keep the independent linker script as a required input.

From the repository root:

```bash
make -C contract-examples/txplane_trust_group verify-bpa
./scripts/regression/regression.sh --contract contract-examples/txplane_trust_group \
  --module group_caller --function invoke --param 41 --repeat 2
```

`make list-bpa` lists all three local domain declarations. Both invokes must commit; cold/warm reuse
does not authorize cross-domain group calls. More complex callbacks use the full Chain/Kernel path.
