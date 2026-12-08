# Documentation and reading order

These pages describe the current distributed research source. Start with the
[project README](../README.md), then follow one canonical procedure per operation:

| Step | Maintained entry | Inputs and result |
| --- | --- | --- |
| Prepare | [Environment](../scripts/README.md) | Pinned tools/dependencies and writable prefix → activation/report; readiness is not functional PASS |
| First execution | [Chain build/invoke](../chain/README.md#build) | Matching Kernel/BPA/Host → actual committed Fib55 and cleanup |
| Architecture | [Stable ABI boundaries](integration/stable-abi-v1.md) | Trusted components, staging, final authority and protocol identity |
| Component contracts | [Specifications](specification/README.md) | Mechanisms, interfaces, resource limits, configuration, failure and rebuild obligations |
| Correctness | [Test selection and evidence](../scripts/made_script/README.md#testing) | Prepared checkout/artifacts → scoped physical jobs and current receipts |
| Reproduction | [Experiments](../experiments/README.md) | Frozen inputs for redraw, or clean current source/resources for new native collection |
| Maintenance | [Review and verification](maintenance.md) | Actual consumers and independent checks, no private checkout dependency |
| Terms | [License](../LICENSE) / [third-party notices](../README.md#licenses-and-third-party-notices) | Preserve source, attribution and redistribution requirements |

[Chain](../chain/README.md), [Kernel](../kernel/README.md), [VM](../vm/README.md),
[SDK/tools](../sdk-and-tools/README.md), [shared ABI](../common/txplane_abi/releases/stable-v1/README.md)
and [examples](../contract-examples/README.md) explain component purpose, prerequisites, commands,
outputs and limits. Test guidance is maintained in the linked script guide, not copied into another
page. Frozen machine/data files retain their declared content identity; English operating guidance
must not silently change those inputs.

A diagram, static check, successful build, functional acceptance, full experiment and final public
release are distinct evidence levels. Missing materials and unverified capabilities remain visible.
