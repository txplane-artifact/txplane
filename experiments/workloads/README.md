# Shared workloads and independent oracles

harness.json is synthetic: 1,024 fixed pages and write indices [3,700,3], checked against independently
listed consistency expectations. It does not read production page backing/hardware PTE and cannot
prove all real writes are tracked. Workload registration is not a passed native run.

| Workload | Meaning / consumer boundary |
| --- | --- |
| W-SMOKE / lifecycle | Real root/call/event/terminal and object create/borrow/transfer/revoke/failure for functional/security/consistency paths |
| [T6 scan](t6-scan/v1/workload.json) | Sixteen topology/work-size units, artifact handoff and actual recorded-sequence protocol |
| [Normal](normal/v1/foundation.json) | 7 foundation +9 security +1 FUNCTION units; smoke and full observations have different scope |
| [Sensitive](sensitive/v1/workload.json) | Compute, memory, update, create, event, return and declared early/late/OOG; real continuous versions and recovery |
| [Shape](../support/runner/shape_workloads.py) | Fixed compute/memory/object working-shape sequence and independent retired accesses |
| W-CALLBACK / liquidation | Frozen callback-performance gate inputs; not by themselves complete composition or single-factor application science |
| W-APP-SWAP / measure | Registered business/size/depth/member/cold-warm inputs with their own current plans |
| W-IPC-OBJECT | Same complete object across readonly and writable transport variants, locality/full-read separately |

New native workloads provide versioned semantic input/prior state, actual Guest/ELF/BPA/Profile/
security digests, a single declared mechanism variable and independent golden/reference. Seed and
configuration belong to frozen inputs, not scattered runner constants. production-real requires
actual BPA/manifest deployment, CallGate, receipts/Gas/effects, not a renamed fixture or a successful
build. Current [experiment groups](../README.md) own coverage and actual qualification.
