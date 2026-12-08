# Object-rights counterexamples and consumer evidence

This independent two-member BPA supplies 39 required scenarios, including separate short-address
and short-contract-handle cases. owner_probe and recipient_probe occupy different local domains;
probes.rs supplies shared observation code. The project uses current object KCALL/SDK/metadata,
without configuring permissions in the SDK or changing Kernel/VM/Chain.

## Coverage and prerequisites

The same functions compare ordinary and restricted object types. Cover local CREATE/LOOKUP/read,
two writes, repeated nonowner calls, transfer plus callback, old-owner delete/retransfer/stale-address
write, recipient rights/delete, post-delete operations, undeclared CREATE type and malformed entry/
recipient payload. Expected results live in handoff.json; they are not execution observations.
Every failed case is an independent transaction. Wrong type, deployment/loading failure or unrelated
security denial cannot replace the declared permission rejection.

The Chain registers/fixes type 7 with owner rights READ|WRITE=3 and type 8 READ=1; both use layout_ref=9,
OWNER delete_policy=1, logical length at least four and page-aligned capacity at least 4,096.
Type 9 is deliberately outside declared [7,8]. Match transfer policy, budgets and security conditions.
Restricted objects are read at their actual initial zero value, not silently made writable;
ordinary probes write 0x23232323. If prerequisites are unsupported, report that fact, not a substitute RW type.

TRANSFER requires exactly 32 address bytes or four ContractHandle bytes and rejects invalid recipients
before changing the source Grant. The two short-recipient families require immediate KCALL rejection.
A later effect rejection with the same code is a different failure stage.
RECIPIENT_CONTRACT carries ContractHandle, not CallImportID, local DomainID or MemberIndex.
Obtain actual owner/recipient handles from this transaction's ContractImports, with unique in-range
integers (0 is valid; 0xffffffff is the invalid sentinel; booleans/negative values reject).
The bidirectional CALL import is independently declared as 0.

## SDK and memory semantics

ObjectLookup distinguishes Found{view}, Missing and Failed{code}; Missing does not distinguish absence
from another owner's object. Both find_by_object_id and find_by_bound_state_key are available.
Rights are a VIEW-acquisition snapshot, not proof that a transferred/deleted Grant is still live.
These counterexamples deliberately use volatile stores to test actual Guest memory protection;
ordinary business uses ObjectHandle::write_at/write_exact. No data-object recipient is supported.
Low-level reserved protocol probes do not create such a business API.

STATUS_EPERM=-1 and STATUS_USER_FAULT=-1005 are terminal, not recoverable Rust Results.
Malformed entry payload requires SDK PANIC code 61450 at entry:decode, not a type-permission rejection.
Zero-length CREATE rejects in the current Kernel; SDK must not fabricate a successful VIEW.

## Build and component checks

From repository root with the pinned environment and prepared dependencies:

```sh
python3 -B scripts/regression/regression-owner-rights.py --offline
python3 -B scripts/regression/regression-owner-rights.py --offline --skip-build
```

Use skip-build only after matching SDK ABI and BPA exist. The script checks queries, synthetic-report
rejection, SDK ABI, RV32 build, BPA consistency and deterministic handoff. Seven temporary artifact
negatives test drift/missing scenarios/stages/domains/callbacks and ABI/ELF-to-BPA identity; they are
not on-chain permission rejections. Removed object-recipient API compile checks require E0599, not
any compiler error. Actual Cargo artifacts and repacked BPA must match. Logs default to
target/owner-rights-regression; this component is selected by regression-sdk-contracts.sh.

## Actual consumer report

Deploy successfully with the matching type directory, transfer policy and Profile. Execute every
handoff scenario separately, with the declared raw payload for malformed-input cases and actual
loaded callback/recipient members. Transaction-local ObjectID is not next-transaction ledger identity.
Address-recipient follow-up imports require separate coverage.

After building the fixture, prepare the expected cases and artifact identities:

```sh
python3 -B scripts/acceptance/owner-rights-evidence.py prepare --output target/rights-prepared.json
```

The **Chain execution harness** that deploys the fixture and runs the handoff cases must supply `observations.json` and its referenced files. The component regression and `prepare` produce no such native report. Once the harness has delivered it, set `OWNER_RIGHTS_OBSERVATIONS` to its actual path and run:

```sh
python3 -B scripts/acceptance/owner-rights-evidence.py verify \
  --observations "${OWNER_RIGHTS_OBSERVATIONS:?set the path to the Chain report}" \
  --output target/rights-validated.json
```

Use a new output path. The top-level txplane.k23.observations.v1 record declares actual producer,
run/source identity, test_only=false, matching BPA/handoff hashes, recipient_encoding=contract_handle,
actual member handles, and all 39 unique cases with pending_cases empty. Kernel, Profile, raw type
directory and execution log are file records {path,size,sha256}, relative to observations.json.
The directory is the actual frozen ObjectTypeRuntimeEntryV1 bytes (eight little-endian u32 per row),
not a separately invented configuration summary. The consumer must establish its Profile provenance.

Each observation binds case/run/transaction identity and all artifact hashes; committed deployment,
invoke module/function/arguments/raw payload; transaction/terminal/return; actual failure operation,
code and stage, with absent values explicitly null. Do not use booleans for numbers or copy the expected
failure into the observation. Stages kcall, memory_access and entry_decode are distinct; an effect_stage
rejection cannot satisfy an immediate rejection. Committed events must match positives; failures
require an empty committed-event array and actual state_unchanged evidence. Attempted diagnostic
emits are not committed events. Preserve raw receipt and trace records for actual location/category.

CONSUMER_REPORT_CONSISTENT checks report/fixture consistency and file hashes, not producer authenticity
or formal acceptance. Synthetic tests cannot pass ordinary verify; TEST_REPORT_MATCH still leaves
acceptance=NOT_EVALUATED. Actual permission consumption/state comparison belongs to the Chain.
Output cannot overwrite any referenced input/evidence or use symlinks/hardlinks. Safe-path validation
failure writes FAIL; malformed input/unsafe path may leave an older file. Always check this command's
exit status before consuming output. [Report safety](../../sdk-and-tools/tools/source/rust_bpa_pack/README.md#report-output-safety).
