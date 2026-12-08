# Isolated frame-reuse canary guest

The fixture preserves the N1/N8/Depth2/Depth4 call graphs and 16 business-page writes per activation.
Volatile data/BSS/heap/stack canaries are checked after child returns; nonleaf B/C in Depth4 also
reread both ends of all 16 pages. Role/arguments distinguish outer B, C and inner B. An independent
oracle checks actual RV32 accesses and order, not just a final checksum.

Both policy arms use this same BPA/symbol identity and the common budget. Canary work changes
instructions/Gas: compare only matching arms, never substitute this artifact for another workload
or treat the diagnostic as formal performance sampling.

Heap canaries use the page-aligned `__BSS_END__` and the actual heap's second page, avoiding the
first 260 bytes occupied by the Stable V1 inbound envelope. The oracle checks actual DomainLayout,
not the SDK bump allocator stored in data. Each module's generated `g5-p2-inputs.json` includes
parent `guest.rs` and linker-script hashes in its cache key; preparation generates it before build
and verifies it afterward. See the [group guide](../../experiments/e07-conditional-sharing/README.md#frame-reuse-fixture-validation).
