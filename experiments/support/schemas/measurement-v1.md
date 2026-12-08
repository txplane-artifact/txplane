# Reading frozen measurement v1 records

Use the batch's frozen verifier, artifacts and sampling plan to interpret a v1 record.
Keep its original counts, timing boundaries and qualification. A missing observation is unknown,
and an artifact digest alone cannot establish that a workload ran. Relabeling the record as v2
would lose its original measurement context.

For new runs, follow [Host measurement v2](measurement-v2.md) and the
[current workload contracts](../../workloads/README.md).
