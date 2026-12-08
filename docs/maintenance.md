<a id="guide-docs-maintenance"></a>

# Documentation maintenance

Public instructions describe the source distributed with this release and support only Stable ABI V1.
Do not require another Git revision, adjacent checkout, private URL, or developer machine path.
Keep architecture and interface rules in the component specifications; keep runnable commands in
component guides. Describe prerequisites, outputs, permissions, and rejection behavior with each command.

## Review changes

When changing a path, locate its build, test, configuration and documentation consumers before moving it.
A filename mentioned in a comment is different from a file opened or checked by a program.
Move machine-readable requirements into independently maintained structured inputs. Preserve case IDs,
assertions, rejection stages, invariant mappings and failure exit codes. Do not disable a check to make
an incomplete export pass.

Run `python3 -B scripts/acceptance/check-public-docs.py` on the extracted source tree. Check relative links,
heading anchors and internal references. Findings must be resolved or recorded with an explicit reason;
a source-only delivery must distinguish generated outputs and separately distributed data from shipped inputs.
The checker does not establish license approval or validate remote downloads.

## Commands and evidence

Use the [test entry](../scripts/made_script/README.md#testing) and the [current experiment protocol](../experiments/CURRENT-PROTOCOL.md).
Changes to help text and paths need affected entry and consumer checks. Changes to workload, sampling,
statistics, acceptance conditions or plotting inputs need review of affected results and appropriate
recalculation or new measurements. Do not relabel existing data as a result of new source.

Verify each promised source-package build/example without `.git`. The
[component build/invocation recipe](../chain/README.md#build) supports this delivery form directly.
Scheduler execution and commands that collect new measurements with Git provenance use a clean
fixed checkout and are verified separately.
Optional build caches must not substitute for tests or supply undeclared inputs. Release artifacts require fixed names, byte sizes and SHA-256 checksums,
matching notices, and a verified public retrieval location. Keep third-party attribution intact.

## Check coverage

The local checker includes Markdown inline/reference links, HTML link attributes, case-insensitive
Markdown discovery and private references inside code fences. It also examines delivered SVG/HTML/TeX
text, Rust documentation comments, Python docstrings and exported method declarations. It does not
claim to understand every generated document, raster image or PDF, or to verify remote availability.
Review binary figure/attachment text separately and retain its receipt. Keep required external assets
under pending acceptance until their fixed public location and anonymous retrieval are verified.

