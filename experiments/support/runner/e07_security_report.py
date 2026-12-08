"""Render a G3 pilot report only from reverified detached execution evidence."""
import csv,json,os,statistics,sys,subprocess,shutil
from pathlib import Path
from e07_security_oracle import verify,VARIANTS
from e07_security import check_build,sha

def report(raw,destination):
    raw=Path(raw).resolve();destination=Path(destination).resolve();destination.mkdir(parents=True,exist_ok=True)
    figures=Path(__file__).resolve().parents[2]/'e07-conditional-sharing/cases/semantic-placement-sec/figures'
    (destination/'figures').mkdir(exist_ok=True)
    for path in figures.iterdir():
        target=destination/'figures'/path.name
        if path.resolve()!=target.resolve():shutil.copyfile(path,target)
    result=verify(raw)
    (destination/'verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    reference=json.loads((raw/'build-reference.json').read_text());build=Path(reference['path'])
    if sha(build/'resolved.json')!=reference['sha256']:raise ValueError('build reference changed')
    resolved=check_build(build)
    with (destination/'summary.csv').open('w') as stream:
        fields=['variant','op','n','median_ns','gas','queries','kcalls'];writer=csv.DictWriter(stream,fields);writer.writeheader();writer.writerows(result['summary'])
    tex=[r"\begin{tabular}{lrrrr}",r"\hline",r"Variant & Calls & $n$ & Diagnostic median (ms) & Queries \\",r"\hline"]
    for row in result['summary']:
        if row['median_ns'] is not None:
            tex.append(f"{row['variant']} & {row['op']} & {row['n']} & {row['median_ns']/1e6:.3f} & {row['queries'][0]} " + r"\\")
    tex += [r"\hline",r"\end{tabular}","% Trace-enabled pilot only. op=18 denotes five-contract / eight-call point."]
    (destination/'table-results.tex').write_text('\n'.join(tex)+'\n')
    records=result['records'];passed=sum(r['pass_'] for r in records)
    rows=[]
    for r in result['summary']:
        rows.append(f"| {r['variant']} | {r['op']} | {r['n']} | {r['median_ns']/1e6:.3f}" + f" | {r['gas']} | {r['kcalls']} / {r['queries']} |" if r['median_ns'] is not None else f"| {r['variant']} | {r['op']} | 0 | — | — | — |")
    negative=[]
    for v in VARIANTS:
        for op in (64,100,101):
            selected=[r for r in records if r['variant']==v and r['op']==op]
            statuses=sorted(set(r.get('status',r.get('error','unknown')) for r in selected))
            negative.append(f"| {v} | {op} | {sum(r['pass_'] for r in selected)}/{len(selected)} | {'; '.join(statuses)} |")
    boundary=[]
    for variant in VARIANTS:
        for op in (1,8,18,100):
            selected=[r for r in records if r['variant']==variant and r['op']==op and r['role']=='sample' and r['pass_']]
            def values(key):return sorted(set(r[key] for r in selected))
            boundary.append(f"| {variant} | {op} | {values('call_enter_count')} | {values('published_views')} | {values('queries')} | {values('semantic_hcalls')} | {values('context_bytes')} |")
    from e07_g3_build_profile import llvm_tool
    size_tool = shutil.which('llvm-size') or llvm_tool(
        json.loads((build/'toolchains.json').read_text())['toolchains'], 'llvm-size')
    sizes=[];section_rows=[]
    for tag in ('plain','static'):
        size=json.loads((build/(tag+'-elf-sizes.json')).read_text())
        for member,files in size.items():
            for name,identity in files.items():
                elf=build/('workspace-'+tag)/'modules'/member/'out'/name
                if sha(elf)!=identity['sha256']:raise ValueError('USER ELF changed')
                output=subprocess.check_output([size_tool,'-A',str(elf)],text=True)
                sections={line.split()[0]:int(line.split()[1]) for line in output.splitlines()
                          if len(line.split())==3 and line.split()[0].startswith('.')}
                row=dict(variant=tag,member=member,sha256=identity['sha256'],file_bytes=identity['bytes'],text_bytes=sections['.text'],rodata_bytes=sections['.rodata'],bss_bytes=sections['.bss'])
                section_rows.append(row)
                sizes.append(f"| {tag} | {member} | {row['file_bytes']} | {row['text_bytes']} | {row['rodata_bytes']} |")
    with (destination/'elf-sections.csv').open('w') as stream:
        writer=csv.DictWriter(stream,list(section_rows[0]));writer.writeheader();writer.writerows(section_rows)
    text=f'''# E07 Semantic Placement of Safety Hooks: Preliminary Test Report

Experiment ID: `E07-SEMANTIC-PLACEMENT-SEC`. Reference standards: Design document v1.9.3 §10.1.2, §10.5. The status of oracle in this batch **{result['status']}**, Check each transaction individually for approval **{passed}/{len(records)}**; `science_pass=false`, Not serving as evidence of formal performance superiority.

## 1. Research issues and implementation

Under the same real RV32 guest business environment, compare `NoReentry(CONTRACT)` The effects of placing it in the Kernel SECURITY, Host native, and independent contract static libraries. Additionally, there is no optional binding baseline for the Kernel. The three-position sharing rules are core; the expected results are calculated by an independent Python collection model. Mandatory authorization, Gas, final effect checks, and unique submission exports are retained. The service only returns deterministic values, with no UPDATE/CREATE/DELETE operations; no partial submission checks are available in empty service effect scenarios, and they cannot replace rollback experiments after writing.

![Three-position execution path](figures/security-placement.svg)

Figure 1: Kernel/Host determines the status before the target View is released; static libraries are evaluated at the USER entry through trusted context checks, and are rejected before any business actions are performed. Dashed lines or groups indicate areas that are not part of the business contract.

![Frozen call matrix](figures/workload.svg)

Figure 2: The depth of activity during sequential calls is 2. Reentrant admission is an independent process from A→B1→A, and it cannot be mixed with samples that demonstrate successful performance.

## 2. Measure the caliber

For each input, a snapshot of the ledger is restored independently, and a new Factory is created. Within the sequence, it first goes into cold state, then recovers successfully, and finally samples are collected. The n in the table represents the number of samples within the same input sequence, not the number of duplicates across independent machines/processes. The service window includes submit_transaction and run_next, excluding deployment, request file parsing, and JSON output. All samples in this batch are enabled for tracing, so the millisecond values are only used for diagnostic purposes,**It cannot be used as a benchmark for probe-off or to calculate the paper acceleration ratio**. There are no reports for p95/p99/confidence intervals, and the low sample size was not considered significant.

The CPU is not isolated, paired in a staggered manner, or subjected to noise admission. Only the software MMU and the same compilation settings are fixed. The preparation and initial invocation of modules/guests cannot be ignored. The cold original samples are retained intact. The Host experimental service is operated according to… `1+ input bytes` Billing: Kernel/static is charged based on the actual RV32 instructions. In the table, ”Gas” represents the original charged value, not the normalized gas. These three factors cannot be used to rank the total transaction costs.

## 3. Preliminary successful samples

| location | Enter the operation | sample n | Median service time in milliseconds | Charged Gas collection | Business CALL / context query count |
|---|---:|---:|---:|---|---|
{chr(10).join(rows)}

op=1/8/64 indicates the number of sequential calls to B1, where op=18 represents five contracts, 8 sequential calls. n=0 does not mean the time taken is zero: there is no successful sample from oracle at this point. The failure points are recorded as follows:.

## 4. Negative values, resource boundaries, and recovery

| location | op | Oracle pass/fail numbers | Actual status or reasons for failure |
|---|---:|---:|---|
{chr(10).join(negative)}

op=100 indicates re-admission. Bound positions should be rejected with a status of 77; unbound positions are allowed for reference. op=101 indicates user failure with a status of 79. After each cold sample, a normal call should be made to check for any exceptions, and then the process can be resumed. Oracle checks that the business status remains unchanged, that the rejection is complete without any partial effects, that the fees are accurately deducted, that the old View has become invalid, and that the reset process has been completed. PASS indicates that the requirements specified in the oracle are met, but this does not mean that all transactions have been successfully processed.

The current Frame has a historical capacity of 16 (including the root frame). The size cannot be silently reduced or decreased after 64 calls. The actual admission occurs on the 16th sub-call `resource_frames`, So far, 16 views have been released (including 15 sub-frames). This is `KernelFault` / `Rejected(VmExecutionFailed)`, Charged Gas=0, no fee settlement; should not be written as NoReentry rejection or zero execution cost.

The first batch `security-pilot-001` The initial oracle misclassified the resource failure as an error for the billing user. 104/120 passed; the original failure verification remains retained `verification-initial.json`. review `resource_ledger.rs` After correcting the classification based on the resource pre-check call point, it is still required to accurately identify the source of errors, 16 calls, 16 views, no submission/no charge, and a complete reset. This report uses the corrected predictions to re-execute the process `security-pilot-002`. No original output was rewritten, or only successful samples were selected.

## 5. Actual intervention boundaries and counts

| location | op | CALL_ENTER | Released View | Context query KCALL | Semantic HCALL | Semantic HCALL input bytes |
|---|---:|---|---|---|---|---|
{chr(10).join(boundary)}

These values are extracted from observations of real trap, Host charge, and View publication, and are not filled in based on expected numbers of attempts. For re-entry op=100, only the first two views are published on the Kernel/Host side. The third target view is published on the static side, after which re-entry is rejected. The unbound side allows three attempts at re-entry. CALL_ENTER is a system event counter and does not equate to the number of times optional rules are executed.

## 6. Cost of artifact

| USER artifact | contract | ELF file bytes | .text bytes | .rodata bytes |
|---|---|---:|---:|---:|
{chr(10).join(sizes)}

ELF file size includes page alignment/formatted overhead; .text/.rodata is defined as `llvm-size -A` The actual artifacts that have been verified by hashing are extracted from elf-sections.csv. Neither of them contains physical page count information. The five ELF files are not interpreted as five times the usual resident memory. The SHA256, toolchain, and build logs for each artifact can be found in resolved.json.

## 7. Descriptions and restrictions for the paper

> The experiment implements CONTRACT-level NoReentry at three enforcement locations plus an unbound calibration route. It tests acceptance, rejection and recovery at declared entry points on real RV32 call chains in independent contract domains. The static library uses a checked read-only query for the current Frame ancestry. Its decision at the target USER entry occurs later than Kernel/Host intervention before target View publication. Preliminary traces establish the execution path and resource bounds. Formal end-to-end speedups require separate evidence.

Use the result statements only when this batch’s oracle returns PASS. On FAIL they describe the implementation and method only. Formal measurements still require compile-time off/count/trace builds, regressions before and after clean integration, gate calibration, negative controls for all declared entries, separate attribution of native and boundary work, physical residency, cross-process pairing, and noise and statistical admission. Preliminary observations do not promote C2/C4 evidence.

## 8. Evidence and Reproduction

- Original directory: `{raw}`.
- Build directory: `{build}`.
- resolved SHA256: `{reference['sha256']}`.
- `summary.csv` For the machine-readable sources listed in Table 1; `verification.json` Retain all transaction-specific conclusions.
- `figures/*.dot` As a reference source, SVG/PDF can be used for vector-based paper formatting.
- Reusable commands, matrices, and applicable boundaries can be found in the README.md file in the same directory. The report is prepared by `experiments/support/runner/e07_security_report.py RAW CASE_DIRECTORY` Reconstruction: First, recheck the raw data each time.
'''
    (destination/'preliminary-test-report.md').write_text(text)
    return result
if __name__=='__main__':
    value=report(sys.argv[1],sys.argv[2]);print(value['status']);sys.exit(value['status']!='PASS')
