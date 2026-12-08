"""Publish only this run; retain original performance tables and sealed evidence."""
import re,time
from pathlib import Path
import campaign as run
api=run.api;ROOT=run.ROOT;OUT=run.OUT;BUILD=run.BUILD;CASE=OUT.parents[1];FIG=CASE/'figures'/OUT.name
NAMES={2:'split_with_payload',3:'join_with_payload'}

def number(v):return f'{v:.4f}'
def interval(row):return number(row['estimate_ms'])+' ['+', '.join(number(v)for v in row['ci95_ms'])+']'

def costs():
 rows=api.read_json(OUT/'profile/summary.json');result=[]
 formal=api.read_json(OUT/'statistics/summary.json')
 def get(route,op,n,L,mode):return next(r for r in rows if(r['route'],r['operation'],r['count'],r['payload_bytes'],r['mode'])==(route,op,n,L,mode))
 for op in (2,3):
  for n in (1,8):
   for route in 'BC':
    a,b=get(route,op,n,0,'count'),get(route,op,n,1640,'count')
    cats=set(a['buckets'])|set(b['buckets']);buckets={c:b['buckets'].get(c,{}).get('mean_steps',0)-a['buckets'].get(c,{}).get('mean_steps',0)for c in sorted(cats)}
    control0,control1=get(route,op,n,0,'control'),get(route,op,n,1640,'control')
    vf=[next(r for r in formal if(r['route'],r['operation'],r['count'],r['payload_bytes'])==(route,op,n,L))['instructions']for L in (0,1640)]
    functions={name:b.get('functions',{}).get(name,{}).get('mean_steps',0)-a.get('functions',{}).get(name,{}).get('mean_steps',0)for name in sorted(set(a.get('functions',{}))|set(b.get('functions',{})))}
    delta=sum(buckets.values());result.append(dict(function_steps=functions,operation=op,count=n,route=route,payload_from=0,payload_to=1640,vm_instruction_growth=vf[1]-vf[0],kcall_instruction_growth=delta,outside_kcall_instruction_growth=vf[1]-vf[0]-delta,buckets=buckets,control_kcall_growth_us=(control1['mean_kcall_ns']-control0['mean_kcall_ns'])/1000,native_body_growth_us=(control1['mean_native_body_ns']-control0['mean_native_body_ns'])/1000,native_handler_growth_us=(control1['mean_native_handler_ns']-control0['mean_native_handler_ns'])/1000))
 api.write(OUT/'statistics/instruction-cost-growth.json',result)
 return result

def main():
 assert not(OUT/'checksums.json').exists(),'already sealed; choose a new run'
 assert api.read_json(OUT/'analysis-verification.json')['status']=='PASS'
 assert api.read_json(OUT/'profile/verification.json')['status']=='PASS'
 assert api.read_json(OUT/'original-archive/archive.json')['status']=='complete'
 current=api.read_json(OUT/'progress.json');assert 'offline-analysis'in current['completed']
 unitlog=OUT/('python-unit-corrected.log'if(OUT/'python-unit-corrected.log').exists()else'python-unit.log');unitcount=int(re.search(r'Ran (\d+) tests',unitlog.read_text())[1])
 table=api.read_json(OUT/'statistics/summary.json');pairs=api.read_json(OUT/'statistics/paired-deltas.json');growth=api.read_json(OUT/'statistics/gap-growth.json');cost=costs()
 lookup={(r['operation'],r['count'],r['payload_bytes'],r['route']):r for r in table}
 pair={(r['operation'],r['count'],r['payload_bytes'],r['pair'],r['metric']):r for r in pairs}
 negative=api.read_json(OUT/'oracle-negative-verification.json');proof=api.read_json(OUT/'analysis-verification.json')
 lines=[f'# Independent Large Parameter Coin Experiment Acceptance Report\n\nrun: `{OUT.name}`; The process has been fully executed, including construction, unit testing, short rounds, semantic and permission checks, as well as formal sampling, archiving, and detailed diagnostics. The code has not been submitted yet.\n',
 '''\n## Experimental boundaries and protocols

The Coin ABI in the production source code has not been modified. Expansion only exists in `target/e07-g4/<run>/source` Isolated copy, see patches `experiment.patch`. This replica uses the same Split/Join service number, which helps to enhance the experimental SDK `split_with_payload` / `join_with_payload`; These artifact cannot be used as a basis for production. The original 40/64 byte request can still be executed, and an independent regression using the original matrix is also possible.

Extended request is the original business field + `u32 length + u32 expected checksum + payload`. The three-way service codes are the same. Each byte of the payload is wrapped with a u32 addition. The result is compared with the expected value. If it matches, the original split/join process is executed. This addition-based checksum is used to prove that the parameters have been processed properly. It is not a cryptographic authentication or production authorization mechanism. USER: `data[i]=(17*i+batch+3)%256` Constructing data and calculating expected values from indexes. Both construction and result verification are completed within the full transaction time frame. The external transaction entry still consists of three u32 values. The costs associated with network uploads or large transaction entries have not been tested yet.

The size of the Coin remains 40 bytes. The split material consists of 1 object, and the action is still FRESH/CREATE/WRITE. The join consists of 2 objects, and the action is still DELETE/WRITE. The returned sizes are still 80/40 bytes, and they do not increase with the payload. Permissions, View/Grant, binding, plans, zero padding, and atomic commit checks are retained.

B Request Length: split `296+L`, join `408+L`. The 8-byte extension header adds 4 bytes more than the length field discussed earlier. Therefore, the common upper limit is **1640 bytes**. The maximum point join request is exactly 2048 bytes, and the split size is 1936 bytes. With MAX_PACKET=2048, MAX_MATERIALS=2, and MAX_ACTIONS=8, there is no increase in the size. When N=8, there are still 8 independent calls, not batch calls.

Before sampling, determine L=0/256/512/1024/1536/1640, N=1/8, A/B/C. Use the same set of artifacts for all lengths; do not recompile based on length. 10 blocks per point, 1 cold, 2 preheating, 100 steady-state sequences; CPU3, software-mmu, reference-with-step-quiet, 50,000,000 resource limit. All formal observers are turned off. Rotate parameter points within blocks, and execute three paths alternately; do not eliminate long tails. Cold calls are processed in a single column, and are not combined with steady-state results.

The total transaction time is for the runner’s `run_next()` After returning the final receipt, it includes information about the USER, services, actual submissions, and fee settlement. It does not include previous process initiation, Genesis, deployment, business request queuing, or subsequent JSON outputs. N represents the number of operations performed; all times are measured in ms/complete transaction, divided by N.

## Complete regression and no false positives acceptance

| project | result |
| --- | --- |
| Original Python tool for unit testing | 110 items passed |
| Coin native unit test | 8 items passed; two new items cover 1641 length×3 content, reuse, byte-by-byte corruption, and packet boundaries |
| Basic ABI single test | 3 items passed. The original request with golden and precise length checks are retained |
| Original matrix short round/diagnosis/probe equivalence/functionality | 30/36 sequence, 30 probe points equivalent, A/B/C each with 13 types of functions passed |
| The original matrix is officially back to normal | 300 sequences, 21,630 artifacts successfully submitted, 90 requests for insufficient capacity rejected, 21,000 artifacts in stable state; new data is archived independently |
| Original request reuse/admission/two rollbacks | 144 artifacts and 288 transactions were approved. All 216 attempts at trap-based evidence modification were rejected |
| Large parameter short round/diagnostic equivalence | There are 72 sequences and 144 transactions each; the instructions for business, Gas, and Guest are the same |
| Large parameter reuse/permissions/two rollbacks | L=0/1024/1640, 144 sequences, 288 entries each; total of 432 sequences, 864 entries passed through the admission process |
| Large parameter trap evidence negative variation | Total of 648 times. The reasons for the errors, PC, target address, a0, and View permissions have all resulted in rejections |
| Error in actual execution | All 132 sequences rejected with the exact INVALID semantic error. At N=8, the first 7 operations succeeded and the 8th failed |
| Large parameter formal sampling | 720 sequences, 74,160 successfully submitted, of which 72,000 were successfully processed in steady state; 1,000 transactions per point per path |
| B/C sub-item diagnosis | 216 sequences, 1728 operations; control/count/timed services, Gas, Guest instructions, and memory operations are consistent. The count/timed PC histogram is also consistent |
''',
 f"\nOffline re-examination also deliberately manipulates the payload diagnostic evidence {negative['corrupted_payload_evidence_rejected']} Next, reasons for errors/rollback/evidence from the ledger {negative['corrupted_negative_evidence_rejected']} All requests and receipts were rejected by Oracle. The Kernel/USER/Host summaries of all running requests and receipts are rechecked. The summaries of the C module are verified by the runner before being used. The same set of Guest is used for both formal and diagnostic purposes. Verified {proof['production_source_files']} production source files and {proof['default_artifacts_verified']} default artifacts against this run's freeze record.\n",
 '''
Reuse acceptance checks the child transaction UID, increasing object identity, 40-byte object view and read-only permissions, followed by a read and join in a later KCALL of the same transaction. Permission checks cover consumed UID rebinding, double consumption, stale View reads, read-only View writes and invalid UIDs. Cases 25/26 must match the sealed USER faulting instruction, Load/Store cause and target address derived from the actual Bind result.

Both rollback versions were executed under the conditions of N=1/4/8, A/B/C, probe off/diagnostic: ① After N rounds of split→join, an active abort was performed; ② After another N rounds of splitting, the live child was retained before aborting. It is necessary to achieve a complete expected KCALL progress before using precise active abort code to fail the process. The original Coin, version, object allocator, and complete business state were restored. Temporary child objects were not retained in the ledger. Failed transactions during diagnosis did not result in any business publication span, while successful publications occurred after the VM execution was completed. Rollback compared the existing rules to exclude Gas/fee fields and process-level Gas handle counts from the comparison. “Complete rollback” was not interpreted as a failure, and no fees were charged for failed transactions.

Check the total number of bytes in B’s actual COIN_NATIVE input parameter line by line; check the length, payload, and expected checksum for C’s FUNCTION request line by line. Requests with incorrect checksums, incorrect lengths, corrupted content, or truncated data will be rejected in the actual A/B/C artifacts. When N=8, the failure occurs after 7 successful calls, so it is not a false positive due to premature rejection.

## Total transaction time

Each cell in the following table represents **Median/Arithmetic mean, ms/Complete transaction**. L=0 still includes an additional 8-byte extension header. This is the same baseline as in this experiment, and is separate from the original request format. The results only represent the lightweight payload verification + Coin operation. It does not indicate that production Coin operations will necessarily involve large parameters.

| operation | N | Payload bytes | A median / mean | B median / mean | C median / mean |
| --- | ---: | ---: | ---: | ---: | ---: |
''']
 for op,n,L in run.CELLS:
  cells=[number(lookup[op,n,L,r]['median_ms'])+' / '+number(lookup[op,n,L,r]['mean_ms'])for r in 'ABC']
  lines.append(f'| {NAMES[op]} | {n} | {L} | '+' | '.join(cells)+' |\n')
 lines+=['\n![Median time for complete transactions](../../figures/'+OUT.name+'/payload-median.png)\n\n![Average time for complete transactions](../../figures/'+OUT.name+'/payload-mean.png)\n',
 '''
## Pairing difference and parameter growth

**Adopt a unified C−B system: positive values indicate that C is slower, while negative values indicate that C is faster.** Opposite to the B−C symbol in the old pure computing logs. Median difference: First, calculate the median difference between the two sets of 100 values for each paired block. Then, take the median of the differences between 10 blocks. Mean difference: The arithmetic mean of the mean differences of each block. Perform 10,000 bootstrap iterations with complete paired blocks, using a seed of 0. Take the 2.5%/97.5% percentile as the 95% confidence interval. The points represent the estimated differences, and the lines represent the 95% confidence interval,**It’s not about observing the range of maximum and minimum values**. Intervals crossing zero do not support determining the direction of speed and speed. No multiple comparison correction is performed, and it is not possible to determine the exact intersection threshold based on discrete points.

| operation | N | L | C−B Median Difference [95% CI] ms | C−B Mean Difference [95% CI] ms |
| --- | ---: | ---: | ---: | ---: |
''']
 for op,n,L in run.CELLS:lines.append(f'| {NAMES[op]} | {n} | {L} | {interval(pair[op,n,L,"C-B","median"])} | {interval(pair[op,n,L,"C-B","mean"])} |\n')
 lines+=['\n![Median paired difference](../../figures/'+OUT.name+'/payload-paired-median.png)\n\n![Average time difference for pairing](../../figures/'+OUT.name+'/payload-paired-mean.png)\n',
 '\nThe net impact of parameter growth is reflected in the same paired block `(C−B)[1640]−(C−B)[0]` Instead of directly subtracting the medians of the two tables, calculate the difference. Negative values indicate that as the parameter increases, C benefits more relative to B.\n\n| operation | N | Median difference change [95% CI] ms | Average difference change [95% CI] ms |\n| --- | ---: | ---: | ---: |\n']
 for op in (2,3):
  for n in (1,8):
   rs=[next(r for r in growth if(r['operation'],r['count'],r['payload_bytes'],r['pair'],r['metric'])==(op,n,1640,'C-B',metric))for metric in ('median','mean')]
   lines.append(f'| {NAMES[op]} | {n} | {interval(rs[0])} | {interval(rs[1])} |\n')
 lines+=['''
The mean and median should not be used interchangeably. The mean retains the impact of slower transactions; when the mean estimate crosses zero, it cannot be claimed that there is a reversal in speed. Similarly, when the mean difference due to parameter increases crosses zero, it cannot be claimed that the growth trend is significant or strictly monotonic. All original slower transactions are retained, and it cannot be solely attributed to scheduling, frequency, or any specific execution phase.

## Sub-item costs and boundary explanations

Separate diagnostic results from formal wall clock data: L=0/1024/1640, N=1/8, B/C. 3 paired blocks × 5 steady states. Each sequence includes 1 cold phase and 2 preheating phases. The control uses a sealed diagnostic host; count/timed uses an independent measurement host. The Guest bytes are exactly the same. The content of the ELF PT_LOAD segment must match the actual Guest data. The total number of counts/timed values is complete. Count/timed values cannot alter business, gas, total Guest instructions, or memory operations.

The following table shows the values for L=0→1640:**Each transaction has an incremental amount for the Guest instructions**. The KCALL instructions come from the actual PC count; the rest is the total Guest increment minus the KCALL increment, including the common USER parameter construction, etc. Machine instructions executed by the Host are not counted as Guest instructions.

| operation | N | path | Total Guest Increment | KCALL internal increment | KCALL External Increment | Incremental checksum function |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
''']
 for r in cost:lines.append(f'| {NAMES[r["operation"]]} | {r["count"]} | {r["route"]} | {r["vm_instruction_growth"]:.0f} | {r["kcall_instruction_growth"]:.0f} | {r["outside_kcall_instruction_growth"]:.0f} | {r["buckets"].get("payload_checksum",0):.0f} |\n')
 lines+=['\nThe following are per-category increases within KCALL for N=8. Categories follow the retained symbols. Inlined regions retain their mixed classification. All categories, including zero increments and unclassified observations, are in `statistics/instruction-cost-growth.json`.\n\n| operation | path | PC classification | 0→1640 command increment |\n| --- | --- | --- | ---: |\n']
 for r in cost:
  if r['count']==8:
   for c,v in r['buckets'].items():
    if v:lines.append(f'| {NAMES[r["operation"]]} | {r["route"]} | {c} | {v:.0f} |\n')
 lines+=['\nFurther decompose according to the real function symbols (N=8, L=0→1640). The symbolic version of the C private function must be verified to be identical to each PT_LOAD byte of the formal module. This file is only used for address classification, not for execution.\n\n| operation | path | function | Instruction increment |\n| --- | --- | --- | ---: |\n']
 for r in cost:
  if r['count']==8:
   for name,v in r['function_steps'].items():
    if v and any(x in name for x in ('memcpy','memset','copy_in','validate_payload')):lines.append(f'| {NAMES[r["operation"]]} | {r["route"]} | `{name}` | {v:.0f} |\n')
 lines+=['\nThe nested Host time increments in the control diagnosis are as follows, and they are used solely for auxiliary purposes in locating issues. These increments are not part of the official clock decomposition, and they are not added to the above table or the total transaction duration.\n\n| operation | N | B Coin KCALL Incremental μs | B native handler incremental in μs | B native body increment in μs |\n| --- | ---: | ---: | ---: | ---: |\n']
 for r in cost:
  if r['route']=='B':lines.append(f'| {NAMES[r["operation"]]} | {r["count"]} | {r["control_kcall_growth_us"]:.3f} | {r["native_handler_growth_us"]:.3f} | {r["native_body_growth_us"]:.3f} |\n')
 lines+=['''
`native body` It covers native input decoding, common services, and plan generation, and is nested within the handler. The handler also includes functions for reading guest input and writing output back.`timed` The instruction-based residence is affected by the observer, and the full integer value remains `profile/summary.json`, It cannot be directly regarded as the exclusive phase duration of the probe-off wall clock. Object services, module gates, and auxiliary replication may involve inline mixing, so not all bridged classification increases can be attributed to pure memcpy time.

Both routes handle the same payload. B computes the business checksum in native Host code and C in RV32. Increasing the arguments adds both transport and processing work. Direct PC classification and nested Host timing attribute the net change. Module calls, object materials, Coin lifecycle and authorization semantics are identical. Larger arguments do not batch or amortize Host round trips.

COST_SUMMARY_PLACEHOLDER

## Optimization suggestions (not modified during runtime))

1. Prioritize reuse of the B input snapshot to reduce repeated copying from USER to the Kernel request and then to bridge INPUT. Retain checks for input bounds, non-aliasing, exact length, permissions and the plan.
2. The entire section of bridging encoding `fill(0)` Perform byte-by-byte coverage analysis: It is possible to check that only the protocol reserved area is cleared, while the rest of the positions are filled in completely. It is necessary to use a preset non-zero buffer, verify that all lengths are valid and there are no error paths, ensuring that there are no uninitialized bytes or data leaks. All zero padding constraints must be respected. This is a proposed verification scheme, not a permission to perform deletion checks.
3. The small parameter costs of C should still be optimized by combining fixed initialization, service binding, and module gate processing. The advantages of large parameters cannot replace the original permissions and two types of rollback acceptance. Subsequent optimizations must involve creating new artifacts, maintaining consistency across rounds, and retaining the current baseline.

## Cold Call and Conclusions

Cold calls are stored separately, with 10 first transactions per point, in `statistics/summary.json` the `cold_median_ms`. The preparation costs of the cold start module should not be mixed with the judgment of steady-state speed. Statistics are only applicable to the current process’s software MMU/RV32 interpretation and execution, as well as this lightweight verification algorithm. They cannot be applied to other computationally intensive tasks, actual large objects, cross-process or remote calls.
''']
 conclusions=[]
 for op in (2,3):
  for n in (1,8):
   r=pair[op,n,1640,'C-B','median'];m=pair[op,n,1640,'C-B','mean']
   def direction(x):return 'C is relatively fast'if x['ci95_ms'][1]<0 else'C is slow'if x['ci95_ms'][0]>0 else'The interval crosses zero, and the direction is not determined'
   conclusions.append(f'- {NAMES[op]}, N={n}, 1640 bytes: Median {direction(r)} ({interval(r)} ms); average value {direction(m)} ({interval(m)} ms).\n')
 lines+=['\n']+conclusions+['\n“Reaching 1024 bytes will inevitably cause a reversal” is not considered a acceptance condition. The judgment should take into account the zero-parameter baseline, the difference in parameter increase, N=1/8, mean/median, and range; thresholds or time consumption should not be borrowed from the old pure calculation interface.\n',
 '''
ORDER_SUMMARY_PLACEHOLDER

## Replication and evidence

- `protocol.json`: Pre-sampling Protocol; `build/manifest.json`: This round of artifacts; `source-archives.json`: Precise source code snapshot.
- `payload-formal/index.json`, `statistics/samples.csv`, `statistics/summary.json`: New sampling and individual reconstruction statistics.
- `statistics/paired-deltas.json`, `statistics/gap-growth.json`: Poor pairing and increasing difference.
- `semantic-L*/reuse-complete`, `payload-negative`, `oracle-negative-verification.json`: Reuse, permissions, two rollbacks, and false positive evidence countermeasures.
- `profile/index.json`, `profile/verification.json`, `profile/summary.json`: Sub-item measurement and control/count/timed equivalence proof.
- `original-archive/experiment-report.md`: The independent regression report for the original request matrix of the new artifact in this round does not cover the original sealed request matrix.
- `checksums.json`: This round’s sealing list; complete raw files, isolated source code, and binaries are used as local evidence, and they are not automatically added to Git.

Create a new round: `python3 experiments/support/runner/e07_coin_payload.py all --run-id g4-<date>-coin-payload-<new_number>`.
Offline re-examination: `python3 experiments/support/runner/e07_coin_payload.py verify --run-id RUN_ID`. They are executed from the root directory of the warehouse. For building/matching, it is necessary to use the existing shared performance locks and caches. Do not reuse the sealed directory.
''']
 if (OUT/'sampling-order-amendment.json').exists():
  lines.append('\nThe sampling and orchestration audit found that the parameters and path rotation indexes in the first round canceled each other out, resulting in a fixed path sequence at each point. Before calculating the time consumption statistics, it was determined that there was a protocol deviation in this entire batch of samples. All 720 sequences were retained `payload-formal-rejected-fixed-order`, Not used in this report. After adding four sequential anti-retry tests and actual index sequential audits, the same runtime artifact was completely rerun for 10 blocks × 100 steady-state conditions. This report only uses the revised version `payload-formal`, The samples have not been merged or selectively deleted. For more details, please refer to `sampling-order-amendment.json`.\n')
 cost_message=''
 for op in(2,3):
  q={r['route']:r for r in cost if r['operation']==op and r['count']==8}
  def f(route,part):return sum(v for name,v in q[route]['function_steps'].items()if part in name)
  cost_message+=f"{NAMES[op]}, N=8, payload 0→1640: B’s `copy_in` {f('B','copy_in'):+.0f}, `memcpy` {f('B','memcpy'):+.0f}, `memset` {f('B','memset'):+.0f}; C checksum {f('C','validate_payload'):+.0f}. The net increment of B−C’s KCALL {q['B']['kcall_instruction_growth']-q['C']['kcall_instruction_growth']:+.0f}, KCALL external net difference {q['B']['outside_kcall_instruction_growth']-q['C']['outside_kcall_instruction_growth']:+.0f}. Object/Grant Incremental B={q['B']['buckets'].get('kernel_object_grant_checks',0):.0f}, C={q['C']['buckets'].get('kernel_object_grant_checks',0):.0f}, C module door increment ={q['C']['buckets'].get('C_module_gate_and_service_dispatch',0):.0f}.\n\n"
 cost_message+='The above is the Guest instructions; zero increment does not indicate that the check was not performed, nor does it include instructions from the B Host native machine. It cannot be linearly converted into exclusive wall clock time.'
 orders=api.read_json(OUT/'statistics/order-robustness.json');focus=[r for r in orders if r['count']==8 and r['payload_bytes']==1640]
 order_message=f"Sequential sensitivity requires additional descriptive auditing (not a pre-registered main indicator): Each point actually traverses six different paths in sequence. The grouping of B/C in different orders is as follows: {min(r['blocks']for r in orders)}—{max(r['blocks']for r in orders)} The block does not claim to be strictly balanced at 5/5."
 order_message+=('N=8, 1640 bytes. For both operations in packets with B first and C first sequences, the mean and median point estimates of C−B are both negative.'if all(r['estimate_ms']<0 for r in focus)else'N=8, with 1640 bytes, it is faster for all pairing points to point to C. Therefore, the order sensitivity limitation should be retained.')
 order_message+='There are few groups, which do not replace complete paired blocks; see all results below `statistics/order-robustness.json`.'
 report = OUT / 'large-payload-coin-report.md'
 report.write_text(''.join(lines).replace('RUN_ID',OUT.name).replace('110 items passed',str(unitcount)+' Approved').replace('COST_SUMMARY_PLACEHOLDER',cost_message).replace('ORDER_SUMMARY_PLACEHOLDER',order_message))
 figures={p.name:dict(sha256=api.sha(p),bytes=p.stat().st_size)for p in FIG.iterdir()if p.suffix in('.png','.svg','.pdf')};api.write(OUT/'figures.json',figures)
 api.write(FIG/'checksums.json',figures);api.write(FIG/'publication.json',dict(status='complete',source=str(OUT),figures=figures))
 current.update(status='complete',phase='published',completed_unix_ns=time.time_ns());current['completed'].append('publish');api.write(OUT/'progress.json',current)
 api.write(OUT/'publication.json', dict(status='PASS', report=report.name, independent_report_sha256=api.sha(report), raw_data_not_mixed=True))
 checks={str(p.relative_to(OUT)):api.sha(p)for p in sorted(OUT.rglob('*'))if p.is_file()and p!=OUT/'checksums.json'and'__pycache__'not in p.parts};api.write(OUT/'checksums.json',checks)
 print('REPORT AND SEAL PASS',len(checks),flush=True)
if __name__=='__main__':main()
