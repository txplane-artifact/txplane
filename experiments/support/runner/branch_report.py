"""Export the frozen branch cohort without inventing aggregate scientific PASS.

Numerical cells retain their native JSON pointers and SHA-256. This exporter
does not reinterpret timing denominators, manufacture intervals or omit failed
jobs. Experiment-specific collectors remain the statistical authorities.
"""
import argparse
import csv
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path

from build_storage import verify_provenance
from e05_experiment import read, require, write

ROOT = Path(__file__).resolve().parents[3]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def scalars(value, pointer=''):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from scalars(item,pointer+'/'+str(key).replace('~','~0').replace('/','~1'))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from scalars(item,pointer+'/'+str(i))
    else:
        require(value is None or type(value) in (str,int,float,bool), 'non-JSON matrix cell')
        yield pointer, value


def contained(root, name):
    path=Path(name)
    require(not path.is_absolute() and '..' not in path.parts, 'report locator must be repository-relative')
    full=root/path
    require(full.resolve().is_relative_to(root), 'report locator escapes repository')
    return full


def timings(campaign, plan, state, out):
    """Wall durations are supervision evidence, never benchmark service time."""
    rows=[]
    for job in plan['jobs']:
        directory=campaign/'jobs'/job['id']
        launch=read(directory/'launch.json') if (directory/'launch.json').is_file() else {}
        end=state['completed'].get(job['id'],{})
        rows.append(dict(group=job.get('timing_group',job.get('evidence',{}).get('experiment','COMMON')),
            job=job['id'],phase_scope=job.get('phase_scope','build + validation + sampling'),
            state=end.get('state','NOT_COMPLETED'),started_utc=launch.get('started_utc'),
            finished_utc=end.get('finished_utc'),elapsed_seconds=end.get('elapsed_seconds'),
            wait_from_campaign_start_seconds=launch.get('wait_from_campaign_start_seconds'),
            physical_cores=len(job['cpus']),cpus=','.join(map(str,job['cpus'])),
            returncode=end.get('returncode'),outcome=end.get('outcome'),
            profile=job.get('evidence',{}).get('profile','preparation')))
    groups=[]
    for group in sorted({r['group'] for r in rows}):
        selected=[r for r in rows if r['group']==group]
        completed=[r for r in selected if r['elapsed_seconds'] is not None]
        start=min((r['started_utc'] for r in completed),default=None)
        finish=max((r['finished_utc'] for r in completed),default=None)
        groups.append(dict(group=group,jobs=len(selected),finished_jobs=len(completed),
            failed_or_unfinished_jobs=sum(r['state']!='EXECUTED' for r in selected),
            started_utc=start,finished_utc=finish,
            accumulated_job_seconds=sum(r['elapsed_seconds'] for r in completed),
            wall_span_seconds=(datetime.fromisoformat(finish)-datetime.fromisoformat(start)).total_seconds() if finish else None,
            allocated_core_seconds=sum(r['elapsed_seconds']*r['physical_cores'] for r in completed)))
    for name,records in [('timing-jobs.csv',rows),('timing-E01-E10.csv',groups)]:
        with (out/name).open('x',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=list(records[0]));writer.writeheader();writer.writerows(records)
    write(out/'timing.json',dict(schema='txplane.branch-timing.v1',jobs=rows,groups=groups,
        campaign_wall_seconds=state['elapsed_seconds'],
        definitions=dict(accumulated_job_seconds='Sum of actual job wall durations; parallel jobs may overlap',
            wall_span_seconds='First group job start through last finish, including internal scheduling gaps',
            allocated_core_seconds='Reserved physical cores multiplied by wall duration; not measured CPU consumption',
            wait_from_campaign_start_seconds='Includes prerequisites and CPU/cache resource wait'),
        comparability='Repeat the registered sample counts, CPU allocation, toolchains and cache/reuse policy when estimating master; cold builds may differ'))
    return groups


def export(campaign, out, *, root=ROOT):
    root,campaign,out=map(lambda p:Path(p).resolve(),(root,campaign,out))
    require(not out.exists(), 'select a new report output')
    source=verify_provenance(campaign/'source')
    require(not source['dirty'], 'cohort report requires its committed frozen source')
    plan,state=read(campaign/'preregistered.json'),read(campaign/'state.json')
    require(state['source_commit']==source['base_commit'],'coordinator/source differs')
    out.mkdir(parents=True)
    durations=timings(campaign,plan,state,out)
    records,values,files=[],[],{}
    for job in plan['jobs']:
        evidence=job.get('evidence')
        if evidence is None:continue
        record=dict(job=job['id'],experiment=evidence['experiment'],scope=evidence['scope'],
            execution=state['completed'].get(job['id'],dict(state='NOT_COMPLETED')),
            cpus=job['cpus'],profile=evidence['profile'],source_status='NOT_AVAILABLE',documents=[])
        path=contained(root,evidence['source_directory'])
        if (path/'source.json').is_file():
            frozen=verify_provenance(path)
            require(frozen==source, 'another source entered the cohort: '+job['id'])
            record['source_status']='MATCHED'
        for name in evidence['summaries']:
            path=contained(root,name)
            if not path.is_file():
                record['documents'].append(dict(path=name,state='MISSING'))
                continue
            content=read(path)
            digest=sha(path)
            files[name]=dict(sha256=digest,value=content)
            record['documents'].append(dict(path=name,state='RECORDED',sha256=digest))
            for pointer,value in scalars(content):
                values.append(dict(experiment=evidence['experiment'],job=job['id'],profile=evidence['profile'],
                    source=name,sha256=digest,pointer=pointer,type=type(value).__name__,
                    value=json.dumps(value,ensure_ascii=False,allow_nan=False),
                    unit='as defined by the native field and protocol'))
        records.append(record)
        lines=['# '+job['id']+' Branch experiment records','',evidence['scope'],'',
            'Source code: `'+source['base_commit']+'`. agreement:`'+evidence['profile']+'`.',
            'Execution status: `'+record['execution']['state']+'`; Source code identity:`'+record['source_status']+'`.','',
            'Specific semantic criteria, sample size, capacity rejection, and statistical qualifications shall be based on the following native verification and statistics.','']
        for doc in record['documents']:
            link=os.path.relpath(root/doc['path'],out/'groups')
            lines.append('- ['+Path(doc['path']).name+']('+link+'): '+doc['state'])
        lines+=['','This round is a branch pilot measurement; no full PAPER_BASE publishing qualification has been granted.',
            'Different CPU partitions still share the same cache, memory, and host environment; they cannot directly replace the fully integrated system on the official baseline.','']
        (out/'groups').mkdir(exist_ok=True)
        (out/'groups'/(job['id']+'.md')).write_text('\n'.join(lines))
    experiments={r['experiment'] for r in records}
    require({f'E{i:02}' for i in range(1,11)}<=experiments,'report plan omitted an E01--E10 group')
    write(out/'matrix.json',dict(schema='txplane.branch-data-matrix.v1',source_commit=source['base_commit'],
        profile='branch-pilot',formal_paper_acceptance=False,jobs=records,documents=files))
    with (out/'matrix.csv').open('x',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=('experiment','job','profile','source','sha256','pointer','type','value','unit'))
        writer.writeheader();writer.writerows(values)
    lines=['# OPT-012 This branch E01–E10 experimental data and reports','',
        'Common source code: `'+source['base_commit']+'`.','',
        'This time, the frozen quick/pilot protocol is used; the complete directory points are retained. The number of cold, preheating, steady-state, and independent blocks for each group is as per the original plan.',
        'Failure, incomplete, and capacity rejection remain in their original categories. When there are no valid observations, neither a successful TPS score will be recorded, and no confidence intervals will be generated.','',
        '[Complete data matrix in JSON format](matrix.json) · [Receipt with SHA-256 and JSON pointer data matrix CSV](matrix.csv)','',
        '| Group/Task | Execution status | source code | agreement |','| --- | --- | --- | --- |']
    for record in records:
        lines.append('| ['+record['job']+'](groups/'+record['job']+'.md) | '+record['execution']['state']+
            ' | '+record['source_status']+' | '+record['profile']+' |')
    lines+=['','The completion of the process, functional criteria, performance sampling, and archiving of evidence have been verified. “EXECUTED” only indicates that the command has completed successfully.',
        'The concurrent groups use different physical cores, and the same shared activity lock is held by the coordinator. The largest E10 core count uses a full-machine barrier.',
        'Complete E06/H6-S, full-event, unimplemented counter admin set/delete, and untested alternative ABI will not be deemed approved due to the limited scope of this round of results.','',
        '## Execution time','',
        '[Task-specific duration](timing-jobs.csv) · [E01–E10 Summary](timing-E01-E10.csv) · [timing caliber](timing.json)','',
        '| Experiment | Cumulative running minutes | The span of the wall clock in terms of minutes | Unsuccessful tasks |',
        '| --- | ---: | ---: | ---: |']
    for row in durations:
        span='—' if row['wall_span_seconds'] is None else f"{row['wall_span_seconds']/60:.2f}"
        lines.append(f"| {row['group']} | {row['accumulated_job_seconds']/60:.2f} | {span} | {row['failed_or_unfinished_jobs']} |")
    lines+=['','The cumulative running time may exceed the wall clock span due to parallel processing within the group. Queuing, admission, and artifact reuse are listed separately in the task-by-task table.',
        'The master must align the sampling scale and cache status simultaneously during re-testing estimates. The process wall clock in this table is not equal to the transaction service time mentioned in the paper.','']
    (out/'report.md').write_text('\n'.join(lines))
    write(out/'report.json',dict(schema='txplane.branch-report.v1',source_commit=source['base_commit'],
        campaign=str(campaign.relative_to(root)),plan_sha256=sha(campaign/'preregistered.json'),
        generator_sha256=sha(Path(__file__)),jobs=len(records),scalar_cells=len(values),
        input_files={n:v['sha256'] for n,v in files.items()},formal_paper_acceptance=False,
        products={str(p.relative_to(out)):sha(p) for p in out.rglob('*') if p.is_file()}))
    return read(out/'report.json')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--campaign',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(export(args.campaign,args.output),ensure_ascii=False))
