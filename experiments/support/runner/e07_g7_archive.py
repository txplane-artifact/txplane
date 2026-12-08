"""Finalize only a fully admitted G7 paper run, with portable replay and SVG.

Measured directories remain immutable. The first archive must live outside the
checkout so frozen scripts cannot accidentally rely on current repository files.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from e05_experiment import inventory, read, require, write
from e07_g7_evidence import copy_run
from e07_g7_build import sha
from e07_g7_experiment import verify as verify_run
from e07_g7_contract import plan, verify_schedule

ACCEPTANCE_SCHEMA = 'txplane.e07.g7.archive-acceptance.v3'
RECONSTRUCTED = ('g7-execution-organization.svg','chart-data.json','qualification.json',
                 'latency.tsv','paired-differences.tsv','depth-memory.tsv','plot-requirements.lock.txt')


def population(protocol):
    verify_schedule(protocol)
    require(protocol['profile']=='paper','G7 final archive requires paper protocol')
    jobs=protocol['jobs']
    return (len(jobs),sum(j['steady'] for j in jobs),sum(j['cold'] for j in jobs),sum(j['warmup'] for j in jobs))


def eligible(summary, statistics, protocol=None):
    expected=population(plan('paper',1) if protocol is None else protocol)
    require(summary['profile']=='paper' and summary['status']=='PASS' and
        summary['implementation_accepted'] and summary['semantic_accepted'] and
        summary['performance_accepted'] and statistics['timer_qualified'] and
        statistics['paper_sampling_complete'] and summary['executed_sequences']==expected[0] and
        sum(r['successful'] for r in statistics['distributions'])==expected[1],
        'G7 final archive requires admitted, complete paper sampling')


def audit(directory, output):
    """Replay frozen code, then reject self-consistently rehashed mutations."""
    directory,output=Path(directory),Path(output);output.mkdir()
    script=directory/'replay/experiments/support/runner/e07_g7_experiment.py'
    argv=[sys.executable,'-B',str(script),'verify',str(directory)]
    env=os.environ.copy();env.pop('PYTHONPATH',None);env['PYTHONDONTWRITEBYTECODE']='1'
    rows=[]
    def invoke(name,accepted):
        with (output/(name+'.stdout')).open('x') as so,(output/(name+'.stderr')).open('x') as se:
            result=subprocess.run(argv,cwd=output,env=env,stdout=so,stderr=se,timeout=1200)
        rows.append(dict(name=name,expected_accept=accepted,returncode=result.returncode,
                         stdout_sha256=sha(output/(name+'.stdout')),stderr_sha256=sha(output/(name+'.stderr'))))
        write(output/'checks.json',rows)
        require((result.returncode==0)==accepted,'G7 portable audit differs: '+name)
    invoke('relocated-paper',True)
    job=read(directory/'run.json')['plan']['jobs'][0]
    raw=directory/'raw'/job['id'];record=directory/'records'/(job['id']+'.json')
    original=(raw/'result.json').read_bytes();original_record=record.read_bytes()
    mutations=(('request-binding',lambda r:r.__setitem__('request_sha256','00'*32)),
        ('driver-binding',lambda r:r.__setitem__('driver_sha256','00'*32)),
        ('missing-steady',lambda r:r['transactions'].pop()),
        ('legacy-frame-vm',lambda r:r['compiled'].__setitem__('execution_mode','frame-vm')))
    try:
        for name,mutate in mutations:
            result=json.loads(original);mutate(result);write(raw/'result.json',result)
            saved=json.loads(original_record);saved['files']=inventory(raw);write(record,saved)
            invoke(name,False)
            (raw/'result.json').write_bytes(original);record.write_bytes(original_record)
    finally:
        (raw/'result.json').write_bytes(original);record.write_bytes(original_record)
    # A missing block must fail even if the remaining raw records are untouched.
    absent=directory/'records'/(read(directory/'run.json')['plan']['jobs'][-1]['id']+'.json')
    kept=absent.read_bytes()
    try:
        absent.unlink();invoke('missing-block',False)
    finally:absent.write_bytes(kept)
    packet=directory/'admission/attribution'
    if packet.is_dir():
        # Repair all outer checksums too: a new self-consistent packet still
        # cannot replace the source-bound review or execute an unknown script.
        for name,target,mutate in (
            ('attribution-rehashed-summary',packet/'confirmation/summary.json',
             lambda b:json.dumps(json.loads(b)|{'steady_transactions':23999}).encode()),
            ('attribution-unreviewed-script',packet/'confirmation/procedure.py',
             lambda b:b+b'\n# unreviewed change\n')):
            paths=[target,packet/'manifest.json',directory/'admission/seal.json',
                   directory/'run.json',directory/'prepare.json']
            saved={p:p.read_bytes() for p in paths}
            try:
                target.write_bytes(mutate(saved[target]))
                manifest=read(packet/'manifest.json')
                manifest['files']={n:h for n,h in inventory(packet).items() if n!='manifest.json'}
                write(packet/'manifest.json',manifest)
                admission=read(directory/'admission/seal.json')
                admission['files']={n:h for n,h in inventory(directory/'admission').items() if n!='seal.json'}
                write(directory/'admission/seal.json',admission)
                metadata=read(directory/'run.json');metadata['admission_sha256']=sha(directory/'admission/seal.json')
                write(directory/'run.json',metadata)
                prepared=read(directory/'prepare.json')
                for n in ('run.json','admission/seal.json'):prepared['files'][n]=sha(directory/n)
                write(directory/'prepare.json',prepared);invoke(name,False)
            finally:
                for p,value in saved.items():p.write_bytes(value)
    checks=directory/'admission/checks.json'
    if checks.is_file() and read(checks).get('measurement_disclosure'):
        paths=[checks,directory/'admission/seal.json',directory/'run.json',directory/'prepare.json']
        saved={p:p.read_bytes() for p in paths}
        try:
            value=read(checks);value.pop('measurement_disclosure');write(checks,value)
            sealed=read(paths[1]);sealed['files']={n:h for n,h in inventory(directory/'admission').items() if n!='seal.json'}
            write(paths[1],sealed)
            meta=read(paths[2]);meta['admission_sha256']=sha(paths[1]);write(paths[2],meta)
            prepared=read(paths[3])
            for n in ('run.json','admission/seal.json'):prepared['files'][n]=sha(directory/n)
            write(paths[3],prepared);invoke('measurement-disclosure-omitted',False)
        finally:
            for p,value in saved.items():p.write_bytes(value)
    invoke('restored-paper',True)
    return rows


def create(source, destination):
    source,destination=Path(source).resolve(),Path(destination).absolute()
    require(not destination.exists() and not destination.is_symlink(),'G7 archive already exists')
    destination=destination.resolve();root=Path(__file__).resolve().parents[3]
    require(not destination.is_relative_to(root) and not destination.is_relative_to(source) and
        not source.is_relative_to(destination),'G7 initial archive must be outside the source checkout and run')
    summary,statistics=verify_run(source);protocol=read(source/'run.json')['plan']
    eligible(summary,statistics,protocol)
    expected=source/'replay/experiments/support/runner/e07_g7_archive.py'
    require(expected.is_file() and sha(expected)==sha(Path(__file__)),
        'G7 archive procedure was not frozen before paper sampling')
    # Do not copy unsealed Cargo directories or mutable status/summary files.
    destination.mkdir(parents=True);copied=destination/'run'
    copy_run(source,copied,family='quick');shutil.copytree(source/'admission',copied/'admission')
    rows=audit(copied,destination/'audit')
    relocated,chart=verify_run(copied);eligible(relocated,chart,protocol)
    require(relocated==summary and chart==statistics,'G7 relocation changed raw reconstruction')
    script=copied/'replay/experiments/support/runner/e07_g7_plot.py'
    env=os.environ.copy();env.pop('PYTHONPATH',None);env['PYTHONDONTWRITEBYTECODE']='1'
    # Run the frozen renderer twice against the relocated raw, never saved stats.
    for name in ('figures','reconstructed-figures'):
        argv=[sys.executable,'-B',str(script),str(copied),str(destination/name),
            '--semantic-directory',str(copied/'admission/semantics')]
        with (destination/(name+'.log')).open('x') as log:
            subprocess.run(argv,cwd=destination,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=1200,check=True)
    hashes={n:sha(destination/'figures'/n) for n in RECONSTRUCTED}
    require(all(sha(destination/'reconstructed-figures'/n)==h for n,h in hashes.items()),
            'G7 raw-to-SVG/table reconstruction differs')
    accepted=dict(schema=ACCEPTANCE_SCHEMA,status='PASS',
        implementation_accepted=True,semantic_accepted=True,performance_accepted=True,
        science_pass=True,scope='G7 frame-organization measurements and portable archive replay',
        sequences=population(protocol)[0],steady_transactions=population(protocol)[1],
        cold_transactions=population(protocol)[2],warmup_transactions=population(protocol)[3],
        prepare_sha256=sha(copied/'prepare.json'),admission_sha256=sha(copied/'admission/seal.json'),
        portable_checks=rows,reconstructed_files=hashes,transactions_reexecuted=False,
        memory_claim='unavailable physical/heap metrics remain unavailable; no memory-saving claim')
    if summary.get('calibration_disclosure'):
        accepted['calibration_disclosure']=summary['calibration_disclosure']
    if summary.get('measurement_disclosure'):
        accepted['measurement_disclosure']=summary['measurement_disclosure']
    write(destination/'acceptance.json',accepted)
    write(destination/'seal.json',dict(schema='txplane.e07.g7.archive.v1',files=inventory(destination)))
    return verify(destination)


def verify_receipt_schema(accepted, summary):
    if accepted['schema'] == ACCEPTANCE_SCHEMA:
        require('paper_ready' not in accepted, 'G7 v3 receipt contains a legacy publication field')
        return
    legacy_version = 2 if summary.get('measurement_disclosure') else 1
    require(accepted['schema'] == f'txplane.e07.g7.archive-acceptance.v{legacy_version}' and
            accepted.get('paper_ready') is True,
            'G7 legacy archive qualification binding differs')


def verify(directory):
    directory=Path(directory);seal=read(directory/'seal.json')
    require(seal['schema']=='txplane.e07.g7.archive.v1' and seal['files']==
        {n:h for n,h in inventory(directory).items() if n!='seal.json'},'G7 final archive changed')
    accepted=read(directory/'acceptance.json');summary,chart=verify_run(directory/'run')
    protocol=read(directory/'run/run.json')['plan'];eligible(summary,chart,protocol)
    verify_receipt_schema(accepted, summary)
    require(accepted['status']=='PASS' and
        (accepted['sequences'],accepted['steady_transactions'],accepted['cold_transactions'],
         accepted['warmup_transactions'])==population(protocol) and
        accepted['transactions_reexecuted'] is False and
        accepted['prepare_sha256']==sha(directory/'run/prepare.json') and
        accepted['admission_sha256']==sha(directory/'run/admission/seal.json') and
        all(accepted[k] is True for k in ('implementation_accepted','semantic_accepted',
            'performance_accepted','science_pass')),'G7 final qualification binding differs')
    rows=read(directory/'audit/checks.json')
    expected={'relocated-paper':True,'restored-paper':True,**{n:False for n in
        ('request-binding','driver-binding','missing-steady','legacy-frame-vm','missing-block')}}
    require(accepted.get('calibration_disclosure')==summary.get('calibration_disclosure'),
            'G7 final archive dropped or changed calibration disclosure')
    require(accepted.get('measurement_disclosure')==summary.get('measurement_disclosure'),
            'G7 final archive dropped or changed measurement limitations')
    if summary.get('measurement_disclosure'):
        expected['measurement-disclosure-omitted']=False
    if summary.get('calibration_disclosure'):
        expected.update({'attribution-rehashed-summary':False,'attribution-unreviewed-script':False})
    require(len(rows)==len(expected) and {r['name']:r['expected_accept'] for r in rows}==expected and
        rows==accepted['portable_checks'] and all((r['returncode']==0)==r['expected_accept'] for r in rows),
        'G7 portable acceptance is incomplete')
    for row in rows:
        for stream in ('stdout','stderr'):
            require(sha(directory/'audit'/(row['name']+'.'+stream))==row[stream+'_sha256'],'G7 audit output changed')
    require(set(accepted['reconstructed_files'])==set(RECONSTRUCTED) and all(
        sha(directory/name/n)==h for n,h in accepted['reconstructed_files'].items()
        for name in ('figures','reconstructed-figures')),'G7 reconstructed publication changed')
    return accepted


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=('create','verify'))
    parser.add_argument('directory',type=Path);parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    require(args.action=='verify' or args.output is not None,'G7 create requires --output')
    result=create(args.directory,args.output) if args.action=='create' else verify(args.directory)
    print(json.dumps(result,indent=2))
