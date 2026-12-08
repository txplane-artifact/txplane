#!/usr/bin/env python3
"""Prepare an immutable E06 operational package; never starts/stops a campaign."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

RUNNER = ('e06_parallel.py', 'e06_continuation.py', 'e06_campaign.py',
          'e06_acceptance.py', 'storage_scheduling.py', 'e06_recovery.py', 'e06_assignments.py',
          'e06_handoff.py', 'e06_work_queue.py', 'e06_admission.py', 'e06_processing.py',
          'e06_evidence_analysis.py')
SCRIPTS = ('e06_compact.py', 'e06_continue.py', 'e06_image_disks.py',
           'e06_image_migrate.py', 'e06_mount_cleanup.py', 'e06_operator_handoff.py',
           'e06_archive_operator.py', 'e06_postprocess.py')


def prepare(source, measurement_repository, output):
    source, measurement_repository, output = map(lambda p:Path(p).resolve(), (source,measurement_repository,output))
    if output.exists(): raise ValueError('operator output must be a new directory')
    git = lambda *args: subprocess.check_output(['git','-C',str(measurement_repository),*args],text=True).strip()
    if git('status','--porcelain'): raise ValueError('measurement repository must remain clean')
    commit = git('rev-parse','HEAD')
    files = {name:source/'experiments/support/runner'/name for name in RUNNER}
    files.update({name:source/'scripts/e06'/name for name in SCRIPTS})
    contents = {name:path.read_bytes() for name,path in files.items()}
    output.mkdir(parents=True)
    for name,data in contents.items():
        (output/name).write_bytes(data)
        if files[name].read_bytes()!=data: raise ValueError(f'operator source changed: {name}')
    manifest = {'schema':'txplane.e06-operational-controller.v1',
                'files':{name:hashlib.sha256(data).hexdigest() for name,data in contents.items()},
                'measurement_repository':str(measurement_repository),'measurement_commit':commit,
                'measurement_worker':'experiments/support/runner/e06_parallel.py',
                'scope':'operational storage, whole-unstarted-group handoffs and audit; worker comes from measurement repository',
                'storage_verification':'quick: superblock, mounted inventory and image SHA256; no full source comparison',
                'science_pass':False}
    # Publish manifest last; incomplete packages cannot pass launcher verification.
    with (output/'operator.json').open('x') as stream:
        json.dump(manifest,stream,indent=2); stream.write('\n')
    return {'operator':str(output),'manifest_sha256':hashlib.sha256((output/'operator.json').read_bytes()).hexdigest(),
            'state':'PREPARED_NOT_DEPLOYED','science_pass':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[2])
    parser.add_argument('--measurement-repository',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(prepare(args.source,args.measurement_repository,args.output),indent=2))
