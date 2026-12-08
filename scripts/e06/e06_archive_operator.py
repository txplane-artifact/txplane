#!/usr/bin/env python3
"""Run handoff-aware archive acceptance with explicitly frozen dependencies."""
import argparse
import json
from pathlib import Path
import sys
import subprocess

from e06_continue import module


def load(operator, repository):
    operator, repository = Path(operator).resolve(), Path(repository).resolve()
    sys.path.insert(0, str(repository/'experiments/support/runner'))
    from t6_scan import read, require
    from storage import sha
    manifest = read(operator/'operator.json')
    require(manifest['measurement_repository'] == str(repository), 'wrong measurement dependency repository')
    require(subprocess.check_output(['git','-C',str(repository),'rev-parse','HEAD'],text=True).strip()
            == manifest['measurement_commit'], 'archive dependency commit changed')
    require(not subprocess.check_output(['git','-C',str(repository),'status','--porcelain'],text=True).strip(),
            'archive dependency working tree changed')
    for name, checksum in manifest['files'].items():
        require(Path(name).name == name and sha(operator/name) == checksum, 'operator package changed')
    require(Path(__file__).resolve() == operator/'e06_archive_operator.py', 'run the immutable archive tool')
    for name in ('e06_admission', 'e06_work_queue', 'e06_assignments', 'e06_handoff', 'e06_parallel',
                 'e06_continuation', 'e06_recovery', 'e06_evidence_analysis'):
        require(name+'.py' in manifest['files'], 'archive dependency missing')
        module(name, operator/(name+'.py'))
    acceptance = module('e06_acceptance', operator/'e06_acceptance.py')
    acceptance.ROOT = repository/'experiments'
    acceptance.FORMAL = acceptance.ROOT/'e06-cost-breakdown/config/formal-matrix.json'
    require(acceptance.FORMAL.is_file(), 'frozen formal matrix unavailable')
    return acceptance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check-imports', 'accept', 'verify'))
    parser.add_argument('--repository', required=True, type=Path)
    parser.add_argument('--operator', required=True, type=Path)
    parser.add_argument('--collection', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--storage-mode', choices=('copy', 'reference'), default='copy')
    parser.add_argument('--result-file', type=Path)
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--memory-gib', type=int, default=112)
    parser.add_argument('--checkpoints', type=Path)
    parser.add_argument('--processing-progress', type=Path)
    args = parser.parse_args()
    acceptance = load(args.operator, args.repository)
    from t6_scan import read, require
    executor = None
    if args.checkpoints is not None:
        for destination in (args.checkpoints, args.processing_progress):
            if destination is None:
                continue
            destination = destination.resolve()
            for source in (args.collection, args.archive, args.operator):
                if source is not None:
                    source = source.resolve()
                    require(not (destination.is_relative_to(source) or source.is_relative_to(destination)),
                            'processing output overlaps immutable evidence or operator')
        require('e06_processing.py' in read(args.operator/'operator.json')['files'], 'parallel operator dependency missing')
        processing = module('e06_processing', args.operator/'e06_processing.py')
        from storage import sha as file_sha
        executor = processing.Executor(args.checkpoints, workers=args.workers, memory_bytes=args.memory_gib * 2**30,
            binding=file_sha(args.operator/'operator.json'), namespace=args.action, progress=args.processing_progress)
        require(args.storage_mode == 'reference', 'parallel processing requires reference storage')
    else:
        require(args.workers == 1, 'multiple workers require bound checkpoints')
    if args.action == 'check-imports':
        result = {'status':'ARCHIVE_OPERATOR_IMPORTS_PASS', 'formal_config':str(acceptance.FORMAL)}
    elif args.action == 'accept':
        require(args.collection is not None and args.archive is not None, 'accept requires collection and archive')
        campaign = read(args.collection/'campaign.json')
        from e06_parallel import check_collection
        check_collection(args.collection, campaign)
        runs = [args.collection/name for name in read(args.collection/'completed.json')['runs']]
        result = acceptance.accept(runs[0], args.archive, additional_runs=runs[1:],
                                   campaign_path=args.collection/'campaign.json',
                                   storage_mode=args.storage_mode, executor=executor)
    else:
        require(args.archive is not None, 'verify requires archive')
        result = acceptance.verify(args.archive, executor=executor)
    if args.result_file:
        from e06_postprocess import save
        save(args.result_file, result)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
