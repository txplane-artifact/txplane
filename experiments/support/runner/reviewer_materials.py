"""Prepare per-experiment admissions from local, verified evidence."""
import argparse
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile

from e05_experiment import write
from e07_g4_resource_gate import standalone_resource

ROOT = Path(__file__).resolve().parents[3]


def strict_receipt(root, meta, commit):
    from build_storage import record_source
    from control_strict import ABI_RELEASE, HEX40, _verify_commit, sha, verify_build

    release_inputs = (ABI_RELEASE + '/' + name for name in ('abi-lock.toml', 'wire-manifest.txt', 'profile-vectors.txt'))
    source_files = {name: sha(root / name) for name in release_inputs}

    cache = root / 'experiments/results/strict' / commit
    cache.mkdir(parents=True, exist_ok=True)
    # Two independently launched experiments must not both build this admission.
    with (cache/'software-mmu.lock').open('a') as lock, tempfile.TemporaryDirectory() as scratch:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = sorted((cache/'software-mmu').glob('run-*'))
        older = (run for run in cache.parent.glob('*/software-mmu/run-*')
                 if run.parent.parent != cache and HEX40.fullmatch(run.parent.parent.name))
        snapshot = Path(scratch) / 'source'
        for previous in [*current, *sorted(older)]:
            if previous.is_symlink() or not previous.is_dir():
                continue
            try:
                if previous.parent.parent == cache:
                    verification = _verify_commit(previous, commit, source_files=source_files)
                else:
                    if not snapshot.exists():
                        source = record_source(root, snapshot)
                        if source['dirty'] or source['base_commit'] != commit:
                            raise ValueError('strict cache consumer differs from the campaign checkout')
                    verification = verify_build(previous, snapshot, source_repo=root)
                    if verification.get('validation_source_commit', verification['source_commit']) != commit:
                        continue
            except (ValueError, OSError, KeyError, TypeError, IndexError):
                continue
            if verification['memory_backend'] == 'software-mmu':
                path = previous
                break
        else:
            before = set((cache/'software-mmu').glob('run-*'))
            env = dict(os.environ, TXPLANE_STRICT_SOURCE='1', TXPLANE_STABLE_RESULTS=str(cache))
            subprocess.run(['bash', root/'vm/scripts/e2e-txplane-stable-v1.sh', '--build-policy', 'source'],
                           cwd=root, env=env, check=True)
            new = set((cache/'software-mmu').glob('run-*')) - before
            if len(new) != 1:
                raise ValueError('strict run must produce exactly one new receipt')
            path, = new
            verification = _verify_commit(path, commit, source_files=source_files)
            if verification['memory_backend'] != 'software-mmu':
                raise ValueError('unexpected strict backend')
    (meta/'strict-run').symlink_to(path, target_is_directory=True)
    write(meta/'strict-verification.json', verification)
    write(meta/'admission.json', {'strict': str(path)})


def generate(action, meta, run_id, cpu, commit):
    if action == 'owner':
        write(meta/'resource-owner.json', standalone_resource())
    elif action == 'strict':
        strict_receipt(ROOT, meta, commit)
    elif action == 'crossover-build':
        from e08_crossover_build import prepare_cached
        write(meta/'crossover-cache.json', prepare_cached(ROOT, meta/'crossover-build'))
    elif action == 'g3-register':
        from reviewer_g3_evidence import register
        register(ROOT, meta, run_id, commit)
    elif action in ('g3-initial', 'g3-formal', 'g3-delivery'):
        from reviewer_g3_evidence import assemble
        assemble(ROOT, meta, run_id, cpu, action.removeprefix('g3-'))
    elif action == 'g4-config':
        base = ROOT/'experiments/results/E07/quick'
        off, trace = [str(base/(run_id + '-build-' + probe)/'build') for probe in ('off', 'trace')]
        og, tg = [str(base/(run_id + '-gates-' + probe)/'gates') for probe in ('off', 'trace')]
        write(meta/'g4-probes.json', dict(off_build=off, off_gates=og, trace_gates=tg))
        write(meta/'g4-calibration-input.json', dict(off_gates=og))
        write(meta/'g4-config.json', dict(resource_owner=str(meta/'resource-owner.json'), build=off, cpu=cpu,
              admission=dict(strict=str((meta/'strict-run').resolve(strict=True)), off_gates=og, trace_build=trace,
                             trace_gates=tg, calibration=str(base/(run_id + '-calibration')/'calibration'))))
    else:
        raise ValueError(action)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action')
    parser.add_argument('meta', type=Path)
    parser.add_argument('run_id')
    parser.add_argument('cpu', type=int)
    parser.add_argument('commit')
    args = parser.parse_args()
    generate(args.action, args.meta, args.run_id, args.cpu, args.commit)
