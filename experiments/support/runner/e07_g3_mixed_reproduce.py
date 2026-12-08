"""Restore a sealed mixed build in a fresh checkout, replay, then execute smoke.

Explicit local source/artifact paths are inputs, not developer-directory runtime
dependencies. Existing destinations and changed source identities are rejected.
No checkout/reset is performed in the caller's repository; the only git apply
restores the sealed provenance patch into the newly created clone.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

from build_storage import source_identity, source_layout, verify_provenance
from e05_comp import command, write
from e07_security import ROOT, sha
from real_evidence import require


def reproduce(build, timed, output, cpu=None):
    build, timed, output = Path(build).resolve(), Path(timed).resolve(), Path(output).resolve()
    source = verify_provenance(build)
    manifest = json.loads((build / 'resolved.json').read_text())
    require(manifest['schema'] in ('txplane.e07.g3-mixed-build.v3', 'txplane.e07.g3-mixed-build.v4'), 'not a corrected build')
    branch = subprocess.check_output(['git', '-C', str(ROOT), 'branch', '--show-current'], text=True).strip()
    require(branch and subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip() == source['base_commit'],
            'select a local source repository at the recorded base before restoring')
    output.mkdir(parents=True, exist_ok=False)
    checkout = output / 'checkout'
    command(['git', 'clone', '--shared', '--single-branch', '--no-tags', '--branch', branch, ROOT, checkout], ROOT, output)
    command(['git', 'apply', '--check', build / 'source.patch'], checkout, output)
    command(['git', 'apply', build / 'source.patch'], checkout, output)
    require(source_identity(checkout) == source['files'], 'restored source bytes differ')
    require(source_layout(checkout) == source['layout'], 'restored modes/links differ')

    # Copy only sealed runtime evidence and tiny generated build descriptors.
    # No compiler cache, source checkout, prebuilt toolchain or target directory.
    bundle = checkout / 'experiments/results/relocated-mixed'
    relocated = bundle / 'build'
    relocated.mkdir(parents=True)
    for name, digest in manifest['files'].items():
        require(Path(name).name == name and sha(build / name) == digest, 'invalid/changed sealed artifact')
        shutil.copy2(build / name, relocated / name)
    shutil.copy2(build / 'resolved.json', relocated / 'resolved.json')
    profile = json.loads((build / 'compile-profile.json').read_text())
    names = set(profile['files']) | {'workspace-plain/guest.rs', 'workspace-static/guest.rs'}
    for name in names:
        require(not Path(name).is_absolute() and '..' not in Path(name).parts, 'invalid generated input name')
        target = relocated / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(build / name, target)
    copied_timing = bundle / 'timed'
    shutil.copytree(timed, copied_timing)
    # Only the locator in this copied plan is rebased. Frozen requests/raw stay
    # byte-identical, and their original paths are provenance, never opened.
    plan = json.loads((copied_timing / 'plan.json').read_text())
    require(plan['build_sha256'] == sha(relocated / 'resolved.json'), 'timing/build mismatch')
    original_plan = sha(copied_timing / 'plan.json')
    plan['build'] = '../build'
    write(copied_timing / 'plan.json', plan)
    runner = checkout / 'experiments/support/runner'
    command([sys.executable, '-B', runner / 'e07_g3_mixed_replay.py', copied_timing, '--output', bundle / 'replay'], checkout, output)
    argv = [sys.executable, '-B', runner / 'e07_g3_mixed.py', 'smoke', '--build', relocated, '--output', bundle / 'smoke']
    if cpu is not None:
        argv += ['--cpu', str(cpu)]
    command(argv, checkout, output)
    report = dict(status='PASS', base_commit=source['base_commit'],
                  source_patch_sha256=source['patch_sha256'], source_files=len(source['files']),
                  build_sha256=sha(relocated / 'resolved.json'), original_plan_sha256=original_plan,
                  relocated_plan_sha256=sha(copied_timing / 'plan.json'),
                  scope='Fresh checkout restored from base+patch; relocated artifact hashes, raw replay and four-placement live smoke. Not a rebuild or new performance claim.')
    write(output / 'verification.json', report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--timed', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int)
    args = parser.parse_args()
    print(json.dumps(reproduce(args.build, args.timed, args.output, args.cpu), indent=2))
