"""Bind the E09 frontend to the existing production panel's frozen VM profile.

The original training path remains required for rebuilding. Delivered metadata
and profile bytes support offline identity checks; the complete panel training
package must also be archived by the release coordinator.
"""
import json
from pathlib import Path
import shutil
import sys

from build_storage import source_identity
from e01_oracle import check
from e07_build import sha

PRODUCTS = ('pgo-binding.json', 'pgo-profile.profdata', 'pgo-protocol.json',
            'pgo-build.json', 'pgo-training.json')


def select(root, build):
    root = Path(root).resolve()
    sys.path.insert(0, str(root / 'scripts'))
    from build_tools.build_vm import select_profile
    identity = select_profile(build, 'software-mmu', root)
    # Use the production default recipe. There is no performance-based profile
    # selection or fallback to another candidate in this application runner.
    check(identity['variant'] == 'pgo-self' and identity['cpu_cfg'] is None,
          'E09 production recipe requires the generic CPU pgo-self profile')
    source = Path(identity['source'])
    files = source_identity(root)
    adapter = {n:h for n,h in files.items() if n.startswith((
        'experiments/e09-application/adapter/', 'experiments/support/transaction-driver/'))}
    check(adapter and all((source/n).is_file() and sha(source/n) == h for n,h in adapter.items()),
          'E09 frontend was not frozen in the original PGO training tree; retrain current source')
    protocol = json.loads((Path(identity['experiment'])/'protocol.json').read_bytes())
    training = Path(identity['profile']).parent / 'profile.json'
    trained = json.loads(training.read_bytes())
    check(trained['track'] == 'self' and trained['merged_sha256'] == identity['profile_sha256'] and
          len(trained['training_cases']) == 26 and trained['training_rounds'] == protocol['training_rounds'],
          'production profile is not the frozen full-panel training recipe')
    raw = training.parent/'raw'
    check(len(trained['raw_files']) == 26*trained['training_rounds'] and all(
        Path(n).name == n and (raw/n).stat().st_size > 0 and sha(raw/n) == h
        for n,h in trained['raw_files'].items()), 'PGO training profiles absent or changed')
    return dict(schema='txplane.e09.production-pgo.v1', identity=identity, adapter_sources=adapter,
        training_sha256=sha(training), rebuild_requires_original_training_path=True,
        training_scope='26-case production panel; application-specific frontend is not claimed trained')


def capture(products, binding):
    products = Path(products)
    identity = binding['identity']
    paths = {'pgo-profile.profdata': Path(identity['profile']),
             'pgo-protocol.json': Path(identity['experiment'])/'protocol.json',
             'pgo-build.json': Path(identity['build'])/'build.json',
             'pgo-training.json': Path(identity['profile']).parent/'profile.json'}
    for name, source in paths.items():
        shutil.copy2(source, products/name)
    (products/'pgo-binding.json').write_text(json.dumps(binding, sort_keys=True, indent=2)+'\n')


def verify(directory, binding, source):
    directory = Path(directory)
    check(binding['schema'] == 'txplane.e09.production-pgo.v1' and
          json.loads((directory/'pgo-binding.json').read_bytes()) == binding,
          'PGO binding changed')
    identity = binding['identity']
    for name, digest in (
        ('pgo-profile.profdata', identity['profile_sha256']),
        ('pgo-protocol.json', identity['protocol_sha256']),
        ('pgo-build.json', identity['build_record_sha256']),
        ('pgo-training.json', binding['training_sha256'])):
        check(sha(directory/name) == digest, 'delivered PGO identity changed: '+name)
    check(all(source['files'].get(n) == h for n,h in binding['adapter_sources'].items()),
          'PGO frontend differs from the execution source')
    profile = json.loads((directory/'pgo-training.json').read_bytes())
    build = json.loads((directory/'pgo-build.json').read_bytes())
    check(identity['enabled'] is True and identity['variant'] == build['variant'] == 'pgo-self' and
          identity['profile_sha256'] == profile['merged_sha256'] == build['profile_sha256'] and
          not build.get('instrumented', False) and len(profile['training_cases']) == 26 and
          len(profile['raw_files']) == 26*profile['training_rounds'], 'PGO source/profile recipe differs')
    return dict(status='PASS', profile_sha256=identity['profile_sha256'],
                original_training_package=identity['experiment'],
                rebuild_requires_original_training_path=True)
