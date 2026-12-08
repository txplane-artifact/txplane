"""Current public budgets for R06; historical runs retain their frozen readers."""
from hashlib import sha256
from pathlib import Path
import sys

from e05_experiment import read, require, write
from release_index import sha


SPEC_LOCK = 'experiments/e07-conditional-sharing/config/opt012-specification.json'
NAV_LOCK = 'experiments/e07-conditional-sharing/config/r06-design-source.json'
# This is the only R05/R06 specification lock that predates the navigation copy.
LEGACY_SPEC_SHA256 = '0fef113a6c3d7092fff4eba26ed2bd39b51e711b2f589d0dc4fdd61ef7830465'


def freeze_opt012_design(root, output):
    from public_protocol import freeze, SCHEMA
    files = {}
    for path in (SPEC_LOCK, NAV_LOCK):
        lock = read(root / path)
        freeze(root, lock, output / "protocol")
        (output / Path(path).name).write_bytes((root / path).read_bytes())
        files.update({name: {"source": loc, "sha256": lock["documents"][name]}
                      for name, loc in lock["inputs"].items()})
    write(output / "opt012-design.json", {"schema": SCHEMA, "files": files})


def opt012_design_version(output, source, historical):
    path = output / 'opt012-design.json'
    if not path.exists() and source['files'].get(SPEC_LOCK) in (None, LEGACY_SPEC_SHA256):
        return historical
    require(path.is_file(), 'OPT-012 design identity missing')
    lock = read(path)
    if lock.get('schema') == 'txplane.public-protocol.v1':
        expected = {}
        for path in (SPEC_LOCK, NAV_LOCK):
            copy = output / Path(path).name
            require(sha(copy) == source['files'][path], 'public protocol lock changed')
            reviewed = read(copy)
            for name, loc in reviewed['inputs'].items():
                digest = reviewed['documents'][name]
                require(sha(output / 'protocol' / name) == source['files'][loc] == digest,
                        'public protocol input changed: ' + name)
                expected[name] = dict(source=loc, sha256=digest)
        require(lock['files'] == expected, 'public protocol inventory changed')
        return 'public-' + sha(output / 'opt012-design.json')
    commit = lock['commit']
    require(isinstance(commit, str) and len(commit) == 40 and all(x in '0123456789abcdef' for x in commit)
            and set(lock['files']) == {'specification.md', 'experimental-navigation.md'},
            'incomplete OPT-012 design identity')
    # Old locks bind the original UTF-8 file names. Verify those exact identities
    # when replaying an archive, including after moving it to an English checkout.
    for name, original, historical_name_digest in (
            ('specification.md', SPEC_LOCK, '7fae38eefdaed9ee1f395e85f33f334ede6bfea944cec9fc1f2260a886294664'),
            ('experimental-navigation.md', NAV_LOCK, '26944f1a57d45f7f71d8f8417c403d3248e89a6a424e6581f36c6b2afe20b6ea')):
        copy = output / Path(original).name
        require(copy.is_file() and sha(copy) == source['files'].get(original), 'design lock differs from source')
        pinned = read(copy)
        matching_names = [key for key in pinned['documents']
                          if sha256(key.encode()).hexdigest() == historical_name_digest]
        require(len(matching_names) == 1, 'historical design file identity differs: ' + name)
        design_name = matching_names[0]
        expected = dict(source=f"{pinned['directory']}/{design_name}", sha256=pinned['documents'][design_name])
        require(pinned['commit'] == commit and lock['files'][name] == expected and
                (output / name).is_file() and sha(output / name) == expected['sha256'],
                'OPT-012 design file differs: ' + name)
    return commit


def configuration_replay_inputs(files):
    return {n:h for n,h in files.items() if n.startswith('scripts/') or n in
            ('txplane.toml','txplane.local.toml','common/txplane_abi/src/protocol/stable_v1/mod.rs')}


def public_capacity(root=None):
    root = Path(root or Path(__file__).resolve().parents[3]).resolve()
    sys.path.insert(0, str(root / 'scripts'))
    from txplane_config.integration import project
    abi = project(root)['projections']['abi']
    return dict(frames=abi['protocol.execution.max_frame_history_rows'],
                grants=abi['protocol.objects.grant_history_rows'], profile_version=5)


def grant_calls(grants):
    """Eight root grants, then child groups of eight (last group may be partial)."""
    require(isinstance(grants, int) and grants >= 16, 'G7 insufficient grant boundary')
    return (grants - 8 + 7) // 8


def grant_capacity(capacity):
    limit = capacity['grants']
    require(limit >= 16 and limit % 8 == 0 and grant_calls(limit + 1) < capacity['frames'],
            'G7 grant fixture requires groups of eight and an independent frame boundary')
    return limit
