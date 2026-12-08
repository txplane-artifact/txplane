"""Recovery of a fresh campaign. Keep failed attempts and never splice timing samples."""
import fcntl
import hashlib
import json
from pathlib import Path
import time

from component_reuse import sha
from e05_experiment import read, require


def new_task_failures(work, known):
    records = {}
    for path in sorted((Path(work)/'intra-status/failures').glob('*.json')):
        if path.name in known:
            continue
        try:
            item = read(path)
            require(isinstance(item, dict) and 'error' in item and 'unit' in item, 'invalid task failure record')
            records[path.name] = item
        except (OSError, ValueError) as error:
            records[path.name] = dict(name='task failure record', unit=path.name, error=str(error))
    return records


def campaign_status(output):
    """Read a checkpoint together with its host/boot identity and writer lock."""
    output = Path(output)
    lock_path = output/'.campaign.lock'
    held = None
    if lock_path.is_file():
        with lock_path.open('rb') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                held = True
            else:
                held = False
            state = read(output/'campaign.json')
    else:
        state = read(output/'campaign.json')
    require(state.get('schema') == 'txplane.reviewer-campaign.v2', 'unrecognized reviewer campaign')
    recorded = status = state['status']
    reason = None
    same_host = state['history_identity']['machine'] == sha('/etc/machine-id')
    if recorded in ('running','waiting_for_host'):
        if not same_host:
            status, reason = 'unknown', 'read on a different host'
        elif state['boot_id'] != Path('/proc/sys/kernel/random/boot_id').read_text().strip():
            status, reason = ('recovering' if held else 'interrupted'), 'checkpoint is from a previous boot'
        elif held is False:
            status, reason = 'interrupted', 'campaign lock released without a final checkpoint'
        elif held is None:
            status, reason = 'unknown', 'campaign lock unavailable'
    groups = {t:dict(recorded_status=row['status'],
                     status=status if row['status']=='running' and status!='running' else row['status'],
                     stage=(row.get('current') or {}).get('name'), error=row.get('error'))
              for t,row in state['groups'].items()}
    for target, row in state['groups'].items():
        if row.get('stage_failures'):
            groups[target].update(stage_failures=row['stage_failures'], blocked_stages=row.get('blocked_stages', []))
    for result in state.get('results', []):
        target = result['target']
        known = state['groups'][target].get('task_failures', {})
        live = new_task_failures(result['work'], known) if same_host else {}
        if known or live:
            groups[target]['task_failures'] = list((known | live).values())
    return dict(run_id=state['run_id'], recorded_status=recorded, status=status, reason=reason, groups=groups)


def publication(run):
    manifest_path = run.dest/'manifest.json'
    require(manifest_path.resolve().is_relative_to(run.dest) and manifest_path.is_file() and not manifest_path.is_symlink(),
            'missing or invalid published manifest: ' + str(manifest_path))
    data = manifest_path.read_bytes()
    manifest = json.loads(data)
    require(isinstance(manifest, dict) and manifest.get('schema') == 'txplane.reviewer-target.v1',
            'invalid publication manifest: ' + str(manifest_path))
    require((manifest['target'], manifest['run_id'], manifest['source_commit'], manifest['profile'])
            == (run.target, run.id, run.commit, run.profile), 'publication identity changed: ' + str(manifest_path))
    products = manifest.get('products')
    inputs = manifest.get('inputs')
    require(isinstance(products, dict) and products and isinstance(inputs, dict) and inputs
            and all(products.get(name) == digest for name,digest in inputs.items())
            and all(name in products for name in manifest['figure_bundles']),
            'incomplete publication inventory: ' + str(manifest_path))
    for name, digest in products.items():
        path = run.dest/name
        require(path.resolve().is_relative_to(run.dest) and path.is_file() and not path.is_symlink(),
                'missing or invalid published file: ' + str(path))
        require(sha(path) == digest, 'published file changed: ' + str(path))
    actual = {p.relative_to(run.dest).as_posix() for p in run.dest.rglob('*')
              if p != manifest_path and (p.is_file() or p.is_symlink())}
    require(actual == products.keys(), 'published file inventory changed: ' + str(manifest_path))
    manifest_sha256 = hashlib.sha256(data).hexdigest()
    require(sha(manifest_path) == manifest_sha256, 'manifest changed during verification: ' + str(manifest_path))
    return manifest_sha256


def resume_checkpoint(run, row, rebooted):
    """Return a reason for a fresh native attempt; retain every suspect output."""
    if row.get('current'):
        row.setdefault('interruptions', []).append(dict(row['current'], error=row.get('error', 'interrupted')))
    try:
        if row['status'] == 'published' or 'export' in row['completed']:
            require(publication(run) == row['completed']['export']['witness_sha256'], 'published manifest changed')
        else:
            if row.get('stage_failures'):
                return 'retained independent studies after native failure: ' + ', '.join(row['stage_failures'])
            needs_native = any(s.name not in row['completed'] and s.name != 'export' for s in run.stages)
            if rebooted and needs_native and (row['completed'] or row.get('current')):
                return 'host rebooted before completion of native stages'
            if not recover(run, row):
                return 'native stage requires a fresh attempt'
    except (OSError, ValueError, KeyError, TypeError) as error:
        retained = run.dest.with_name('.unverified-' + run.id)
        if run.dest.exists() or run.dest.is_symlink():
            require(not retained.exists() and not retained.is_symlink(), 'unverified output already exists: ' + str(retained))
            run.dest.rename(retained)
        if retained.exists() or retained.is_symlink():
            row['unverified_publication'] = str(retained)
        return 'checkpoint evidence: ' + str(error)
    return None


def verified_publications(runs, rows):
    """Recheck early exports after the last native stage, before combining results."""
    verified = []
    for target, row in rows.items():
        if row['status'] != 'published':
            continue
        try:
            require(publication(runs[target]) == row['completed']['export']['witness_sha256'],
                    'published manifest changed: ' + str(runs[target].dest))
        except (OSError, ValueError, KeyError, TypeError) as error:
            row.update(status='failed', error=str(error))
        else:
            verified.append(runs[target])
    return verified


def checkpoint(stage):
    result = {}
    if stage.witness is not None:
        result['witness_sha256'] = sha(stage.witness)
    return result


def begin(stage):
    for path in stage.fresh:
        require(not path.exists() and not path.is_symlink(), 'expected fresh output: ' + str(path))
    current = dict(name=stage.name)
    if stage.additions:
        current['original_children'] = sorted(p.name for p in stage.additions.iterdir())
    return current


def recover(run, row):
    """Return False when a native command requires a genuinely new run identity."""
    stages = {s.name:s for s in run.stages}
    for name, saved in row['completed'].items():
        require(checkpoint(stages[name]).items() <= saved.items(),
                'completed stage evidence changed: ' + run.target + '/' + name)
    current = row.get('current')
    if not current:
        return True
    stage = stages[current['name']]
    if stage.name == 'export':
        if run.dest.exists():
            row['completed']['export'] = {'witness_sha256':publication(run)}
        return True
    if 'started' not in current:
        # The coordinator observed a conflict before obtaining ownership.
        return False
    if not (stage.fresh or stage.additions or stage.replay):
        return False
    paths = list(stage.fresh)
    if stage.additions:
        before = set(current['original_children'])
        require(before <= {p.name for p in stage.additions.iterdir()}, 'prepared inputs disappeared')
        paths.extend(p for p in stage.additions.iterdir() if p.name not in before)
    stamp = str(time.time_ns())
    for path in paths:
        if path.exists() or path.is_symlink():
            # Same filesystem even with individually mounted experiment roots.
            parent = stage.additions.parent if stage.additions and path.parent == stage.additions else path.parent
            archive = parent/('.interrupted-' + run.id + '-' + stage.name + '-' + stamp)
            archive.mkdir(exist_ok=True)
            path.rename(archive/path.name)
    return True


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Inspect a reviewer campaign checkpoint and its liveness')
    parser.add_argument('output', type=Path)
    try:
        print(json.dumps(campaign_status(parser.parse_args().output), ensure_ascii=False, indent=2))
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, str(error)+'\n')
