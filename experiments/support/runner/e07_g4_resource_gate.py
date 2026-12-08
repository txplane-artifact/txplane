"""Read-only observation of an existing strict acceptance and its shared lease.

No compilation, transaction, cache creation or lock-file write occurs here.
Process identity, terminal evidence and the actual lock are independent gates.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import stat


POST_REBOOT_AUDIT = 'txplane.e07.g4-post-reboot-audit.v1'


def process(pid):
    base = Path('/proc') / str(pid)
    try:
        fields = (base / 'stat').read_text().rsplit(')', 1)[1].split()
        return dict(pid=int(pid), parent=int(fields[1]), state=fields[0],
                    start_ticks=int(fields[19]),
                    command=(base / 'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace'))
    except (OSError, ValueError, IndexError):
        return None


def file_identity(path):
    value = Path(path).lstat()
    if not stat.S_ISREG(value.st_mode):
        raise ValueError('activity lock must be an existing regular file')
    return dict(device=value.st_dev, inode=value.st_ino)


def capture(run, pids):
    run = Path(run).resolve()
    coordination = (run / 'coordination.txt').read_text()
    values = dict(line.split('=', 1) for line in coordination.splitlines() if '=' in line)
    lock = Path(values['activity_lock'])
    if not lock.is_absolute():
        raise ValueError('coordination activity lock must be absolute')
    processes = [process(pid) for pid in pids]
    if not processes or any(row is None or row['state'] == 'Z' for row in processes):
        raise ValueError('capture requires live acceptance process identities')
    return dict(schema='txplane.e07.g4-resource-owner.v1', run=str(run),
                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                processes=processes, activity_lock=str(lock),
                lock_identity=file_identity(lock), coordination=coordination,
                cache_root=str(lock.parent.parent))


def terminal_status(text):
    rows = [line for line in text.splitlines() if line.startswith('TXPLANE_E2E_SUMMARY ')]
    if len(rows) != 1:
        return 'INTERRUPTED_OR_INCOMPLETE', {}
    row = dict(re.findall(r'(\w+)=([^\s]+)', rows[0]))
    if row.get('status') == 'FAIL':
        return 'FAIL', row
    required = dict(scope='stable-v1-t1-t10', mode='run', status='PASS', suite_id='7',
                    source_strict='1', stages_fail='0', stable_kind='final',
                    t9_performance='PASS', stable_final='PASS')
    if all(row.get(key) == value for key, value in required.items()):
        return 'PASS', row
    return 'INCOMPLETE_OR_NONFINAL', row


def lock_available(path, validate=None):
    # Linux flock works on a read-only descriptor. No file contents or mtime
    # change, and no alternate lock is created when the real path is missing.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        if validate is not None:
            validate()
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


def check_coordination(captured, current):
    # Strict acceptance appends these elapsed times after acquiring its locks.
    # Every byte already present at capture must still refer to the same run.
    if current == captured:
        return
    if not captured.endswith('\n') or not current.startswith(captured):
        raise ValueError('acceptance coordination record changed')
    recorded = {line.partition('=')[0] for line in captured.splitlines()}
    for line in current[len(captured):].splitlines(keepends=True):
        match = re.fullmatch(r'(input_preflight_seconds|compiler_wait_and_setup_seconds)=[0-9]+\n', line)
        if match is None or match[1] in recorded:
            raise ValueError('acceptance coordination record changed')
        recorded.add(match[1])


def audit_after_reboot(previous, batch):
    """Bind the previous boot's original capture to a verified, pre-boot strict result."""
    from control_strict import verify
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if (previous.get('schema') != 'txplane.e07.g4-resource-owner.v1'
            or not previous.get('processes') or not previous.get('boot_id') or previous['boot_id'] == boot):
        raise ValueError('post-reboot audit requires an original capture from a previous boot')
    run, batch = Path(previous['run']).resolve(), Path(batch).resolve()
    if not run.is_relative_to(batch / 'strict-t1-t10'):
        raise ValueError('captured strict run is outside the source batch')
    lock = Path(previous['activity_lock'])
    coordination = (run / 'coordination.txt').read_text()
    check_coordination(previous['coordination'], coordination)
    recorded_locks = [line.partition('=')[2] for line in coordination.splitlines()
                      if line.startswith('activity_lock=')]
    if (not lock.is_absolute() or recorded_locks != [str(lock)]
            or file_identity(lock) != previous['lock_identity']):
        raise ValueError('post-reboot audit requires the original shared activity lock')
    boot_time = int(next(line.split()[1] for line in Path('/proc/stat').read_text().splitlines()
                         if line.startswith('btime ')))
    if (run / 'summary.txt').stat().st_mtime >= boot_time:
        raise ValueError('strict terminal evidence must predate this boot')
    return dict(schema=POST_REBOOT_AUDIT, boot_id=boot, previous_owner=previous,
                run=str(run), activity_lock=str(lock), source_batch=str(batch),
                strict_verification=verify(run, batch))


STANDALONE = 'txplane.standalone-resource.v1'


def standalone_resource():
    """Reserve the same host lock as native jobs, independently of prior experiments."""
    from performance_host import exclusive, lock_paths
    with exclusive():
        lock = lock_paths()[0]
        return dict(schema=STANDALONE, activity_lock=str(lock), lock_identity=file_identity(lock),
                    boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())


def observe(owner):
    if owner.get('schema') == STANDALONE:
        from performance_host import exclusive, inherited_lease, lock_paths
        lock = lock_paths()[0]
        if (str(lock) != owner['activity_lock'] or file_identity(lock) != owner['lock_identity']
                or Path('/proc/sys/kernel/random/boot_id').read_text().strip() != owner['boot_id']):
            raise ValueError('standalone activity reservation changed')
        lease = inherited_lease()
        if lease:
            with exclusive(lease=lease):
                pass
        available = False if lease else lock_available(lock)
        return dict(status='IDLE' if available or lease else 'BUSY', activity_lock=str(lock),
                    lock_available=available, lease_delegated=bool(lease), owner_terminated=True,
                    strict_evidence='verified separately by the formal experiment')
    post_reboot = owner.get('schema') == POST_REBOOT_AUDIT
    original = owner['previous_owner'] if post_reboot else owner
    if original.get('schema') != 'txplane.e07.g4-resource-owner.v1':
        raise ValueError('unknown resource owner schema')
    if owner['run'] != original['run'] or owner['activity_lock'] != original['activity_lock']:
        raise ValueError('post-reboot audit differs from original run or lock')
    if Path('/proc/sys/kernel/random/boot_id').read_text().strip() != owner['boot_id']:
        raise ValueError('host rebooted; acceptance ownership requires a fresh audit')
    if file_identity(owner['activity_lock']) != original['lock_identity']:
        raise ValueError('shared activity lock was replaced; do not use a private fallback')
    run = Path(owner['run'])
    check_coordination(original['coordination'], (run / 'coordination.txt').read_text())
    active = {}
    # PID/start-tick pairs are meaningful only in their original boot.
    for expected in (() if post_reboot else original['processes']):
        actual = process(expected['pid'])
        if actual and actual['start_ticks'] == expected['start_ticks'] and actual['state'] != 'Z':
            active[actual['pid']] = actual
    # Do not mistake the observer's own command line (or its shell heredoc)
    # for a worker. A recorded acceptance PID is never excluded this way.
    observer_ancestors = set()
    ancestor = process(os.getpid())
    while ancestor and ancestor['pid'] not in observer_ancestors:
        observer_ancestors.add(ancestor['pid'])
        ancestor = process(ancestor['parent'])
    # Children can outlive the original shell, including a build under .work.
    for path in Path('/proc').iterdir():
        if path.name.isdecimal():
            actual = process(int(path.name))
            if (actual and actual['pid'] not in observer_ancestors
                    and actual['state'] != 'Z' and str(run) in actual['command']):
                active[actual['pid']] = actual
    summary = run / 'summary.txt'
    if summary.exists() and summary.stat().st_size > 32768:
        raise ValueError('unexpected acceptance summary size')
    status, fields = terminal_status(summary.read_text() if summary.exists() else '')
    def validate_audit():
        if audit_after_reboot(original, owner['source_batch']) != owner:
            raise ValueError('post-reboot strict evidence differs from the audit')

    available = not active and lock_available(owner['activity_lock'], validate_audit if post_reboot else None)
    delegated = False
    if not active and not available and os.environ.get('TXPLANE_EXPERIMENT_LEASE'):
        from performance_host import exclusive, inherited_lease, lock_paths
        if str(lock_paths()[0]) != owner['activity_lock']:
            raise ValueError('coordinator lease differs from the original shared activity lock')
        with exclusive(lease=inherited_lease()):
            if post_reboot:
                validate_audit()
            delegated = True
    return dict(schema='txplane.e07.g4-resource-observation.v1',
                status='RUNNING' if active else status, final_summary=fields,
                active_processes=list(active.values()),
                activity_lock=owner['activity_lock'], lock_available=available,
                owner_terminated=not active,
                eligible_for_development=not active and (available or delegated) and status == 'PASS',
                **({'lease_delegated': True, 'coordination': 'existing locks held by the common coordinator'}
                   if delegated else {}),
                note='FAIL/interruption requires a recorded impact review, never relabelled PASS.')


def require_released(owner, failure_review=None):
    result = observe(owner)
    if not result['owner_terminated'] or not (result['lock_available'] or result.get('lease_delegated')):
        raise ValueError('strict acceptance or another shared activity remains active; wait')
    if owner.get('schema') == STANDALONE:
        return result
    if result['status'] != 'PASS':
        if (not failure_review or failure_review.get('acceptance_status') != result['status']
                or failure_review.get('source_run') != owner['run']
                or not failure_review.get('reason') or not failure_review.get('r05_action')):
            raise ValueError('record why the failed/interrupted acceptance permits the proposed R05 development step')
        result['failure_impact_review'] = failure_review
    # The caller must acquire performance_host.exclusive immediately afterwards
    # with this exact path; this observation is not a reservation by itself.
    return result
