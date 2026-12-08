"""Locked references to immutable, independently verified preparation bundles."""
from contextlib import contextmanager
import fcntl
import json
from pathlib import Path

from component_reuse import storage, write, sha
from experiment_timing import stage


@contextmanager
def lookup(root, kind, key, verify, *, candidates=()):
    """Reuse only verified bundles. A stale automatic reference can be rebuilt."""
    directory = storage(root) / 'references' / kind
    directory.mkdir(parents=True, exist_ok=True)
    index = directory / (key + '.json')
    with stage('Prepare the search and verification of the paired block',kind+': '+key) as timing, index.with_suffix('.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        found = None
        reference = None
        rejected_reference = None
        if index.is_file():
            try:
                record = json.loads(index.read_text())
                path = Path(record['path'])
                if record['key'] != key or not path.is_absolute():
                    raise ValueError('invalid bundle reference')
                reference = path
                if not reference.is_dir():
                    raise ValueError('referenced bundle directory is missing')
                verify(reference)
                found = reference
            except (ValueError, OSError, KeyError, TypeError) as error:
                rejected_reference = dict(path=str(reference or index), reason=str(error))
        if found is None:
            for candidate in candidates:
                candidate = Path(candidate).resolve()
                if candidate == reference:
                    continue
                try:
                    verify(candidate)
                except (ValueError, OSError, KeyError, TypeError):
                    continue
                found = candidate
                write(index, dict(key=key, path=str(found)))
                break
        decision = dict(hit=found is not None, origin=str(found) if found else None, key=key,
                        reason='verified applicable frozen bundle' if found else 'no complete applicable bundle')
        if rejected_reference:
            decision['rejected_reference'] = rejected_reference
        timing['status'] = 'HIT' if found else 'MISS'

        def publish(path):
            path = Path(path).resolve()
            verify(path)
            write(index, dict(key=key, path=str(path)))

        yield found, publish, decision


def candidates(root,name):
    """Bounded discovery; never scan native raw trees or the entire data disk."""
    root=Path(root)
    import os
    bases=[root/'experiments/results',*[Path(p) for p in os.environ.get('TXPLANE_REUSE_ROOTS','').split(os.pathsep) if p]]
    seen=set()
    pruned={'raw','target','compiler-cache','build-cache','.git','__pycache__',
            'oracle-source','replay','source-snapshot','node_modules','.work'}
    for base in bases:
        if not base.is_dir():continue
        for directory,children,files in os.walk(base,followlinks=False):
            directory=Path(directory)
            depth=len(directory.relative_to(base).parts)
            children[:]=sorted(c for c in children if c not in pruned and depth<7
                               and not (directory/c).is_symlink())
            path=directory/name
            if name in files and path.resolve() not in seen:
                seen.add(path.resolve());yield directory


def inspect(candidates, verify):
    """Read-only resolution for dry audits; never compile, copy or publish."""
    rejected=[]
    for candidate in candidates:
        candidate=Path(candidate).resolve()
        try:
            result=verify(candidate)
        except (ValueError,OSError,KeyError,TypeError) as error:
            rejected.append(dict(path=str(candidate),reason=str(error)))
            continue
        return dict(hit=True,origin=str(candidate),verification=result,rejected=rejected,
                    disposition='reuse after native verification; no producer executed')
    return dict(hit=False,origin=None,rejected=rejected,
                disposition='no applicable candidate; not evidence that all artifacts require rebuilding')
