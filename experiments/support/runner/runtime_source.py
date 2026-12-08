"""Optional working-tree checks when executing an immutable experiment batch."""
import os
import e01_build


def strict_source():
    value = os.environ.get('TXPLANE_STRICT_SOURCE', '0')
    if value not in ('0', '1'):
        raise ValueError('TXPLANE_STRICT_SOURCE must be 0 or 1')
    return value == '1'


def check(root, manifest, strict, *, announce=True):
    matches = e01_build.identity(root) == manifest['source_files']
    if not matches:
        if strict:
            raise ValueError('source differs from batch; use a new batch or TXPLANE_STRICT_SOURCE=0')
        if announce:
            print('Tip: The current source code is different from the batch. Continue using the artifact from the batch freeze and the input;'
                  'To test the current modifications, please use the new --batch-id option.', flush=True)
    return dict(strict=strict, matches_worktree=matches, execution_source='frozen-batch')
