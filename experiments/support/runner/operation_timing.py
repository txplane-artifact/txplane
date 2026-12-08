"""Controller/runner timings, separate from transaction timing and admission."""
from contextlib import contextmanager
import json
import time
from pathlib import Path


class OperationTiming:
    def __init__(self, root):
        self.path = Path(root)/'operations/timing.jsonl'

    @contextmanager
    def phase(self, name, **labels):
        started = time.monotonic(); counters = {}
        record = {'schema':'txplane.operation-timing.v1', 'phase':name,
                  'started_unix_ns':time.time_ns(), 'science_pass':False, **labels}
        try:
            yield counters
        except BaseException as error:
            record.update(status='failed', error=f'{type(error).__name__}: {error}')
            raise
        else:
            record['status'] = 'complete'
        finally:
            record.update(elapsed_seconds=time.monotonic()-started, counters=counters)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open('a') as stream:
                stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True)+'\n')
