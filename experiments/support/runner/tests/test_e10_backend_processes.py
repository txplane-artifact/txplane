"""Backend attribution must cover VM executors without inventing coordinator VMs."""
from pathlib import Path
import tempfile
import unittest
from e10_provenance import execution_backend_pids


class BackendProcessTests(unittest.TestCase):
    def check(self, model, workers, evidence, backend='software-mmu'):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'stderr.log'
            path.write_text('\n'.join(f'TXPLANE_MEMORY_BACKEND requested={b} actual={b} ready=1 pid={p}'
                                      for p,b in evidence))
            return execution_backend_pids(path,backend,dict(coordinator_pid=10,worker_pids=workers,worker_model=model))

    def test_process_scheduler_needs_profile_but_no_vm_backend_log(self):
        self.assertEqual(self.check('processes',[11,12],[(11,'software-mmu'),(12,'software-mmu')]),{11,12})

    def test_missing_executor_extra_pid_and_wrong_backend_are_rejected(self):
        for evidence in ([(11,'software-mmu')],
                         [(11,'software-mmu'),(12,'software-mmu'),(99,'software-mmu')],
                         [(11,'host-mmu'),(12,'host-mmu')]):
            with self.assertRaises(ValueError):self.check('processes',[11,12],evidence)

    def test_threads_require_parent_evidence_and_no_process_workers(self):
        self.assertEqual(self.check('threads',[],[(10,'software-mmu')]),{10})
        for workers,evidence in (([],[(11,'software-mmu')]),([11],[(10,'software-mmu')])):
            with self.assertRaises(ValueError):self.check('threads',workers,evidence)

    def test_aliasing_and_empty_process_population_are_rejected(self):
        for workers in ([],[11,11],[10,11]):
            with self.assertRaises(ValueError):self.check('processes',workers,[(11,'software-mmu')])


if __name__=='__main__':unittest.main()
