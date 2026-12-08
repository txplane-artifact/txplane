"""Reject mixed capabilities, altered native inputs and incomplete backend evidence."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e01_build import backend_features
import e08_backend


class BackendTests(unittest.TestCase):
    def graph(self, backend):
        return dict(packages=[dict(id="chain", name="txplane-chain"), dict(id="vm", name="riscv32_vm")],
                    resolve=dict(nodes=[dict(id=name, features=[backend, backend+"-only"])
                                        for name in ("chain", "vm")]))

    def test_resolved_graph_never_accepts_requested_label_alone(self):
        for backend, other in (("software-mmu", "host-mmu"), ("host-mmu", "software-mmu")):
            graph = self.graph(backend)
            self.assertFalse(backend_features(graph, backend)["fallback"])
            for node in range(2):
                mixed = copy.deepcopy(graph)
                mixed["resolve"]["nodes"][node]["features"].append(other)
                with self.assertRaisesRegex(ValueError, "graph differs"):
                    backend_features(mixed, backend)
            graph["resolve"]["nodes"][1]["features"].remove(backend+"-only")
            with self.assertRaisesRegex(ValueError, "graph differs"):
                backend_features(graph, backend)

    def test_two_builds_must_share_source_and_guest_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); manifests={}
            for backend in e08_backend.BACKENDS:
                p=root/backend;p.mkdir()
                (p/'backend-features.json').write_text(json.dumps(backend_features(self.graph(backend), backend)))
                manifests[backend]=dict(options=dict(memory_backend=backend),source_files=dict(guest='a'*64),
                    artifacts={'kernel.elf':'b'*64,'smoke.bpa':'c'*64})
            binding=dict(backends={b:dict(backend=b) for b in e08_backend.BACKENDS})
            def resolve(run, selected):
                b=selected['backend'];return root/b,manifests[b]
            with patch('e08_backend.artifacts_for', side_effect=resolve):
                e08_backend.artifacts(root,binding)
                for field in ('kernel.elf','smoke.bpa'):
                    previous=manifests['host-mmu']['artifacts'][field]
                    manifests['host-mmu']['artifacts'][field]='d'*64
                    with self.assertRaisesRegex(ValueError,'bytes differ'):
                        e08_backend.artifacts(root,binding)
                    manifests['host-mmu']['artifacts'][field]=previous
                manifests['host-mmu']['source_files']['guest']='e'*64
                with self.assertRaisesRegex(ValueError,'source snapshots differ'):
                    e08_backend.artifacts(root,binding)
            with self.assertRaisesRegex(ValueError,'two frozen backends'):
                e08_backend.artifacts(root,dict(backends={'software-mmu':{}}))

    def test_native_receipt_references_cannot_escape_or_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sample=root/'raw';sample.mkdir()
            outside=root/'receipt.json';outside.write_text('{}')
            with self.assertRaisesRegex(ValueError,'unsafe'):
                e08_backend.load(sample,dict(path='../receipt.json',sha256=e08_backend.sha(outside)))
            inside=sample/'receipt.json';inside.write_text('{}')
            ref=dict(path='receipt.json',sha256=e08_backend.sha(inside))
            self.assertEqual(e08_backend.load(sample,ref),{})
            inside.write_text('{"status":"changed"}')
            with self.assertRaisesRegex(ValueError,'raw changed'):
                e08_backend.load(sample,ref)


if __name__=='__main__':
    unittest.main()
