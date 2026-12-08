"""Reference archives must bind external evidence without duplicating payloads."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_acceptance as acceptance
from t6_scan import encoded, sha


class ReferenceArchiveTests(unittest.TestCase):
    def test_parallel_collection_keeps_global_run_and_process_uniqueness_checks(self):
        from e06_processing import Executor
        from t6_scan import read, write_new
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / str(index) for index in range(2)]
            for index, path in enumerate(paths):
                sequence = {'cell_id': 'cell', 'seed': 1, 'repetition': 0,
                            'process_instance_id': str(index), 'transactions': []}
                write_new(path / 'raw/0000/sequence.json', sequence)
                write_new(path / 'raw/0000/attempt.json', {'probe': 'off'})
                write_new(path / 'run.json', {'run_id': str(index)})
                write_new(path / 'config/selection.json', {'plan': {}, 'comparison': 'reference-aa', 'jobs': [{'probe': 'off'}]})
                write_new(path / 'prepare.json', {'environment': {}})
                write_new(path / 'checksums.json', {'files': {'raw/0000/sequence.json': sha((path / 'raw/0000/sequence.json').read_bytes())}})
            def collect_fixture(path):
                return read(path / 'run.json'), {}, [{'probe': 'off', 'sequence': read(path / 'raw/0000/sequence.json')}]
            executor = Executor(root / 'cache', workers=2, memory_bytes=112 * 2**30, binding='test')
            with patch.object(acceptance, '_collect_one', side_effect=collect_fixture):
                _, samples = acceptance._collect_runs(paths, bounded=True, executor=executor)
                self.assertEqual([sample['_source_run_index'] for sample in samples], [0, 1])
                (paths[1] / 'run.json').write_text('{"run_id":"0"}')
                with self.assertRaisesRegex(ValueError, 'duplicate E06 run'):
                    acceptance._collect_runs(paths, bounded=True, executor=executor)
                (paths[1] / 'run.json').write_text('{"run_id":"1"}')
                value = read(paths[1] / 'raw/0000/sequence.json')
                value['process_instance_id'] = '0'
                (paths[1] / 'raw/0000/sequence.json').write_bytes(encoded(value))
                with self.assertRaisesRegex(ValueError, 'reused E06 process'):
                    acceptance._collect_runs(paths, bounded=True, executor=executor)

    def test_shared_diagnostic_is_serialized_once_for_all_timed_pairs(self):
        from test_e06_cost import clocked
        from t6_scan import write_new
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config").mkdir()
            samples, jobs, checksums = [], [{"probe": "diagnostic"}], {}
            diagnostic = {**clocked("diagnostic"), "diagnostic": True,
                          "workload_id": "synthetic", "objects_before": [], "objects_after": [],
                          "activation": {}, "member_artifact_ids": [], "trace_padding": "x" * 1024}
            path = root / "raw/0000/sequence.json"
            write_new(path, diagnostic)
            write_new(path.parent / "attempt.json", {"probe": "diagnostic"})
            checksums[str(path.relative_to(root))] = sha(path.read_bytes())
            for index in range(14):
                value = {**diagnostic, "diagnostic": False, "process_instance_id": str(index)}
                del value["trace_padding"]
                arm = "reference-a" if index % 2 == 0 else "reference-b"
                samples.append({"probe": arm, "sequence": value})
                jobs.append({"probe": arm})
                path = root / "raw" / f"{index + 1:04}/sequence.json"
                write_new(path, value)
                write_new(path.parent / "attempt.json", {"probe": arm})
                checksums[str(path.relative_to(root))] = sha(path.read_bytes())
            write_new(root / "checksums.json", {"files": checksums})
            write_new(root / "prepare.json", {"environment": {}})
            write_new(root / "config/selection.json", {"plan": {}, "comparison": "reference-aa", "jobs": jobs})
            serialized = []
            original = acceptance.encoded
            def counted(value):
                data = original(value)
                if isinstance(value, dict) and value.get("diagnostic") is True:
                    serialized.append(len(data))
                return data
            with patch.object(acceptance, "_collect_one", return_value=({"run_id": "synthetic"}, {}, samples)), \
                 patch.object(acceptance, "encoded", side_effect=counted):
                _, observed = acceptance._collect_runs([root], bounded=True)
            self.assertEqual(len(observed), 14)
            self.assertEqual({item["_diagnostic_source"]["sha256"] for item in observed}, {sha(encoded(diagnostic))})
            self.assertEqual(sum(serialized), len(encoded(diagnostic)),
                             "full diagnostic serialized again for each timing repetition")

    def test_reference_mode_retains_no_payload_copy_and_rejects_changed_source(self):
        self.assertTrue(callable(getattr(acceptance, "write_references", None)))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "run"
            (source / "raw").mkdir(parents=True)
            payload = source / "raw/sequence.json"
            payload.write_text('{"transactions":[1]}')
            archive = root / "archive"
            archive.mkdir()
            acceptance.write_references(archive, [source])
            self.assertEqual(acceptance.archived_sources(archive), [source])
            self.assertFalse((archive / "source-run").exists())
            self.assertEqual(list(archive.iterdir()), [archive / "source-references.json"])
            payload.write_text('{"transactions":[2]}')
            with self.assertRaisesRegex(ValueError, "reference.*changed"):
                acceptance.archived_sources(archive)

    def test_reference_inventory_rejects_added_file_missing_file_and_symlink(self):
        self.assertTrue(callable(getattr(acceptance, "write_references", None)))
        for mutation in ("extra", "missing", "symlink"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, archive = root / "run", root / "archive"
                source.mkdir(); archive.mkdir()
                (source / "data").write_text("abc")
                acceptance.write_references(archive, [source])
                if mutation == "extra":
                    (source / "extra").write_text("new")
                elif mutation == "missing":
                    (source / "data").unlink()
                else:
                    (source / "link").symlink_to(source / "data")
                with self.assertRaises(ValueError):
                    acceptance.archived_sources(archive)

    def test_lazy_sample_reuses_sealed_payload_and_rejects_modified_bytes(self):
        self.assertTrue(callable(getattr(acceptance, "ReferencedSample", None)))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sequence.json"
            data = encoded({"sequence_id": "original", "transactions": []})
            path.write_bytes(data)
            sample = acceptance.ReferencedSample(
                {"probe": "off", "_source_run_index": 0}, path, sha(data))
            self.assertEqual(sample["sequence"]["sequence_id"], "original")
            self.assertEqual(sample.get("probe"), "off")
            self.assertEqual(dict(sample)["sequence"]["transactions"], [])
            path.write_text('{"sequence_id":"changed","transactions":[]}')
            with self.assertRaisesRegex(ValueError, "sequence.*changed"):
                sample.get("sequence")

    def test_reference_acceptance_replays_same_gates_without_rendering_into_source(self):
        # Only the VM capture validator is replaced by an invented fixture.
        # Cost calculations, gates, sealing, references and replay are real.
        from test_e06_cost import clocked
        from e06_cost import CONFIG, POLICY, BASELINES
        from t6_scan import read, write_new
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "run"
            (source / "config/build").mkdir(parents=True)
            build = {"source_commit": "synthetic", "source_dirty": False}
            metadata = {"run_id": "synthetic-only", "source": {"commit": "synthetic", "dirty": False}}
            samples = [{"probe": arm, "sequence": clocked(arm)} for arm in ("reference-a", "reference-b")]
            jobs, checksums = [], {}
            for index, item in enumerate(samples):
                path = source / "raw" / f"{index:04}"
                path.mkdir(parents=True)
                write_new(path / "sequence.json", item["sequence"])
                write_new(path / "attempt.json", {"probe": item["probe"]})
                checksums[str((path / "sequence.json").relative_to(source))] = sha((path / "sequence.json").read_bytes())
                jobs.append({"probe": item["probe"], "identity": {
                    "cell_id": "synthetic", "seed": 1, "repetition": 0}})
            write_new(source / "checksums.json", {"files": checksums})
            write_new(source / "run.json", metadata)
            write_new(source / "prepare.json", {"environment": {}})
            write_new(source / "config/build/build.json", build)
            write_new(source / "config/build/source-files.json", {})
            write_new(source / "config/selection.json", {
                "plan": {"cells": [{"id": "synthetic", "group": "normal"}]},
                "comparison": "reference-aa", "jobs": jobs})
            before = acceptance._files(source)
            with patch.object(acceptance, "_collect_one", return_value=(metadata, build, samples)), \
                 patch("e06_cost.frozen_config", return_value=(read(CONFIG/POLICY), read(CONFIG/BASELINES))):
                result = acceptance.accept(source, root / "archive", storage_mode="reference")
                replay = acceptance.verify(root / "archive")
                # Scheduling must not alter any scientific result or source.
                from inspect import signature
                self.assertIn('executor', signature(acceptance.accept).parameters,
                              'acceptance has no parallel execution path')
                from e06_processing import Executor
                executor = Executor(root / 'checkpoints', workers=2, memory_bytes=112 * 2**30,
                                    binding='synthetic-test', namespace='accept')
                parallel = acceptance.accept(source, root / 'parallel', storage_mode='reference', executor=executor)
                independent = Executor(root / 'checkpoints', workers=2, memory_bytes=112 * 2**30,
                                       binding='synthetic-test', namespace='verify')
                self.assertEqual(acceptance.verify(root / 'parallel', executor=independent)['status'],
                                 'E06_ARCHIVE_REPRODUCED')
                self.assertEqual(parallel['gates'], result['gates'])
                for path in (root / 'archive/derived').glob('*.json'):
                    self.assertEqual(read(path), read(root / 'parallel/derived' / path.name), path.name)
                with patch.object(acceptance, "_render_run_report"):
                    copied = acceptance.accept(source, root / "copied")
                self.assertEqual(acceptance.verify(root / "copied")["status"], "E06_ARCHIVE_REPRODUCED")
                self.assertEqual(result["gates"], copied["gates"])
                for name in ("stage-costs.json", "residuals.json", "sample-statistics.json",
                             "lifecycle-cost.json", "coverage-matrix.json", "uncovered-pending.json", "raw-hashes.json"):
                    self.assertEqual(read(root / "archive/derived" / name), read(root / "copied/derived" / name))
            self.assertEqual(result["status"], "ARCHIVED_NOT_ADMITTED")
            self.assertEqual(replay["acceptance_status"], result["status"])
            self.assertEqual(replay["status"], "E06_ARCHIVE_REPRODUCED")
            self.assertEqual(acceptance._files(source), before)
            self.assertFalse((root / "archive/source-run").exists())
            # Exercise the real report against the archive schema, including a
            # failed scientific gate: rejection must still yield useful output.
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "e06_report_smoke", Path(__file__).resolve().parents[4] / "scripts/e06/e06_postprocess.py")
            postprocess = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(postprocess)
            postprocess.report(root / "archive", root / "report")
            postprocess.report(root / 'parallel', root / 'parallel-report', executor=executor)
            for name in ('latency.png', 'residual.png'):
                self.assertTrue((root / 'parallel-report' / name).read_bytes().startswith(b'\x89PNG'))
            self.assertIn("ARCHIVED_NOT_ADMITTED", (root / "report/report.md").read_text())
            self.assertIn("../archive/derived/stage-costs.tsv", (root / "report/report.md").read_text())
            for name in ("latency", "residual"):
                self.assertTrue((root / "report" / (name + ".png")).read_bytes().startswith(b"\x89PNG"))
                self.assertIn("<svg", (root / "report" / (name + ".svg")).read_text())
            self.assertEqual(read(root / "report/report.json")["archive_seal_sha256"],
                             sha((root / "archive/archive-seal.json").read_bytes()))

    def test_failure_matrix_reads_diagnostic_once_per_sequence(self):
        from e06_admission import failure_check
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tx = {"role": "measure", "module": "m", "function": "f",
                  "payload_hex": "00", "resource_limit": 10,
                  "objects_before": [1], "objects_after": [1],
                  "receipt": {"raw_status": "Rejected(InvalidEffect)",
                              "changed_objects": [], "created_objects": [], "deleted_objects": [], "events": []}}
            sequence = {"cell_id": "early-1-reject", "transactions": [tx] * 8}
            path, diagnostic = root / "sequence.json", root / "diagnostic.json"
            path.write_bytes(encoded(sequence)); diagnostic.write_bytes(encoded(sequence))
            item = acceptance.ReferencedSample({"probe": "ipc-copy", "_comparison": "ipc-copy"},
                path, sha(path.read_bytes()), (diagnostic, sha(diagnostic.read_bytes())))
            original = acceptance.ReferencedSample.payload
            reads = []
            def reader(path, digest):
                reads.append(path)
                return original(path, digest)
            with patch.object(acceptance.ReferencedSample, "payload", side_effect=reader):
                result = failure_check([item], acceptance._outcome_classes)
            self.assertEqual(len(result["rows"][0]["failures"]), 8)
            self.assertTrue(all(r["rollback_observed"] for r in result["rows"][0]["failures"]))
            self.assertEqual(reads.count(diagnostic), 1, "diagnostic reparsed for every failed transaction")

    def test_bounded_stage_analysis_discards_unused_expanded_payloads(self):
        from test_e06_cost import clocked
        from e06_cost import CONFIG, POLICY, BASELINES
        from t6_scan import read, write_new
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config").mkdir()
            write_new(root / "run.json", {"run_id": "synthetic"})
            write_new(root / "config/selection.json", {"plan": {}, "comparison": "reference-aa"})
            samples = []
            diagnostic_path = root / "diagnostic.json"
            diagnostic_path.write_bytes(encoded({"large_diagnostic": "unused by stage and cost analyses"}))
            for arm in ("reference-a", "reference-b"):
                path = root / (arm + ".json")
                path.write_bytes(encoded(clocked(arm)))
                samples.append(acceptance.ReferencedSample({"probe": arm}, path, sha(path.read_bytes()),
                    (diagnostic_path, sha(diagnostic_path.read_bytes()))))
            payload = acceptance.ReferencedSample.payload
            reads = []
            def observed_read(path, digest):
                reads.append(path)
                return payload(path, digest)
            with patch("e06_cost.frozen_config", return_value=(read(CONFIG/POLICY), read(CONFIG/BASELINES))), \
                 patch.object(acceptance.ReferencedSample, "payload", side_effect=observed_read):
                chart, costs, _, residuals = acceptance._stage_tables(root, samples)
            self.assertNotIn("ecdfs", chart["comparison_reports"][0]["chart"])
            self.assertNotIn("calibrations", costs["comparison_reports"][0])
            self.assertEqual(costs["rows"], residuals)
            self.assertNotIn(diagnostic_path, reads, "unused diagnostic loaded once per timing sample")


if __name__ == "__main__":
    unittest.main()
