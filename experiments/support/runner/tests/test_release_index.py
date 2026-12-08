"""Portable evidence indexes preserve failures and reject damaged references."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tarfile
import time
import unittest

RUNNER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RUNNER))
import release_index as release


class ReleaseIndexTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="txplane-release-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        self.root.mkdir()
        policy = self.root / release.POLICY
        policy.parent.mkdir(parents=True)
        shutil.copyfile(RUNNER.parents[2] / release.POLICY, policy)
        # Legacy snapshots stay readable after the default destination changes.
        document = release.read(policy)
        document['long_term_archive'] = deepcopy(release.PENDING_ARCHIVE)
        policy.write_bytes(release.encoded(document))
        release.init(self.root, "opt012")

    def write(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return {"path": relative, "sha256": release.sha(path)}

    def entry(self, run_id="run-1", origin="current"):
        directory = f"experiments/results/E07/paper/{run_id}" if origin == "current" else f"target/old/{run_id}"
        entry = release.template("E07", "E07-SEMANTIC-PLACEMENT-SEC", "paper", run_id, directory, origin)
        for role in release.ROLES:
            reference = self.write(directory + "/frozen/" + role + ".json", json.dumps({"role": role, "run": run_id}))
            entry["evidence"][role] = {"state": "recorded", "files": [reference]}
        entry.update(source={"commit": "a" * 40, "dirty": False}, design_version="OPT-012/v0.2",
                     contract_version="mixed-v2", toolchain={"rustc": "frozen-test-version"},
                     oracle_version="oracle-v2", statistics_version="paired-v1", pgo={"mode": "off", "profile_id": None},
                     local_acceptance={"status": "fail", "scope": "fixture data represents a preserved failed batch"},
                     external_gates=[{"id": "C2", "status": "pending", "reason": "separate security evidence is incomplete"}])
        entry["configuration"] = {"sha256": entry["evidence"]["configuration"]["files"][0]["sha256"],
                                  "flags": ["release"], "features": ["software-only"]}
        self.write(directory + "/raw/success.json", '{"outcome":"commit"}\n')
        self.write(directory + "/raw/failed.json", '{"outcome":"abort"}\n')
        entry["raw"] = release.inventory(self.root, directory + "/raw")
        return entry

    def mutate_index(self, callback):
        path = release.index_path(self.root, "opt012")
        document = release.read(path)
        callback(document)
        path.write_bytes(release.encoded(document))

    def test_empty_index_never_means_complete_or_archived(self):
        report = release.verify(self.root, "opt012")
        self.assertEqual(report["entry_count"], 0)
        self.assertFalse(report["evidence_complete"])
        self.assertFalse(report["publication_ready"])
        self.assertIsNone(report["paper_base"])
        self.assertEqual(report["archive"], release.PENDING_ARCHIVE)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            release.verify(self.root, "opt012", require_complete=True)
        with self.assertRaisesRegex(ValueError, "pending_configuration"):
            release.verify(self.root, "opt012", require_archived=True)

    def test_template_does_not_inherit_current_source_or_pass(self):
        entry = release.template("E01", "E01-SUCCESS", "paper", "not-run", "experiments/results/E01/paper/not-run")
        report = release.add(self.root, "opt012", entry)
        self.assertIsNone(entry["source"]["commit"])
        self.assertFalse(report["evidence_complete"])
        self.assertIn("source", report["entries"][0]["missing_roles"])
        self.assertIn("raw", report["entries"][0]["missing_roles"])
        self.assertEqual(report["scientific_qualification"], "not_evaluated")

    def test_register_and_verify_failed_result_without_promoting_it(self):
        release.add(self.root, "opt012", self.entry())
        report = release.verify(self.root, "opt012", require_complete=True)
        self.assertTrue(report["evidence_complete"])
        self.assertEqual(report["entries"][0]["reported_local_acceptance"], "fail")
        self.assertFalse(report["publication_ready"])
        self.assertEqual(report["scientific_qualification"], "not_evaluated")

    def test_idempotent_add_and_init_do_not_rewrite_index(self):
        entry = self.entry()
        release.add(self.root, "opt012", entry)
        path = release.index_path(self.root, "opt012")
        before = path.read_bytes(), path.stat().st_mtime_ns
        release.add(self.root, "opt012", entry)
        release.init(self.root, "opt012")
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)
        changed = deepcopy(entry)
        changed["local_acceptance"]["status"] = "pass"
        with self.assertRaisesRegex(ValueError, "already indexed"):
            release.add(self.root, "opt012", changed)
        self.assertEqual(path.read_bytes(), before[0])

    def test_paper_base_is_explicit_and_cannot_relabel_existing_index(self):
        base = 'a' * 40
        report = release.init(self.root, 'paper', paper_base=base)
        self.assertEqual(report['paper_base'], base)
        path = release.index_path(self.root, 'paper')
        before = path.read_bytes(), path.stat().st_mtime_ns
        self.assertEqual(release.init(self.root, 'paper')['paper_base'], base)
        self.assertEqual(release.init(self.root, 'paper', paper_base=base)['paper_base'], base)
        with self.assertRaisesRegex(ValueError, 'different PAPER_BASE'):
            release.init(self.root, 'paper', paper_base='b' * 40)
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)
        with self.assertRaisesRegex(ValueError, 'different PAPER_BASE'):
            release.init(self.root, 'opt012', paper_base=base)
        self.assertIsNone(release.verify(self.root, 'opt012')['paper_base'])
        for invalid in ('HEAD', '12345678', 'A' * 40, False):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'full commit SHA'):
                release.init(self.root, 'invalid', paper_base=invalid)
        self.assertFalse(release.index_path(self.root, 'invalid').exists())

    def test_competing_cli_bindings_select_exactly_one_base(self):
        command = [sys.executable, '-B', str(RUNNER / 'release_index.py'), '--root', str(self.root),
                   'init', 'competing', '--paper-base']
        processes = [subprocess.Popen([*command, base], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for base in ('a' * 40, 'b' * 40)]
        results = [p.communicate(timeout=10) for p in processes]
        self.assertEqual(sorted(p.returncode for p in processes), [0, 2])
        winner = next(i for i, p in enumerate(processes) if p.returncode == 0)
        self.assertIn('different PAPER_BASE', results[1 - winner][1])
        chosen = ('a' * 40, 'b' * 40)[winner]
        self.assertEqual(json.loads(results[winner][0])['paper_base'], chosen)
        self.assertEqual(release.verify(self.root, 'competing')['paper_base'], chosen)

    def test_deleted_added_or_modified_raw_is_rejected(self):
        entry = self.entry()
        release.add(self.root, "opt012", entry)
        raw = self.root / entry["raw"]["path"]
        original = (raw / "failed.json").read_bytes()
        for operation in ("delete", "append", "modify"):
            with self.subTest(operation=operation):
                if operation == "delete":
                    (raw / "failed.json").unlink()
                elif operation == "append":
                    (raw / "unregistered.json").write_text("new sample")
                else:
                    (raw / "failed.json").write_text("altered outcome")
                with self.assertRaisesRegex(ValueError, "raw inventory mismatch"):
                    release.verify(self.root, "opt012")
                (raw / "failed.json").write_bytes(original)
                (raw / "unregistered.json").unlink(missing_ok=True)

    def test_wrong_artifact_configuration_and_input_are_rejected(self):
        entry = self.entry()
        for role in ("host", "configuration", "inputs"):
            with self.subTest(role=role):
                path = self.root / entry["evidence"][role]["files"][0]["path"]
                before = path.read_bytes()
                path.write_text("wrong bytes")
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    release.add(self.root, "opt012", entry)
                path.write_bytes(before)
        entry["evidence"]["host"]["files"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            release.add(self.root, "opt012", entry)

    def test_descriptor_identity_edits_are_detected(self):
        release.add(self.root, "opt012", self.entry())
        self.mutate_index(lambda doc: doc["entries"][0]["source"].update(commit="b" * 40))
        with self.assertRaisesRegex(ValueError, "entry checksum"):
            release.verify(self.root, "opt012")

    def test_relocated_package_uses_frozen_policy_without_original_checkout(self):
        release.add(self.root, "opt012", self.entry())
        moved = self.root.parent / "relocated"
        self.root.rename(moved)
        (moved / release.POLICY).unlink()
        report = release.verify(moved, "opt012", require_complete=True)
        self.assertTrue(report["evidence_complete"])
        self.assertFalse(self.root.exists())

    def test_historical_paths_keep_original_identity(self):
        entry = self.entry(origin="historical")
        entry["source"] = {"commit": "c" * 40, "dirty": True}
        release.add(self.root, "opt012", entry)
        document = release.read(release.index_path(self.root, "opt012"))
        self.assertEqual(document["entries"][0], entry)
        release.verify(self.root, "opt012")
        entry["origin"] = "current"
        with self.assertRaisesRegex(ValueError, "canonical"):
            release.check_entry(self.root, entry)

    def test_relative_paths_and_no_nested_symlinks(self):
        entry = self.entry()
        for bad in ("/tmp/escape", "../escape", "experiments/../escape", "experiments//escape"):
            with self.subTest(path=bad):
                changed = deepcopy(entry)
                changed["evidence"]["host"]["files"][0]["path"] = bad
                with self.assertRaises(ValueError):
                    release.add(self.root, "opt012", changed)
        outside = self.root.parent / "outside.json"
        outside.write_text("outside")
        link = self.root / entry["raw"]["path"] / "link.json"
        link.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink"):
            release.add(self.root, "opt012", entry)

    def test_result_root_symlink_can_be_a_data_mount(self):
        results = self.root / "experiments/results"
        data = self.root.parent / "data"
        results.rename(data)
        results.symlink_to(data, target_is_directory=True)
        release.add(self.root, "opt012", self.entry())
        self.assertTrue(release.verify(self.root, "opt012")["evidence_complete"])

    def test_fake_archive_flag_and_unknown_metadata_are_rejected(self):
        self.mutate_index(lambda doc: doc.update(archive={"status": "verified", "uri": "file:///fake"}))
        with self.assertRaisesRegex(ValueError, "pending configuration"):
            release.verify(self.root, "opt012")
        entry = self.entry()
        entry["source"]["commit"] = None
        with self.assertRaisesRegex(ValueError, "unknown identity"):
            release.check_entry(self.root, entry)

    def test_paper_base_mismatch_is_rejected_before_index_write(self):
        release.init(self.root, "paper", paper_base="a" * 40)
        release.add(self.root, "paper", self.entry())
        path = release.index_path(self.root, "paper")
        before = path.read_bytes()
        different = self.entry("run-2")
        for source in (dict(commit="b" * 40, dirty=False), dict(commit="a" * 40, dirty=True)):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "PAPER_BASE"):
                different["source"] = source
                release.add(self.root, "paper", different)
        self.assertEqual(path.read_bytes(), before)

    def test_add_hashes_only_new_entry_and_verify_checks_all_entries(self):
        first = self.entry()
        release.add(self.root, "opt012", first)
        (self.root / first["raw"]["path"] / "failed.json").unlink()
        release.add(self.root, "opt012", self.entry("run-2"))
        with self.assertRaisesRegex(ValueError, "raw inventory mismatch"):
            release.verify(self.root, "opt012")

    def test_hash_ignores_normal_access_time_update(self):
        path = self.root / "newly-read.bin"
        path.write_bytes(b"frozen evidence")
        now = time.time()
        os.utime(path, (now - 2 * 24 * 3600, now))
        self.assertEqual(release.sha(path), hashlib.sha256(path.read_bytes()).hexdigest())

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            release.parse('{"state":"missing","state":"recorded"}')

    def test_cli_complete_and_archived_checks_return_nonzero(self):
        command = [sys.executable, "-B", str(RUNNER / "release_index.py"), "--root", str(self.root)]
        normal = subprocess.run([*command, "verify", "opt012"], capture_output=True, text=True)
        self.assertEqual(normal.returncode, 0, normal.stderr)
        self.assertFalse(json.loads(normal.stdout)["publication_ready"])
        for option in ("--require-complete", "--require-archived"):
            result = subprocess.run([*command, "verify", "opt012", option], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_relocated_tool_accepts_explicit_root_and_help(self):
        tools = self.root.parent / "frozen-tools"
        tools.mkdir()
        for name in ("release_index.py", "result_layout.py", "workspace_paths.py"):
            shutil.copyfile(RUNNER / name, tools / name)
        command = [sys.executable, "-B", str(tools / "release_index.py")]
        for args in (["--help"], ["--root", str(self.root), "verify", "opt012"]):
            result = subprocess.run([*command, *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_concurrent_adds_preserve_both_entries(self):
        processes = []
        command = [sys.executable, "-B", str(RUNNER / "release_index.py"), "--root", str(self.root), "add", "opt012"]
        for run_id in ("concurrent-a", "concurrent-b"):
            entry_path = self.root / (run_id + ".json")
            entry_path.write_bytes(release.encoded(self.entry(run_id)))
            processes.append(subprocess.Popen([*command, "--entry", str(entry_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        for process in processes:
            out, err = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, out + err)
        self.assertEqual(release.verify(self.root, "opt012")["entry_count"], 2)

    def configure_archive(self):
        policy = self.root / release.POLICY
        document = release.read(policy)
        document['long_term_archive'] = deepcopy(release.LOCAL_ARCHIVE)
        policy.write_bytes(release.encoded(document))

    def archive_fixture(self, paper_base=True, origin="current", second_commit=None):
        self.configure_archive()
        entry = self.entry(origin=origin)
        release.add(self.root, 'opt012', entry)
        if second_commit is not None:
            other = self.entry('run-2', origin=origin)
            other['source']['commit'] = second_commit
            release.add(self.root, 'opt012', other)
        if paper_base:
            self.mutate_index(lambda doc: doc.update(paper_base='a' * 40))
        document = release.read(release.index_path(self.root, 'opt012'))
        base = self.root / 'retrieved'
        checkout = base / 'package/checkout'
        for selected in document['entries']:
            shutil.copytree(self.root / selected['run_dir'], checkout / selected['run_dir'])
        copied_index = release.index_path(checkout, 'opt012')
        copied_index.parent.mkdir(parents=True)
        copied_index.write_bytes(release.encoded(document))
        files = {p.relative_to(base).as_posix(): dict(kind='file', bytes=p.stat().st_size,
                 mode=p.stat().st_mode & 0o777, sha256=release.sha(p))
                 for p in (base / 'package').rglob('*') if p.is_file()}
        self.write('retrieved/delivery-seal.json', json.dumps(dict(members=['package'], files=files)))
        archived = self.root / 'experiments/test-result/opt012/opt012.tar'
        archived.parent.mkdir(parents=True)
        with tarfile.open(archived, 'w') as bundle:
            bundle.add(base / 'package', arcname='package')
            bundle.add(base / 'delivery-seal.json', arcname='delivery-seal.json')
        returned = self.root / 'returned.tar'
        shutil.copyfile(archived, returned)
        proof = self.write('replay.json', json.dumps(dict(status='PASS', source_commit='a' * 40)))
        def reference(path):
            return dict(path=path.relative_to(self.root).as_posix(), sha256=release.sha(path))
        receipt = dict(schema='txplane.release-retrieval.v1', index_identity=release.archive_identity(document),
            archive=reference(archived), retrieved_archive=reference(returned), format='tar', retrieval_root='retrieved',
            delivery_seal=reference(base / 'delivery-seal.json'), checkout='retrieved/package/checkout', replay=proof)
        ref = self.write('receipt.json', json.dumps(receipt))
        return ref, receipt, entry

    def test_configured_destination_does_not_certify_archive(self):
        self.configure_archive()
        release.init(self.root, 'configured')
        report = release.verify(self.root, 'configured')
        self.assertEqual(report['archive'], dict(status='not_archived', uri='experiments/test-result'))
        with self.assertRaisesRegex(ValueError, 'not_archived'):
            release.verify(self.root, 'configured', require_archived=True)

    def test_archive_roundtrip_preserves_scientific_failure(self):
        ref, _, _ = self.archive_fixture()
        release.record_archive(self.root, 'opt012', ref)
        report = release.verify(self.root, 'opt012', require_archived=True, require_complete=True)
        self.assertTrue(report['archive_verified'])
        self.assertFalse(report['publication_ready'])
        self.assertEqual(report['entries'][0]['reported_local_acceptance'], 'fail')
        with self.assertRaisesRegex(ValueError, 'sealed'):
            release.add(self.root, 'opt012', self.entry('new-after-archive'))

    def test_archive_missing_changed_and_extra_retrieved_raw_is_rejected(self):
        ref, _, entry = self.archive_fixture()
        release.record_archive(self.root, 'opt012', ref)
        path = self.root / 'retrieved/package/checkout' / entry['raw']['path'] / 'failed.json'
        original = path.read_bytes()
        for mutation in ('changed', 'missing', 'extra'):
            with self.subTest(mutation=mutation):
                if mutation == 'changed':
                    path.write_bytes(b'changed')
                elif mutation == 'missing':
                    path.unlink()
                else:
                    path.with_name('extra.json').write_text('extra')
                with self.assertRaises(ValueError):
                    release.verify(self.root, 'opt012', require_archived=True)
                path.write_bytes(original)
                path.with_name('extra.json').unlink(missing_ok=True)

    def test_archive_payload_is_checked_even_with_updated_archive_hash(self):
        _, receipt, entry = self.archive_fixture()
        base = self.root / 'retrieved'
        path = base / 'package/checkout' / entry['raw']['path'] / 'failed.json'
        original = path.read_bytes()
        path.write_bytes(b'forged payload')
        archived = self.root / receipt['archive']['path']
        with tarfile.open(archived, 'w') as bundle:
            bundle.add(base / 'package', arcname='package')
            bundle.add(base / 'delivery-seal.json', arcname='delivery-seal.json')
        path.write_bytes(original)
        shutil.copyfile(archived, self.root / receipt['retrieved_archive']['path'])
        receipt['archive']['sha256'] = receipt['retrieved_archive']['sha256'] = release.sha(archived)
        ref = self.write('receipt.json', json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'archived member|archived file'):
            release.record_archive(self.root, 'opt012', ref)

    def test_existing_checkout_cannot_fill_missing_archived_files(self):
        _, receipt, entry = self.archive_fixture()
        base = self.root / receipt["retrieval_root"]
        seal_path = base / "delivery-seal.json"
        full = release.read(seal_path)
        prefix = "package/checkout/"
        for missing in (entry["raw"]["path"] + "/failed.json",
                        entry["evidence"]["inputs"]["files"][0]["path"],
                        "experiments/results/releases/opt012/index.json"):
            with self.subTest(missing=missing):
                archived_names = sorted(set(full["files"]) - {prefix + missing})
                files = {name: full["files"][name] for name in archived_names}
                seal_path.write_bytes(release.encoded(dict(files=files, members=archived_names)))
                archived = self.root / receipt["archive"]["path"]
                with tarfile.open(archived, "w") as bundle:
                    for name in [*archived_names, "delivery-seal.json"]:
                        bundle.add(base / name, arcname=name)
                shutil.copyfile(archived, self.root / receipt["retrieved_archive"]["path"])
                receipt["archive"]["sha256"] = receipt["retrieved_archive"]["sha256"] = release.sha(archived)
                receipt["delivery_seal"]["sha256"] = release.sha(seal_path)
                ref = self.write("receipt.json", json.dumps(receipt))
                with self.assertRaisesRegex(ValueError, "indexed file absent from archive"):
                    release.record_archive(self.root, "opt012", ref)

    def test_branch_archive_binds_replay_without_freezing_paper_base(self):
        ref, receipt, _ = self.archive_fixture(paper_base=False)
        proof_path = receipt["replay"]["path"]
        for commit in (None, "b" * 40):
            receipt["replay"] = self.write(proof_path, json.dumps(dict(status="PASS", source_commit=commit)))
            invalid = self.write("receipt.json", json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "another source"):
                release.record_archive(self.root, "opt012", invalid)
        receipt["replay"] = self.write(proof_path, json.dumps(dict(status="PASS", source_commit="a" * 40)))
        ref = self.write("receipt.json", json.dumps(receipt))
        release.record_archive(self.root, "opt012", ref)
        self.assertIsNone(release.verify(self.root, "opt012", require_archived=True)["paper_base"])

    def test_historical_only_archive_preserves_failure_without_paper_base(self):
        ref, _, _ = self.archive_fixture(paper_base=False, origin="historical")
        release.record_archive(self.root, "opt012", ref)
        report = release.verify(self.root, "opt012", require_archived=True, require_complete=True)
        self.assertTrue(report["archive_verified"])
        self.assertIsNone(report["paper_base"])
        self.assertFalse(report["publication_ready"])
        self.assertEqual(report["entries"][0]["reported_local_acceptance"], "fail")
        self.assertEqual(release.read(release.index_path(self.root, "opt012"))["entries"][0]["origin"], "historical")

    def test_historical_only_archive_rejects_another_replay_source(self):
        _, receipt, _ = self.archive_fixture(paper_base=False, origin="historical")
        for commit in (None, "b" * 40):
            receipt["replay"] = self.write(receipt["replay"]["path"], json.dumps(dict(status="PASS", source_commit=commit)))
            ref = self.write("receipt.json", json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "another source"):
                release.record_archive(self.root, "opt012", ref)

    def test_unbased_historical_archive_rejects_ambiguous_producer_sources(self):
        ref, _, _ = self.archive_fixture(paper_base=False, origin="historical", second_commit="b" * 40)
        with self.assertRaisesRegex(ValueError, "another source"):
            release.record_archive(self.root, "opt012", ref)

    def test_archive_receipt_cannot_bind_different_entries(self):
        _, receipt, _ = self.archive_fixture()
        receipt['index_identity']['release_id'] = 'different'
        ref = self.write('receipt.json', json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'different release'):
            release.record_archive(self.root, 'opt012', ref)

    def test_archive_copy_must_be_independent(self):
        _, receipt, _ = self.archive_fixture()
        returned = self.root / receipt['retrieved_archive']['path']
        returned.unlink()
        os.link(self.root / receipt['archive']['path'], returned)
        ref = self.write('receipt.json', json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, 'independent file copy'):
            release.record_archive(self.root, 'opt012', ref)


if __name__ == "__main__":
    unittest.main()
