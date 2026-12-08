#!/usr/bin/env python3
"""Unit tests for the auditable Host-MMU verification manifest writer."""

from __future__ import annotations

import json
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

import script_test_paths


SCRIPT = script_test_paths.SCRIPTS / "made_script" / "write-verification-manifest.py"


class VerificationManifestTests(unittest.TestCase):
    def prepare_run(self, root: Path) -> None:
        (root / "evidence" / "host-mmu-components").mkdir(parents=True)
        (root / "run-metadata.txt").write_text(
            "run_id=test\nsource_head=deadbeef\nprofile=debug\noffline=1\n",
            encoding="utf-8",
        )
        for name in ("source-status.txt", "source.patch", "untracked-files.zlist"):
            (root / name).write_bytes(b"source-input\n")
        stage_log = root / "host-mmu-components.log"
        stage_log.write_text(
            "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
            encoding="utf-8",
        )
        (root / "stages.tsv").write_text(
            f"host-mmu-components\tPASS\t0\t0\t3\t{stage_log}\n", encoding="utf-8"
        )
        case_log = root / "evidence" / "host-mmu-components" / "host-resources.test.log"
        case_log.write_text(
            "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
            encoding="utf-8",
        )
        (root / "evidence" / "host-mmu-components-inventory.tsv").write_text(
            "label\tprofile\tinventory_tests\trequired_test\tpassed\tfailed\tignored\traw_log\n"
            "host-resources\tdebug\t3\tresource_anchor\t2\t0\t1\t"
            "evidence/host-mmu-components/host-resources.test.log\n",
            encoding="utf-8",
        )

    def write_smoke(self, root: Path) -> None:
        artifact_root = root / "evidence" / "host-smoke-artifacts"
        kernel = artifact_root / "source" / "kernel" / "kernel.elf"
        kernel.parent.mkdir(parents=True)
        kernel.write_bytes(b"ELF TXPLANE_KERNEL_RELEASE_1")
        manifest = {
            "suite_id": 7,
            "artifacts": [
                {
                    "role": "kernel",
                    "path": "source/kernel/kernel.elf",
                    "sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
                }
            ],
        }
        (root / "evidence" / "host-smoke.json").write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "execution_kind": "real_vm",
                    "suite_id": 7,
                    "profile_version": 2,
                    "transactions_per_backend": 7,
                    "backend_results_equal": True,
                    "runs": [
                        {"requested_backend": "software-mmu", "actual_backend": "software-mmu"},
                        {"requested_backend": "host-mmu", "actual_backend": "host-mmu"},
                    ],
                    "artifacts": manifest,
                }
            ),
            encoding="utf-8",
        )

    def render(self, root: Path) -> dict:
        subprocess.run(
            ["python3", "-B", str(SCRIPT), "--run-dir", str(root)],
            check=True,
            capture_output=True,
            text=True,
        )
        return json.loads((root / "verification-manifest.json").read_text(encoding="utf-8"))

    def test_component_only_manifest_does_not_claim_real_backend(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.prepare_run(root)
            manifest = self.render(root)
        self.assertEqual(manifest["real_host_smoke"]["status"], "not-run")
        self.assertEqual(
            manifest["host_mmu_components"]["actual_backend"],
            "not-recorded-by-component-job",
        )
        self.assertEqual(manifest["host_mmu_components"]["case_totals"], {
            "inventory": 3,
            "passed": 2,
            "failed": 0,
            "ignored": 1,
        })

    def test_real_smoke_manifest_requires_and_records_backend_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.prepare_run(root)
            self.write_smoke(root)
            manifest = self.render(root)
        smoke = manifest["real_host_smoke"]
        self.assertEqual(smoke["status"], "PASS")
        self.assertEqual(smoke["actual_backends"], ["software-mmu", "host-mmu"])
        self.assertEqual(smoke["kernel_release"], 1)
        self.assertEqual(smoke["profile_version"], 2)
        self.assertEqual(
            smoke["kernel_elf_sha256"],
            hashlib.sha256(b"ELF TXPLANE_KERNEL_RELEASE_1").hexdigest(),
        )

    def test_real_smoke_manifest_rejects_missing_attestation_and_bad_kernel_hash(self) -> None:
        for field, replacement in (("profile_version", None), ("kernel_sha256", "bad")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.prepare_run(root)
                self.write_smoke(root)
                evidence_path = root / "evidence" / "host-smoke.json"
                evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
                if field == "kernel_sha256":
                    evidence["artifacts"]["artifacts"][0]["sha256"] = replacement
                else:
                    evidence[field] = replacement
                evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
                with self.assertRaises(subprocess.CalledProcessError):
                    self.render(root)


if __name__ == "__main__":
    unittest.main()
