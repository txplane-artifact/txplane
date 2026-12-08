"""Run the serial entry point in isolation. Development runs must report child failures and cannot claim formal acceptance."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from configuration_fixture import seed as seed_configuration


class SummaryPolicyTests(unittest.TestCase):
    def run_gate(self, strict="1", t6_fields=None, foundation_fail=False, mode="run",
                 sync_kernel="0", kernel_fixture=False, profile=None):
        with tempfile.TemporaryDirectory() as directory:
            scripts = Path(directory) / "vm/scripts"
            scripts.mkdir(parents=True)
            wrapper = scripts / "e2e-txplane-t1-t8.sh"
            shutil.copy2(Path(__file__).with_name(wrapper.name), wrapper)
            seed_configuration(Path(directory))
            if kernel_fixture:
                kernel = Path(directory) / "kernel"
                kernel.mkdir()
                (kernel / "Makefile").write_text(
                    ".PHONY: all check-layout\n"
                    "all:\n\t@printf current-kernel > kernel.elf\n"
                    "check-layout:\n\t@test -s kernel.elf\n"
                )
                assets = Path(directory) / "chain/txplane-chain/assets"
                assets.mkdir(parents=True)
                (assets / "riscv32_kernel.elf").write_bytes(b"stale-kernel")
            development = strict == "0" and mode == "run"
            foundation = f"scope=t1-t5 mode={mode} status={'FAIL' if foundation_fail else 'PASS'}"
            foundation += " fallback=0 infra_fail=0 product_fail=0"
            fields = dict(scope="t6-t8-development-integration" if development else "t6-t8-final-acceptance",
                          mode=mode, status="DEV_PASS" if development else "PASS", fallback=0,
                          infra_fail=0, product_fail=0, coverage_missing=0, source_strict=strict, source_dirty=0)
            fields.update(t6_fields or {})
            t6 = " ".join(f"{key}={value}" for key, value in fields.items())
            for name, summary, code in (("foundation", foundation, int(foundation_fail)), ("t6-t8", t6, 0)):
                child = scripts / f"e2e-txplane-{name}.sh"
                child.write_text('#!/bin/bash\nprintf \'CHILD_PROFILE=%s\\n\' "$PROFILE"\n'
                                 f"echo 'TXPLANE_E2E_SUMMARY {summary}'\nexit {code}\n")
                child.chmod(0o755)
            env = os.environ | {"TXPLANE_STRICT_SOURCE": strict}
            env.pop("PROFILE", None)
            if profile is not None:
                env["PROFILE"] = profile
            if sync_kernel is not None:
                env["TXPLANE_SYNC_CHAIN_KERNEL"] = sync_kernel
            result = subprocess.run(["bash", str(wrapper)] + (["--list"] if mode == "list" else []),
                                  env=env,
                                  text=True, capture_output=True, check=False)
            if kernel_fixture:
                # Stable sub-stages build their inputs. Keep tracked assets out of the build output.
                self.assertEqual((assets / "riscv32_kernel.elf").read_bytes(), b"stale-kernel")
                self.assertFalse((kernel / "kernel.elf").exists())
            return result

    def test_clean_strict_pass(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("scope=t1-t8 mode=run status=PASS stages_pass=2", result.stdout)

    def test_local_success_is_only_dev_pass(self):
        result = self.run_gate(strict="0", t6_fields={"source_dirty": 1})
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("scope=t1-t8-development-integration mode=run status=DEV_PASS", result.stdout)

    def test_local_run_leaves_chain_kernel_asset_unchanged(self):
        result = self.run_gate(strict="0", t6_fields={"source_dirty": 1},
                               sync_kernel=None, kernel_fixture=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("action=updated", result.stdout)
        self.assertIn("STAGE_RESULT name=FOUNDATION status=PASS", result.stdout)
        self.assertIn("STAGE_RESULT name=T6_T8 status=PASS", result.stdout)

    def test_strict_rejects_dirty_or_weakened_child(self):
        for fields in ({"source_dirty": 1}, {"source_strict": 0}, {"status": "DEV_PASS"}):
            result = self.run_gate(t6_fields=fields)
            self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_local_rejects_formal_pass_label(self):
        result = self.run_gate(strict="0", t6_fields={"status": "PASS"})
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_failure_still_runs_both_stages(self):
        result = self.run_gate(foundation_fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("STAGE_RESULT name=T6_T8 status=PASS", result.stdout)
        self.assertIn("stages_pass=1 stages_fail=1", result.stdout)

    def test_list_is_inventory_not_execution(self):
        result = self.run_gate(strict="0", mode="list")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("scope=t1-t8 mode=list status=PASS", result.stdout)

    def test_invalid_strictness_is_rejected(self):
        result = self.run_gate(strict="yes")
        self.assertEqual(result.returncode, 2)

    def test_both_children_share_default_or_explicit_host_profile(self):
        for profile, expected in ((None, "release"), ("debug", "debug")):
            result = self.run_gate(profile=profile)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(result.stdout.count(f"CHILD_PROFILE={expected}"), 2)

    def test_timing_does_not_hide_a_failed_child(self):
        result = self.run_gate(foundation_fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r"STAGE_TIMING name=FOUNDATION seconds=\d+ command_exit=1")
        self.assertRegex(result.stdout, r"STAGE_TIMING name=T6_T8 seconds=\d+ command_exit=0")

    def test_kernel_cache_is_development_only_and_can_be_disabled(self):
        helper = Path(__file__).with_name("build-toolchain-preflight.sh")
        for strict, cache, code, expected in (
            ("0", None, 0, "1"), ("1", None, 0, "0"),
            ("0", "0", 0, "0"), ("0", "1", 0, "1"),
            ("1", "1", 2, ""), ("0", "invalid", 2, ""),
        ):
            with self.subTest(strict=strict, cache=cache):
                env = os.environ | {"STRICT_SOURCE": strict}
                env.pop("TXPLANE_KERNEL_BUILD_CACHE", None)
                if cache is not None:
                    env["TXPLANE_KERNEL_BUILD_CACHE"] = cache
                result = subprocess.run(
                    ["bash", "-c", 'source "$1"; configure_kernel_build_cache || exit $?; '
                     'printf "%s" "$KERNEL_BUILD_CACHE"', "bash", str(helper.resolve())],
                    env=env, text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout, expected)


if __name__ == "__main__":
    unittest.main()
