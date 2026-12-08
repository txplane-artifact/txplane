"""Run the real source wrappers against a controlled Cargo artifact stream."""
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile
import unittest
import sys

import script_test_paths

ROOT = script_test_paths.ROOT
sys.path.insert(0, str(ROOT / "vm/scripts"))
from configuration_fixture import seed
TOOLS = ("gen_contract_meta", "rust_bpa_pack")


class SourceToolTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sdk-source-tools-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.caller = self.root / "caller directory"
        self.caller.mkdir()
        for name in TOOLS:
            destination = self.root / "sdk-and-tools/tools/source" / name
            destination.mkdir(parents=True)
            shutil.copy2(ROOT / "sdk-and-tools/tools/source" / name / "run-in-tree.sh", destination)
            stale = destination / "target/debug" / name
            stale.parent.mkdir(parents=True)
            stale.write_text("#!/bin/sh\necho STALE\n")
            stale.chmod(0o755)
        shutil.copytree(ROOT / "sdk-and-tools/tools/scripts", self.root / "sdk-and-tools/tools/scripts")
        (self.root / "scripts/build_tools").mkdir(parents=True)
        self.identity = self.root / "scripts/build_tools/txplane-compile-id.py"
        self.identity.write_text('print("fixture-id")\n')
        fakebin = self.root / "bin"
        fakebin.mkdir()
        cargo = fakebin / "cargo"
        cargo.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
pathlib.Path(os.environ['CARGO_CALLED']).touch()
if os.environ.get('FAIL_CARGO'): sys.exit(19)
if os.environ.get('NO_ARTIFACT'): sys.exit(0)
name = pathlib.Path.cwd().name
target = pathlib.Path(args[args.index('--target-dir') + 1])
binary = target / 'configured-host/debug' / name
binary.parent.mkdir(parents=True, exist_ok=True)
binary.write_text("#!/usr/bin/env python3\\nimport os,sys,json\\nprint(json.dumps({'cwd':os.getcwd(),'args':sys.argv[1:],'identity':os.environ['TXPLANE_DEPEND_COMPILE_ID']}))\\nsys.exit(int(os.environ.get('TOOL_EXIT','0')))\\n")
binary.chmod(0o755)
print(json.dumps({'reason':'compiler-artifact','target':{'name':name,'kind':['bin']},'executable':str(binary.resolve())}))
''')
        cargo.chmod(0o755)
        self.env = os.environ | {"PATH": str(fakebin) + os.pathsep + os.environ["PATH"],
                                "CARGO_CALLED": str(self.root / "cargo-called")}
        for name in TOOLS:
            self.env.pop(name.upper() + "_BUILD_TARGET_DIR", None)
        seed(self.root)

    def run_tool(self, name, *args):
        wrapper = self.root / "sdk-and-tools/tools/source" / name / "run-in-tree.sh"
        return subprocess.run(["sh", str(wrapper), *args], cwd=self.caller,
                              env=self.env, text=True, capture_output=True, timeout=10)

    def test_relative_target_runs_reported_artifact_in_caller_directory(self):
        for name in TOOLS:
            with self.subTest(tool=name):
                self.env[name.upper() + "_BUILD_TARGET_DIR"] = "relative cache"
                result = self.run_tool(name, "--input", "file with spaces", "")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "cwd": str(self.caller), "args": ["--input", "file with spaces", ""],
                    "identity": "fixture-id"})
                self.assertTrue((self.caller / "relative cache/configured-host/debug" / name).is_file())

    def test_default_and_absolute_targets_use_cargo_artifact_and_preserve_exit(self):
        self.env["TOOL_EXIT"] = "23"
        for name in TOOLS:
            for target in (None, str(self.root / "absolute cache")):
                with self.subTest(tool=name, target=target):
                    if target:
                        self.env[name.upper() + "_BUILD_TARGET_DIR"] = target
                    result = self.run_tool(name, "--help")
                    self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
                    self.assertEqual(json.loads(result.stdout)["args"], ["--help"])

    def test_failed_build_does_not_run_existing_binary(self):
        self.env["FAIL_CARGO"] = "1"
        for name in TOOLS:
            result = self.run_tool(name)
            self.assertEqual(result.returncode, 19, result.stderr)
            self.assertNotIn("STALE", result.stdout)

    def test_missing_artifact_does_not_run_existing_binary(self):
        self.env["NO_ARTIFACT"] = "1"
        for name in TOOLS:
            result = self.run_tool(name)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("STALE", result.stdout)

    def test_failed_compile_identity_stops_before_build(self):
        self.identity.write_text("raise SystemExit(17)\n")
        for name in TOOLS:
            result = self.run_tool(name)
            self.assertEqual(result.returncode, 17, result.stderr)
        self.assertFalse((self.root / "cargo-called").exists())


class CallgateOnlyTests(unittest.TestCase):
    def test_current_native_glue_and_retired_path_rejections(self):
        with tempfile.TemporaryDirectory(prefix="sdk-callgate-") as directory:
            sdk = Path(directory) / "sdk-and-tools"
            runtime = sdk / "crates/txplane-runtime/src"
            shutil.copytree(ROOT / "sdk-and-tools/crates/txplane-runtime/src", runtime)
            (sdk / "scripts").mkdir()
            gate = sdk / "scripts/check-callgate-only.sh"
            shutil.copy2(ROOT / "sdk-and-tools/scripts/check-callgate-only.sh", gate)
            shutil.copy2(ROOT / "sdk-and-tools/Cargo.toml", sdk / "Cargo.toml")
            def check():
                return subprocess.run(["bash", str(gate)], capture_output=True, text=True)
            self.assertEqual(check().returncode, 0)
            poison = runtime / "probe.rs"
            for token in ("arch::syscalls", "syscalls::native_bounded_bytes_arguments",
                          "syscalls::other", "syscall_call", "csr_native_call",
                          "POOL_SYSCALL", "raw_ecall", '\"ecall\"'):
                with self.subTest(token=token):
                    poison.write_text(token + "\n")
                    self.assertNotEqual(check().returncode, 0)
            poison.unlink()
            adapter = runtime / "entry_adapter.rs"
            original = adapter.read_text()
            export = "pub(crate) use native_impl::native_return_bounded_bytes;"
            self.assertEqual(original.count(export), 1, "native glue export changed; update injection")
            adapter.write_text(original.replace(export, export + " raw_ecall"))
            result = check()
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("legacy Host/pool syscall API found", result.stderr)
            # Keep checking the exact legacy facade allowlist: an allowed export
            # must not hide a retired call appended to the same line.
            for export in (
                "pub use syscalls::native_bounded_bytes_arguments as bounded_bytes_arguments;",
                "pub(crate) use syscalls::native_return_bounded_bytes;",
            ):
                with self.subTest(export=export):
                    adapter.write_text(original + "\n" + export + "\n")
                    self.assertEqual(check().returncode, 0)
                    adapter.write_text(original + "\n" + export + " raw_ecall\n")
                    result = check()
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("legacy Host/pool syscall API found", result.stderr)
            adapter.write_text(original)
            self.assertEqual(check().returncode, 0)


class ReferenceMetadataTests(unittest.TestCase):
    def test_direct_metadata_override_prepares_nested_builds_and_rejects_bad_config(self):
        with tempfile.TemporaryDirectory(prefix="sdk-reference-meta-") as directory:
            root = Path(directory)
            seed(root)
            reference = root / "sdk-and-tools/reference-build"
            reference.mkdir(parents=True)
            shutil.copy2(ROOT / "sdk-and-tools/reference-build/makefile", reference)
            crates = root / "sdk-and-tools/crates"
            crates.mkdir()
            shutil.copy2(ROOT / "sdk-and-tools/crates/toolchain.mk", crates)
            tool = root / "metadata tool.py"
            tool.write_text('''import json, os, pathlib, sys
root = pathlib.Path(__file__).parent
prepared = {key: os.environ[key] for key in ('TXPLANE_PREPARED_ABI', 'TXPLANE_PREPARED_SDK')}
assert all(pathlib.Path(value).is_dir() for value in prepared.values())
with (root / 'calls.jsonl').open('a') as stream:
    stream.write(json.dumps({'args': sys.argv[1:], 'prepared': prepared}) + '\\n')
if '--check' not in sys.argv:
    out = root / 'sdk-and-tools/crates/txplane-runtime/out'
    (out / 'modules').mkdir(parents=True)
    (out / 'package.abi').write_text('abi fixture')
    (out / 'txplane-runtime_struct_layouts.yaml').write_text('layout fixture')
''')
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith('TXPLANE_')}
            environment['TXPLANE_CACHE_ROOT'] = str(root / 'cache')
            command = ['make', '-C', str(reference), 'meta',
                       'GEN_CONTRACT_META=' + shlex.join([sys.executable, str(tool)])]
            result = subprocess.run(command, env=environment, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = [json.loads(line) for line in (root / 'calls.jsonl').read_text().splitlines()]
            self.assertEqual(len(calls), 2)
            self.assertIn('--check', calls[0]['args'])
            self.assertIn('--dir', calls[1]['args'])
            self.assertEqual(calls[0]['prepared'], calls[1]['prepared'])
            self.assertEqual((crates / 'abi-deps/0x1/package.abi').read_text(), 'abi fixture')
            (root / 'txplane.toml').write_text('invalid config')
            result = subprocess.run(command, env=environment, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('CONFIG_ERROR', result.stderr)
            self.assertEqual(len((root / 'calls.jsonl').read_text().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
