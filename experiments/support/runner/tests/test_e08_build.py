"""Synthetic storage checks; no fake build or VM sample is admitted as evidence."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e01_build as build
from e08_adapter import artifacts_for


class E08BuildTests(unittest.TestCase):
    def test_pgo_configuration_uses_training_root_only_for_host_commands(self):
        root, frozen = Path('/synthetic/current'), Path('/synthetic/training')
        original = dict(vm_pgo=dict(identity=dict(source=str(frozen))))
        revised = original | dict(e09_pgo_configuration='frozen-host-source-v1')
        self.assertEqual(build.configuration_root(root, revised, frozen), frozen)
        self.assertEqual(build.configuration_root(root, revised, root/'kernel'), root)
        self.assertEqual(build.configuration_root(root, {}, frozen), root)
        self.assertEqual(build.compiler_options(revised), original)
        self.assertNotEqual(build.cache_key(build.RECIPE, {}, {}, revised),
                            build.cache_key(build.RECIPE, {}, {}, original))

    def test_backend_comparison_shares_guest_but_preserves_host_cache(self):
        root = Path('/synthetic')
        tools = dict(rustc='pinned')
        soft = dict(e08=True, memory_backend='software-mmu', kernel_features='security-evidence')
        old_host = soft | dict(memory_backend='host-mmu')
        host = old_host | dict(e08_shared_kernel=dict(revision=1, recipe_sha256='a' * 64))
        self.assertEqual(build.kernel_compiler(root, tools, soft), build.kernel_compiler(root, tools, host))
        self.assertEqual(build.compiler_options(host), old_host)
        self.assertNotEqual(build.cache_key(build.RECIPE, {}, tools, host),
                            build.cache_key(build.RECIPE, {}, tools, old_host))
        self.assertNotEqual(build.kernel_compiler(root, tools, soft),
                            build.kernel_compiler(root, tools, host | dict(kernel_features='other')))
        # Non-E08 builders retain their original target selection.
        ordinary = old_host | dict(e08=False)
        self.assertEqual(build.kernel_compiler(root, tools, ordinary), root /
            'experiments/results/compiler-cache' / build.RECIPE /
            build.cache_key(build.RECIPE, {}, tools, ordinary) / 'kernel')

    def fixture(self, directory):
        directory.mkdir(parents=True)
        options = dict(experiment="e01-functional", workload="w-smoke-v1", members=["e01_root", "e01_worker"],
                       e08=True, suite=7, profile="release", guest_flags="--offline --locked", kernel_features="security-evidence")
        files = {"experiments/workloads/w-smoke-v1/guest.rs": "a" * 64, "experiments/e08-consistency/README.md": "b" * 64}
        tools = dict(toolchains={"host": {"rustc": "pinned"}}, linker={})
        products = {}
        for name in build.required_products(options):
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"synthetic test bytes")
            if name in build.required_executables(options):
                path.chmod(0o755)
            products[name] = build.sha(path)
        (directory / "build-00.log").write_text("synthetic storage fixture\n")
        checksums = products | {"build-00.log": build.sha(directory / "build-00.log")}
        inputs = build.compilation_inputs(files, options)
        layout = {name:dict(mode="100644", target=None) for name in inputs}
        record = dict(recipe=build.RECIPE, key=build.cache_key(build.RECIPE, inputs, tools, options, layout),
                      inputs=inputs, source_layout=layout, tools=tools, options=options, products=products, files=checksums,
                      commands=[dict(argv=["fixture"], exit_code=0, outcome="finished", log="build-00.log")])
        (directory / "manifest.json").write_text(json.dumps(record))
        return record, files, tools

    def test_cache_rejects_corrupt_artifact_and_interrupted_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record, _, _ = self.fixture(root / "cache")
            build.check_cache(root / "cache")
            (root / "cache/kernel.elf").write_bytes(b"corruption")
            with self.assertRaisesRegex(ValueError, "corrupted"):
                build.check_cache(root / "cache")
            (root / "cache/kernel.elf").write_bytes(b"synthetic test bytes")
            (root / "cache/txplane-e08").chmod(0o644)
            with self.assertRaisesRegex(ValueError, "not executable"):
                build.check_cache(root / "cache")
            (root / "cache/txplane-e08").chmod(0o755)
            record["commands"][0]["outcome"] = "interrupted"
            (root / "cache/manifest.json").write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                build.check_cache(root / "cache")

    def test_batch_relocates_without_previous_batch_or_artifact_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / "cache"
            origin, files, tools = self.fixture(cache)
            artifacts = root / "profile/batches/current/artifacts"
            artifacts.mkdir(parents=True)
            for name in origin["files"]:
                target = artifacts / (name if name in origin["products"] else "origin-logs/" + name)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cache / name, target)
            shutil.copyfile(cache / "manifest.json", artifacts / "build-origin.json")
            (artifacts / "source.patch").write_bytes(b"")
            (artifacts / "source.json").write_text(json.dumps(dict(schema="txplane.source-provenance.v1", files=files,
                layout={name:dict(mode="100644", target=None) for name in files},
                base_commit="0" * 40, dirty=False, patch_sha256=build.sha(artifacts / "source.patch"))))
            (artifacts / "toolchains.json").write_text(json.dumps(tools))
            manifest = dict(schema_version=2, suite_id=7, fallback=0, source_mode="live-read-only", source_commit="0" * 40,
                            source_files=files, recipe=build.RECIPE, cache_key=origin["key"], options=origin["options"],
                            commands=origin["commands"], artifacts={p.relative_to(artifacts).as_posix(): build.sha(p)
                            for p in artifacts.rglob("*") if p.is_file()})
            (artifacts / "manifest.json").write_text(json.dumps(manifest))
            binding = dict(artifacts="../batches/current/artifacts", artifact_manifest_sha256=build.sha(artifacts / "manifest.json"))
            shutil.copytree(root / "profile", root / "relocated")
            shutil.rmtree(cache)
            shutil.rmtree(root / "profile")
            run = root / "relocated/run"
            run.mkdir()
            location, checked = artifacts_for(run, binding)
            self.assertEqual(checked, manifest)
            self.assertEqual(location, root / "relocated/batches/current/artifacts")
            (location / "txplane-e01").chmod(0o644)
            with self.assertRaisesRegex(ValueError, "not executable"):
                artifacts_for(run, binding)

    def test_source_and_options_invalidate_cache_but_docs_do_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            origin, files, tools = self.fixture(Path(temporary) / "cache")
            options = origin["options"]
            key = lambda source, config: build.cache_key(build.RECIPE, build.compilation_inputs(source, config), tools, config)
            self.assertEqual(key(files, options), key(files | {"experiments/e08-consistency/README.md": "c" * 64}, options))
            self.assertNotEqual(key(files, options), key(files | {"experiments/workloads/w-smoke-v1/guest.rs": "c" * 64}, options))
            self.assertNotEqual(key(files, options), key(files, options | {"e08": False}))


if __name__ == "__main__":
    unittest.main()
