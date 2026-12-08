"""Exercise reusable checkout boundaries with temporary Git repositories only.

No Cargo command, Guest build, or performance workload is executed.
"""
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import script_test_paths

from performance import perf_workspace as workspace


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="perf-workspace-test-")
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)
        self.main = self.temp / "main"
        self.main.mkdir()
        self.command("git", "init", "-q", "-b", "master", str(self.main))
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Workspace fixture")
        (self.main / ".gitignore").write_text(
            "target/\ntarget-gen-meta/\n__pycache__/\nsecret-ignore/\n"
            "/contract-examples/**/out/\n"
        )
        (self.main / "Cargo.lock").write_text("fixture lock\n")
        self.commits = [self.commit(letter) for letter in ("A", "B", "C")]
        self.cache = self.temp / "cache"
        self.tools = self.temp / "tools"
        self.tools.mkdir()
        self.config = dict(
            schema="txplane.fixed-performance-workspace.v1",
            main_root=str(self.main),
            history_root=str(self.main / "target/perf-workspace/history"),
            cache_root=str(self.cache),
            python=sys.executable,
            tools_directory=str(self.tools),
        )
        self.config_path = self.temp / "config.json"
        self.config_path.write_text(json.dumps(self.config))
        self.work = workspace.Workspace(self.config)

    def command(self, *argv):
        return subprocess.check_output(argv, stderr=subprocess.STDOUT)

    def git(self, *argv):
        return self.command("git", "-C", str(self.main), *argv).decode().strip()

    def commit(self, value):
        (self.main / "source.txt").write_text(value + "\n")
        self.git("add", ".gitignore", "Cargo.lock", "source.txt")
        self.git("commit", "-qm", "fixture " + value)
        return self.git("rev-parse", "HEAD")

    def prepare(self, commit):
        with workspace.lease([self.work.lock]) as descriptors:
            previous = self.work.source_lease
            self.work.source_lease = descriptors
            try:
                return self.work.prepare(commit)
            finally:
                self.work.source_lease = previous

    def history_head(self):
        return workspace.text_git(self.work.history, "rev-parse", "HEAD")

    def assert_main_unchanged(self):
        self.assertEqual(self.git("branch", "--show-current"), "master")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.commits[-1])
        self.assertEqual((self.main / "source.txt").read_text(), "C\n")

    def test_relative_configuration_keeps_existing_locations_and_lock(self):
        config = workspace.relative_config(self.config, self.main)
        self.assertEqual(config['main_root'], '.')
        self.assertTrue(all(not Path(config[key]).is_absolute() for key in workspace.CONFIG_PATHS))
        other = workspace.Workspace(config, root=self.main)
        self.assertEqual(other.saved_config, config)
        for key in workspace.CONFIG_PATHS:
            self.assertEqual(other.config[key], self.work.config[key])
        self.assertEqual(other.lock, self.work.lock)
        with workspace.lease([self.work.lock]), self.assertRaisesRegex(ValueError, 'owns'):
            with workspace.lease([other.lock]):
                self.fail('relative config bypassed the existing lock')

    def copy_cli(self):
        scripts = self.main/'scripts/performance'
        scripts.mkdir(parents=True)
        for name in ('perf_workspace.py', 'perf-workspace.py'):
            shutil.copy2(Path(workspace.__file__).with_name(name), scripts/name)
        elsewhere = self.temp/'unrelated cwd'
        elsewhere.mkdir()
        return scripts/'perf-workspace.py', elsewhere

    def test_init_defaults_and_relative_config_are_independent_of_cwd(self):
        script, elsewhere = self.copy_cli()
        python = self.main/'target/quick-perf-venv/bin/python'
        python.parent.mkdir(parents=True)
        python.symlink_to(sys.executable)
        result = subprocess.run([sys.executable, '-B', str(script), 'init'], cwd=elsewhere,
                                capture_output=True, text=True, check=True)
        config = json.loads(result.stdout)
        self.assertEqual(config['python'], 'target/quick-perf-venv/bin/python')
        self.assertEqual(config['cache_root'], '../.txplane-cache')
        self.assertEqual(config['tools_directory'], 'target/Txplane-perf-record/tools')
        path = self.main/'target/perf-workspace/config.json'
        self.assertEqual(workspace.read(path), config)
        status = subprocess.run([sys.executable, '-B', str(script), '--config',
                                 'target/perf-workspace/config.json', 'status'], cwd=elsewhere,
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(status.stdout)['config'], config)
        self.assertFalse((elsewhere/'target').exists())

    def test_explicit_relative_init_preserves_virtualenv_python(self):
        script, elsewhere = self.copy_cli()
        venv = self.temp/'shared venv'
        subprocess.run([sys.executable, '-m', 'venv', '--without-pip', str(venv)], check=True)
        subprocess.run([sys.executable, '-B', str(script), '--config', 'target/custom/config.json',
                        'init', '--python', '../shared venv/bin/python', '--cache-root', '../cache',
                        '--tools-directory', '../tools'], cwd=elsewhere, capture_output=True, check=True)
        config = workspace.read(self.main/'target/custom/config.json')
        self.assertEqual(config['python'], '../shared venv/bin/python')
        other = workspace.Workspace(config, root=self.main)
        prefix = subprocess.check_output([other.config['python'], '-c', 'import sys; print(sys.prefix)'],
                                         cwd=elsewhere, text=True).strip()
        self.assertEqual(prefix, str(venv))
        self.assertEqual(other.cache, self.cache)
        self.assertEqual(other.config['tools_directory'], str(self.tools))

    def test_relative_configuration_rejects_ambiguous_or_foreign_roots(self):
        config = workspace.relative_config(self.config, self.main)
        for changes in ({'path_base':'cwd'}, {'main_root':'../other'}, {'python':sys.executable},
                        {'cache_root':''}, {'schema':'unknown'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                workspace.Workspace(config | changes, root=self.main)

    def test_cli_rejects_legacy_configuration_for_another_repository(self):
        script = Path(workspace.__file__).with_name('perf-workspace.py')
        result = subprocess.run([sys.executable, '-B', str(script), '--config', str(self.config_path), 'status'],
                                cwd=self.temp, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('configuration belongs to another repository', result.stderr)
        self.assertFalse(self.work.history.exists())

    def test_relative_managed_path_does_not_hide_a_symlink_with_dotdot(self):
        link = self.main/'cache-link'
        link.symlink_to(self.temp, target_is_directory=True)
        config = workspace.relative_config(self.config, self.main)
        config['cache_root'] = 'cache-link/../cache'
        with self.assertRaisesRegex(ValueError, 'symlink'):
            workspace.Workspace(config, root=self.main)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            workspace.relative_config(self.config | {'cache_root':str(link/'../cache')}, self.main)

    def test_run_relative_directory_uses_repository_root(self):
        (self.tools/'seal_baseline.py').write_text('raise SystemExit(29)\n')
        relative = Path('target/relative-archive')
        original_run = subprocess.run
        commands = []
        def execute(argv, **kwargs):
            if any(str(arg).endswith('/scripts/quick-perf.py') for arg in argv):
                commands.append((argv, kwargs))
                return subprocess.CompletedProcess(argv,17)
            return original_run(argv, **kwargs)
        with patch.object(self.work, 'prepare', return_value=(self.main,self.commits[-1])), \
             patch.object(workspace.subprocess, 'run', side_effect=execute):
            with self.assertRaisesRegex(ValueError, 'quick-perf failed'):
                self.work.run(self.commits[-1], relative, 'before')
        archive = self.main/relative
        self.assertEqual(workspace.read(archive/'manifest.json')['status'], 'FAILED')
        self.assertEqual(commands[0][1]['cwd'], self.main)
        self.assertEqual(commands[0][0][-1], str(archive/('before-'+self.commits[-1][:12])))

    def test_relative_archive_parent_link_is_supported_but_history_is_protected(self):
        link = self.main/'target/Txplane-perf-record'
        link.parent.mkdir()
        archive = self.temp/'records'
        archive.mkdir()
        link.symlink_to(archive, target_is_directory=True)
        with patch.object(self.work, 'prepare', return_value=(self.main,self.commits[-1])):
            # The tool-install guard runs after path validation, before writes.
            with self.assertRaisesRegex(ValueError, 'install seal_baseline'):
                self.work.run(self.commits[-1], Path('target/Txplane-perf-record/new'), 'before')
            link.unlink()
            self.work.history.mkdir(parents=True)
            link.symlink_to(self.work.history, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'outside the reusable history'):
                self.work.run(self.commits[-1], Path('target/Txplane-perf-record/new'), 'before')
        self.assertFalse((archive/'new').exists())
        self.assertFalse((self.work.history/'new').exists())

    def test_seal_relative_directory_uses_repository_root(self):
        relative = Path('target/relative-archive')
        archive = self.main/relative
        commit = self.commits[-1]
        workspace.write(archive/'manifest.json', {'arms':{'before':dict(
            source_root=str(self.main),result_directory=str(archive/('before-'+commit[:12])),commit=commit)}})
        workspace.write(self.work.state_path(self.main), dict(phase='NEEDS_SEAL', archive=str(archive)))
        (self.tools/'seal_baseline.py').write_text(
            "import json,pathlib,sys\n"
            "args=sys.argv; archive=pathlib.Path(args[args.index('--archive')+1])\n"
            "commit=args[args.index('--commit')+1]\n"
            "dest=archive/('sealed-before-'+commit[:12])/'completion.json'\n"
            "dest.parent.mkdir();dest.write_text(json.dumps(dict(status='SEALED_BASELINE',commit=commit)))\n"
        )
        sealed = self.work.seal(relative)
        self.assertEqual(sealed, archive/('sealed-before-'+commit[:12])/'completion.json')
        self.assertEqual(workspace.read(self.work.state_path(self.main))['phase'], 'SEALED')

    def test_a_b_a_preserves_all_nested_caches_and_main(self):
        root, commit = self.prepare(self.commits[0])
        self.assertEqual(root, self.work.history)
        self.assertEqual(commit, self.commits[0])
        names = (
            "target/release/deps/host-cache",
            "sdk-and-tools/target/debug/deps/tool-cache",
            "kernel/target/riscv32im/release-lto/kernel-cache",
            "contract-examples/module/target-gen-meta/release/deps/meta-cache",
            "contract-examples/module/out/module.so",
        )
        sentinels = {}
        for name in names:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("preserve " + name).encode())
            sentinels[path] = (path.read_bytes(), path.stat().st_ino)
        for target in (self.commits[1], self.commits[0]):
            self.prepare(target)
            self.assertEqual(self.history_head(), target)
            self.assertEqual(workspace.text_git(root, "branch", "--show-current"), "")
            for path, expected in sentinels.items():
                self.assertEqual((path.read_bytes(), path.stat().st_ino), expected)
            self.assert_main_unchanged()

    def test_current_master_uses_main_without_creating_history(self):
        source, commit = self.prepare(self.commits[-1])
        self.assertEqual((source, commit), (self.main, self.commits[-1]))
        self.assertFalse(self.work.history.exists())
        self.assert_main_unchanged()

    def test_current_head_on_other_branch_is_rejected(self):
        self.git("checkout", "-qb", "development")
        with self.assertRaisesRegex(ValueError, "stay on master"):
            self.prepare(self.commits[-1])
        self.assertEqual(self.git("branch", "--show-current"), "development")

    def test_dirty_master_is_preserved(self):
        (self.main / "source.txt").write_text("user edit\n")
        with self.assertRaisesRegex(ValueError, "changes"):
            self.prepare(self.commits[-1])
        self.assertEqual((self.main / "source.txt").read_text(), "user edit\n")
        self.assertFalse(self.work.history.exists())

    def check_dirty_history(self, mode):
        self.prepare(self.commits[0])
        path = self.work.history / ("new-source.txt" if mode == "untracked" else "source.txt")
        path.write_text("keep this edit\n")
        if mode == "staged":
            self.command("git", "-C", str(self.work.history), "add", "source.txt")
        before = workspace.git(self.work.history, "status", "--porcelain=v1", "-z")
        with self.assertRaisesRegex(ValueError, "changes"):
            self.prepare(self.commits[1])
        self.assertEqual(path.read_text(), "keep this edit\n")
        self.assertEqual(workspace.git(self.work.history, "status", "--porcelain=v1", "-z"), before)
        self.assertEqual(self.history_head(), self.commits[0])
        self.assert_main_unchanged()

    def test_unstaged_history_is_preserved(self):
        self.check_dirty_history("unstaged")

    def test_staged_history_is_preserved(self):
        self.check_dirty_history("staged")

    def test_untracked_history_source_is_preserved(self):
        self.check_dirty_history("untracked")

    def test_unknown_ignored_input_cannot_hide_from_clean_status(self):
        self.prepare(self.commits[0])
        injected = self.work.history / "secret-ignore/.cargo/config.toml"
        injected.parent.mkdir(parents=True)
        injected.write_text("[build]\nrustflags=['--cfg=injected']\n")
        self.assertFalse(workspace.git(self.work.history, "status", "--porcelain=v1"))
        with self.assertRaisesRegex(ValueError, "unknown ignored input"):
            self.prepare(self.commits[1])
        self.assertTrue(injected.exists())
        self.assertEqual(self.history_head(), self.commits[0])

    def test_assume_unchanged_cannot_hide_modified_source(self):
        self.prepare(self.commits[0])
        self.command("git", "-C", str(self.work.history), "update-index", "--assume-unchanged", "source.txt")
        (self.work.history / "source.txt").write_text("hidden edit\n")
        self.assertFalse(workspace.git(self.work.history, "status", "--porcelain=v1"))
        with self.assertRaisesRegex(ValueError, "assume|skip|index.*flag"):
            self.prepare(self.commits[1])
        self.assertEqual((self.work.history / "source.txt").read_text(), "hidden edit\n")
        self.assertEqual(self.history_head(), self.commits[0])

    def test_skip_worktree_cannot_hide_modified_source(self):
        self.prepare(self.commits[0])
        self.command("git", "-C", str(self.work.history), "update-index", "--skip-worktree", "source.txt")
        (self.work.history / "source.txt").write_text("hidden sparse edit\n")
        self.assertFalse(workspace.git(self.work.history, "status", "--porcelain=v1"))
        with self.assertRaisesRegex(ValueError, "assume|skip|index.*flag"):
            self.prepare(self.commits[1])
        self.assertEqual((self.work.history / "source.txt").read_text(), "hidden sparse edit\n")
        self.assertEqual(self.history_head(), self.commits[0])

    def test_historical_tracked_pycache_is_source_and_can_be_checked_out(self):
        path = self.main / "helpers/__pycache__/historical.cpython-310.pyc"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"historical tracked fixture")
        self.git("add", "-f", str(path.relative_to(self.main)))
        self.git("commit", "-qm", "historical tracked pycache")
        historical = self.git("rev-parse", "HEAD")
        self.commit("after tracked pycache")
        self.prepare(historical)
        copied = self.work.history / path.relative_to(self.main)
        self.assertEqual(copied.read_bytes(), b"historical tracked fixture")
        self.assertEqual(self.history_head(), historical)

    def test_empty_gitlink_allowed_but_populated_directory_rejected(self):
        name = "vendor/uninitialized"
        self.git("update-index", "--add", "--cacheinfo", "160000," + self.commits[0] + "," + name)
        self.git("commit", "-qm", "uninitialized historical gitlink")
        historical = self.git("rev-parse", "HEAD")
        self.commit("after gitlink")
        self.prepare(historical)
        gitlink = self.work.history / name
        gitlink.mkdir(parents=True, exist_ok=True)
        self.assertEqual(workspace.clean(self.work.history, managed=True), historical)
        (gitlink / "unproven-source.rs").write_text("not captured by parent repository")
        with self.assertRaisesRegex(ValueError, "submodule|changes"):
            self.prepare(self.commits[0])
        self.assertEqual(self.history_head(), historical)

    def test_tracked_source_link_must_resolve_to_internal_regular_file(self):
        outside = self.temp / "external-source.rs"
        outside.write_text("external source")
        link = self.main / "source-link.rs"
        link.symlink_to(outside)
        self.git("add", "source-link.rs")
        self.git("commit", "-qm", "external source link fixture")
        historical = self.git("rev-parse", "HEAD")
        self.commit("after source link")
        with self.assertRaisesRegex(ValueError, "source link"):
            self.prepare(historical)
        self.assertEqual(outside.read_text(), "external source")

    def test_nested_output_directory_symlink_and_dangling_link_are_rejected(self):
        self.prepare(self.commits[0])
        outside = self.temp / "external-output"
        outside.mkdir()
        (outside / "keep").write_text("external")
        parent = self.work.history / "sdk-and-tools/target"
        parent.mkdir(parents=True)
        link = parent / "alias"
        for target in (outside, self.temp / "missing"):
            with self.subTest(target=target):
                link.symlink_to(target, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, "output.*link|symlink"):
                    self.prepare(self.commits[1])
                self.assertEqual(self.history_head(), self.commits[0])
                link.unlink()
        self.assertEqual((outside / "keep").read_text(), "external")

    def test_managed_root_and_cache_path_aliases_are_rejected(self):
        external = self.temp / "external"
        external.mkdir()
        alias = self.temp / "alias"
        alias.symlink_to(external, target_is_directory=True)
        for key in ("cache_root", "history_root"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "symlink"):
                workspace.Workspace(self.config | {key: str(alias)})

    def test_existing_unmanaged_directory_is_not_modified(self):
        self.work.history.mkdir(parents=True)
        sentinel = self.work.history / "user-file"
        sentinel.write_bytes(b"retain unmanaged directory")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            self.prepare(self.commits[0])
        self.assertEqual(sorted(p.name for p in self.work.history.iterdir()), ["user-file"])
        self.assertEqual(sentinel.read_bytes(), b"retain unmanaged directory")

    def forbidden_commit(self):
        path = self.main / "target/tracked-input.rs"
        path.parent.mkdir(exist_ok=True)
        path.write_text("tracked source must not become cache")
        self.git("add", "-f", "target/tracked-input.rs")
        self.git("commit", "-qm", "reserved path fixture")
        forbidden = self.git("rev-parse", "HEAD")
        self.commit("later main")
        return forbidden

    def test_first_checkout_rejects_tracked_cache_path_before_creation(self):
        forbidden = self.forbidden_commit()
        with self.assertRaisesRegex(ValueError, "reserved build-output"):
            self.prepare(forbidden)
        self.assertFalse(self.work.history.exists())

    def test_later_checkout_rejects_tracked_cache_path_before_switch(self):
        self.prepare(self.commits[0])
        forbidden = self.forbidden_commit()
        with self.assertRaisesRegex(ValueError, "reserved build-output"):
            self.prepare(forbidden)
        self.assertEqual(self.history_head(), self.commits[0])

    def test_shared_activity_and_legacy_locks_block_before_creation(self):
        for lock in (self.cache / "locks/activity.lock", self.main / "target/opt004-performance.lock"):
            with self.subTest(lock=lock), workspace.lease([lock]):
                with self.assertRaisesRegex(ValueError, "owns"):
                    self.prepare(self.commits[0])
                self.assertFalse(self.work.history.exists())

    def test_prepare_lock_blocks_switch_and_releases_other_locks(self):
        self.prepare(self.commits[0])
        lock = self.work.history / "target/quick-perf-prepare.lock"
        with workspace.lease([lock]):
            with self.assertRaisesRegex(ValueError, "owns"):
                self.prepare(self.commits[1])
            self.assertEqual(self.history_head(), self.commits[0])
        self.prepare(self.commits[1])
        self.assertEqual(self.history_head(), self.commits[1])

    def test_slot_lock_blocks_second_manager_process(self):
        script, _ = self.copy_cli()
        with workspace.lease([self.work.lock]):
            result = subprocess.run(
                [sys.executable, "-B", str(script), "--config", str(self.config_path),
                 "prepare", "--commit", self.commits[0]],
                text=True, capture_output=True, timeout=10,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("another benchmark/build owns", result.stderr)
        self.assertFalse(self.work.history.exists())

    def test_inherited_source_lease_survives_parent_close_until_child_exits(self):
        child = None
        child_code = (
            "import fcntl,os,sys\n"
            "fd=int(sys.argv[1]);actual=os.fstat(fd);expected=os.stat(sys.argv[2])\n"
            "assert (actual.st_dev,actual.st_ino)==(expected.st_dev,expected.st_ino)\n"
            "fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)\n"
            "print('inherited lock held',flush=True)\n"
            "sys.stdin.buffer.read(1)\n"
            "os.close(fd)\n"
        )
        probe_code = (
            "import fcntl,sys\n"
            "with open(sys.argv[1],'a') as stream:\n"
            " try: fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)\n"
            " except BlockingIOError: raise SystemExit(73)\n"
        )

        def probe():
            return subprocess.run(
                [sys.executable, "-B", "-c", probe_code, str(self.work.lock)],
                capture_output=True, timeout=5,
            ).returncode

        try:
            with workspace.lease([self.work.lock]) as descriptors:
                self.assertEqual(len(descriptors), 1)
                parent_fd = descriptors[0]
                child = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_code, str(parent_fd), str(self.work.lock)],
                    pass_fds=descriptors, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                self.assertTrue(select.select([child.stdout], [], [], 5)[0], "child did not acknowledge inherited lock")
                self.assertEqual(child.stdout.readline(), b"inherited lock held\n")
                self.assertEqual(probe(), 73)
            # Closing the parent's file object must not explicitly LOCK_UN the
            # shared open-file description while the child still owns it.
            with self.assertRaises(OSError):
                os.fstat(parent_fd)
            self.assertIsNone(child.poll())
            self.assertEqual(probe(), 73)
            stdout, stderr = child.communicate(input=b"finish", timeout=5)
            self.assertEqual(child.returncode, 0, (stdout, stderr))
            self.assertEqual(probe(), 0)
        finally:
            if child is not None:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)

    def test_unsealed_running_or_failed_measurement_blocks_switch(self):
        self.prepare(self.commits[0])
        for phase in ("MEASURING", "NEEDS_SEAL", "FAILED"):
            with self.subTest(phase=phase):
                workspace.write(self.work.state_path(self.work.history),
                                dict(phase=phase, archive="fixture evidence", commit=self.commits[0]))
                with self.assertRaisesRegex(ValueError, "sealed/reviewed"):
                    self.prepare(self.commits[1])
                self.assertEqual(self.history_head(), self.commits[0])

    def sealed_state(self):
        self.prepare(self.commits[0])
        completion = self.temp / "completion.json"
        completion.write_text('{"fixture": true}\n')
        marker = self.temp / "verified.json"
        (self.tools / "seal_baseline.py").write_text(
            "import json,pathlib,sys\n"
            "assert sys.argv[1] == '--verify'\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]))\n"
        )
        workspace.write(self.work.state_path(self.work.history), dict(
            phase="SEALED", archive="fixture archive", commit=self.commits[0],
            sealed_baseline=str(completion),
            completion_sha256=hashlib.sha256(completion.read_bytes()).hexdigest(),
        ))
        return completion, marker

    def test_sealed_completion_is_verified_before_switch(self):
        completion, marker = self.sealed_state()
        self.prepare(self.commits[1])
        self.assertEqual(json.loads(marker.read_text()), ["--verify", str(completion)])
        self.assertEqual(self.history_head(), self.commits[1])

    def test_changed_sealed_completion_blocks_switch(self):
        completion, marker = self.sealed_state()
        completion.write_text("tampered")
        with self.assertRaisesRegex(ValueError, "completion changed"):
            self.prepare(self.commits[1])
        self.assertFalse(marker.exists())
        self.assertEqual(self.history_head(), self.commits[0])

    def test_sealer_verification_failure_blocks_switch(self):
        _, marker = self.sealed_state()
        (self.tools / "seal_baseline.py").write_text("raise SystemExit(29)\n")
        with self.assertRaises(subprocess.CalledProcessError):
            self.prepare(self.commits[1])
        self.assertFalse(marker.exists())
        self.assertEqual(self.history_head(), self.commits[0])

    def test_failed_child_is_retained_and_cannot_be_remeasured_silently(self):
        (self.tools / "seal_baseline.py").write_text("raise SystemExit('must not seal a failed child')\n")
        original_run = subprocess.run
        child_commands = []

        def run(argv, **kwargs):
            if any(str(arg).endswith("/scripts/quick-perf.py") for arg in argv):
                child_commands.append(argv)
                self.assertEqual(kwargs.get("pass_fds"), self.work.source_lease)
                self.assertEqual(len(kwargs["pass_fds"]), 1)
                return subprocess.CompletedProcess(argv, 17)
            return original_run(argv, **kwargs)

        archive = self.temp / "failed-measurement"
        with patch.object(workspace.subprocess, "run", side_effect=run):
            with workspace.lease([self.work.lock]) as descriptors, self.assertRaisesRegex(ValueError, "quick-perf failed"):
                self.work.source_lease = descriptors
                self.work.run(self.commits[0], archive, "before")
        self.work.source_lease = ()
        self.assertEqual(len(child_commands), 1)
        self.assertEqual(workspace.read(archive / "manifest.json")["status"], "FAILED")
        self.assertEqual(workspace.read(self.work.state_path(self.work.history))["phase"], "FAILED")
        with self.assertRaisesRegex(ValueError, "sealed/reviewed"):
            self.prepare(self.commits[1])
        self.assertEqual(self.history_head(), self.commits[0])


if __name__ == "__main__":
    unittest.main()
