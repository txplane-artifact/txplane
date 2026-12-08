#!/usr/bin/env python3
"""Scheduling/identity probes only; synthetic jobs are not product acceptance."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from acceptance_test_env import job_environment

ROOT = Path(__file__).resolve().parents[2]


class PipelineTests(unittest.TestCase):
    def setUp(self):
        inherited = patch.dict(os.environ, job_environment(), clear=True)
        inherited.start()
        self.addCleanup(inherited.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name)

    def shell(self, command, **env):
        return subprocess.run(['bash', '-u', '-c', command], cwd=ROOT, text=True,
            capture_output=True, timeout=15, env=os.environ | {'OUT': str(self.out), 'ROOT': str(ROOT)} | env)

    def test_build_queue_fills_slot_before_slow_task_finishes(self):
        result = self.shell('''
source "$ROOT/vm/scripts/build-toolchain-preflight.sh"
slow() { echo "$TMPDIR" >"$OUT/slow.tmp-path"; sleep .4; touch "$OUT/slow-finished"; }
fast() { echo "$TMPDIR" >"$OUT/fast.tmp-path"; sleep .05; }
third() { echo "$TMPDIR" >"$OUT/third.tmp-path"; [[ ! -f "$OUT/slow-finished" ]]; }
TXPLANE_ACCEPTANCE_BUILD_JOBS=2 acceptance_build_batch "$OUT/jobs" slow fast third
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.out/'jobs/third.status').read_text().strip(), '0')
        self.assertEqual(len({p.read_text() for p in self.out.glob('*.tmp-path')}),3)

    def test_inherited_snapshot_keeps_identity_and_rejects_dirty_or_mismatched_source(self):
        source = self.out/'source';source.mkdir()
        subprocess.run(['git','init','-q',str(source)],check=True)
        helper = Path('experiments/support/runner/workspace_paths.py')
        (source / helper).parent.mkdir(parents=True)
        (source / helper).write_bytes((ROOT / helper).read_bytes())
        (source/'input').write_text('original')
        subprocess.run(['git','-C',str(source),'add','.'],check=True)
        subprocess.run(['git','-C',str(source),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                        'commit','-qm','fixture'],check=True)
        commit = subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
        report = self.out/'parent.json';report.write_text(json.dumps({'snapshot_commit':commit}))
        env = dict(TXPLANE_STRICT_SOURCE='0',TXPLANE_RUN_SOURCE_ROOT=str(source),TXPLANE_RUN_SOURCE_COMMIT=commit,
                   TXPLANE_RUN_SOURCE_REPORT=str(report))
        command = 'source "$ROOT/vm/scripts/e2e-txplane-t10.sh"; REPO_ROOT="$TXPLANE_RUN_SOURCE_ROOT"; TARGET_DIR="$OUT"; prepare_development_source'
        result = self.shell(command,**env)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertTrue(json.loads((self.out/'development-source.json').read_text())['reused_by_child'])
        self.assertNotEqual(self.shell(command,**(env|{'TXPLANE_RUN_SOURCE_COMMIT':'wrong'})).returncode,0)
        (source/'input').write_text('changed')
        self.assertNotEqual(self.shell(command,**env).returncode,0)

    def test_component_lanes_retain_all_checks_and_parent_sees_failure(self):
        result = self.shell('''
source "$ROOT/vm/scripts/e2e-txplane-stable-v1.sh"
source "$ROOT/vm/scripts/build-toolchain-preflight.sh"
SOURCE_ROOT="$ROOT" RUN_DIR="$OUT" MODE=run MEMORY_BACKEND=host-mmu
TXPLANE_T6_T8_RESULTS="$OUT/t6" TXPLANE_T6_T8_RUN_ID=fixture TXPLANE_FOUNDATION_RESULTS="$OUT/foundation"
component_command() {
  local label="$2"; shift 2
  printf '%s\\n' "$*" >"$OUT/$label.argv"
  sleep .02
  local rc=0; [[ "$label" != sdk-runtime ]] || rc=7
  printf '%s\\n' "$rc" >"$OUT/component-$label.status"
  echo 0 >"$OUT/component-$label.seconds"
  return "$rc"
}
run_components
''')
        self.assertEqual(result.returncode,1,result.stdout+result.stderr)
        self.assertIn('status=FAIL checks_pass=13 failed=1',result.stdout)
        self.assertEqual(len(list(self.out.glob('*.argv'))),14)
        self.assertIn('--test-threads=1',(self.out/'kernel-unit.argv').read_text())
        source=(ROOT/'vm/scripts/e2e-txplane-stable-v1.sh').read_text()
        self.assertIn('--lib "${chain_runtime_test_args[@]}"',source)
        self.assertIn('--test serial_callbacks --test functional_acceptance --no-run',source)
        self.assertIn('software-mmu-only',(self.out/'vm-contracts.argv').read_text())

    def test_counts_only_producers_do_not_write_shared_assembly(self):
        script=ROOT/'contract-examples/txplane_t10_acceptance/build-observe.py'
        for count in (0,1):
            with patch.object(sys,'argv',[str(script),'--output',str(self.out/'observe'),'--counts',str(count),'--counts-only']), \
                 patch('subprocess.run',return_value=subprocess.CompletedProcess([],0)) as run:
                with self.assertRaises(SystemExit) as exited:runpy.run_path(str(script),run_name='__main__')
                self.assertEqual(exited.exception.code,0)
                self.assertEqual(len(run.call_args_list),3)
        self.assertFalse((self.out/'observe/observe-layout.inc').exists())
        self.assertTrue((self.out/'observe/observe-0/modules/cache_probe/Cargo.toml').is_file())
        self.assertTrue((self.out/'observe/observe-1/modules/cache_probe/Cargo.toml').is_file())

    def test_t9_member_failure_joins_all_members(self):
        project=self.out/'project';fake=self.out/'bin';fake.mkdir()
        members=['modules/'+name for name in ('a','b','c','d','e')]
        for member in members:(project/member).mkdir(parents=True)
        make=fake/'make'
        make.write_text('#!/usr/bin/env python3\nimport sys,time\nfrom pathlib import Path\n'
                        'p=Path(sys.argv[2]); time.sleep(.03); (p/"executed").touch(); sys.exit(7 if p.name=="b" else 0)\n')
        make.chmod(0o755)
        result=subprocess.run(['bash',str(ROOT/'vm/scripts/build-t9-modules.sh'),str(project),*members],
            env=os.environ|{'PATH':str(fake)+os.pathsep+os.environ['PATH'],'TXPLANE_BUILD_JOBS':'2',
                            'TXPLANE_T9_BUILD_LOGS':str(self.out/'logs')},capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,1,result.stdout+result.stderr)
        self.assertTrue(all((project/m/'executed').exists() for m in members))
        rows=next((self.out/'logs').glob('*/status.tsv')).read_text().splitlines()
        self.assertEqual(len(rows),5)
        self.assertIn('modules/b\t7',rows)


if __name__=='__main__':unittest.main()
