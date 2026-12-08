"""Real worker orchestration around synthetic native boundaries, not paper data."""
from contextlib import ExitStack,contextmanager
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import e05_comp
import e07_g4_build as g4
import intra_execution as intra
from component_reuse import sha,write

@contextmanager
def lease(**kwargs):yield ()


class ComponentTests(unittest.TestCase):
    def workers(self,stack):
        cpus=intra.physical_cpus()[:2]
        if len(cpus)<2:self.skipTest('two physical cores required')
        stack.enter_context(patch.object(intra,'exclusive',lease))
        stack.enter_context(patch.object(intra,'lease_environment',return_value={}))
        stack.enter_context(patch.object(intra,'allocations',side_effect=lambda phase,n:[[c] for c in cpus[:n]]))
        return cpus

    def test_comp_shards_keep_every_complete_history_and_detached_build(self):
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);build=root/'build';build.mkdir();out=root/'run'
            cpus=self.workers(stack)
            for name in ['producer','kernel.elf','nm',*[n+'.bpa' for n in (*e05_comp.BINDINGS,'reverse-order','invalid-return')]]:
                (build/name).write_text(name)
            write(build/'artifacts.json',{p.name:sha(p) for p in build.iterdir()})
            stack.enter_context(patch.object(e05_comp,'check_build',return_value=dict(tools={'linker':{'e05-llvm-nm':dict(path=str(build/'nm'),sha256=sha(build/'nm'))}})))
            def native(argv,cwd,folder,env,timeout):
                request=json.loads(Path(env['TXPLANE_E05_COMP_REQUEST']).read_text())
                for sample in request['samples']:
                    write(Path(env['TXPLANE_E05_COMP_OUTPUT'])/(sample['id']+'.json'),dict(sample=sample,cpus=list(os.sched_getaffinity(0))))
            stack.enter_context(patch.object(e05_comp,'command',native))
            stack.enter_context(patch.object(e05_comp,'verify',return_value={'status':'PASS'}))
            result=e05_comp.run(root,out,'paper',(0,1,2),build_directory=build)
            request=json.loads((out/'request.json').read_text())
            rows=[json.loads(p.read_text()) for p in (out/'raw').glob('*.json')]
            self.assertEqual(len(rows),len(request['samples']))
            self.assertEqual({r['sample']['id'] for r in rows},{r['id'] for r in request['samples']})
            self.assertTrue(all(r['cpus'] in [[c] for c in cpus] for r in rows))
            shards=json.loads((out/'shards.json').read_text())['shards']
            self.assertGreater(len(shards),3)
            self.assertEqual((out/'build/kernel.elf').read_bytes(),(build/'kernel.elf').read_bytes())
            self.assertEqual(sum(len(s['files']) for s in shards),len(rows))
            self.assertEqual(result['status'],'PASS')

    def test_g4_components_own_targets_logs_and_parent_aggregation(self):
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp);out=root/'output';self.workers(stack)
            stack.enter_context(patch.object(g4,'ROOT',root))
            stack.enter_context(patch('build_storage.source_identity',return_value={}))
            stack.enter_context(patch('build_storage.record_source',return_value={}))
            stack.enter_context(patch('e05_build.reject_build_overrides'))
            config=dict(projections=dict(kernel={'kernel.function_location':'kernel-builtin'},abi={'protocol.objects.grant_history_rows':256}))
            stack.enter_context(patch('configured_build.options',side_effect=lambda root,value:dict(value,configuration=config)))
            stack.enter_context(patch('e07_g4_model.resource_preflight',return_value={}))
            stack.enter_context(patch('e07_g4_model.coin_preflight',return_value={}))
            stack.enter_context(patch('e07_g3_build_profile.llvm_tool',return_value='fixture-nm'))
            stack.enter_context(patch('e07_g3_trace_build.audit_kernel_probes'))
            def directory(name):
                path=out/name;path.mkdir(parents=True);return path
            stack.enter_context(patch.object(g4,'materialize',side_effect=lambda out:(directory('synthetic'),directory('cross'))))
            stack.enter_context(patch.object(g4,'local_coin_workspace',side_effect=lambda out:directory('local')))
            stack.enter_context(patch.object(g4,'module_workspace',side_effect=lambda out,name,probe:directory(name)))
            def acquire(root,kind,manifests,options,outputs,produce,**kwargs):produce()
            stack.enter_context(patch('component_reuse.acquire',acquire))
            def native(argv,cwd,folder,env=None,timeout=1800):
                args=list(map(str,argv));start=time.time_ns();time.sleep(.005)
                if 'check-build-toolchains.py' in ' '.join(args):
                    write(Path(args[-1]),dict(toolchains=dict(metadata=dict(rustc={'path':'rustc'},cargo={'path':'cargo'}))))
                if 'make'==args[0]:
                    target=Path(next(v.split('=',1)[1] for v in args if v.startswith('KERNEL_ELF=')))
                    target.write_text('ELF');Path(str(target)+'.symbols.elf').write_text('symbols')
                if '--bin' in args:
                    target=Path(args[args.index('--target-dir')+1])/'release'/args[args.index('--bin')+1]
                    target.parent.mkdir(parents=True,exist_ok=True);target.write_text('driver')
                if '--example' in args:Path(args[-1]).write_text('module')
                log=folder/f'command-{len(list(folder.glob("command-*.log"))):03}.log';log.write_text('fixture log')
                path=folder/'commands.json';rows=json.loads(path.read_text()) if path.exists() else []
                rows.append(dict(argv=args,log=log.name,exit_code=0,outcome='finished',started_ns=start,finished_ns=time.time_ns(),cpus=list(os.sched_getaffinity(0))))
                write(path,rows);return log
            stack.enter_context(patch.object(e05_comp,'command',native))
            def guest(cmd,cache,out,workspace,modules,target,logs=None):
                cmd(['fixture-pack',str(cache)],workspace)
                (out/target).write_text('guest');write(out/(target+'-compiler.json'),{})
            stack.enter_context(patch.object(g4,'pack_guest',guest))
            def fixture(root,out,kernel,**kwargs):
                out.mkdir()
                for name in ('guest.bpa','effect_guard.txar','call_guard.txar','manifest.json'):(out/name).write_text(name)
            stack.enter_context(patch('e07_g7_semantics.prepare_fixture',fixture))
            g4.prepare(out)
            commands=json.loads((out/'commands.json').read_text())
            self.assertTrue(all((out/r['log']).is_file() for r in commands))
            targets=[r['argv'][r['argv'].index('--target-dir')+1] for r in commands if '--target-dir' in r['argv']]
            self.assertEqual(len(targets),len(set(targets)))
            rows=[r for r in commands if r['log'].startswith('jobs/')]
            self.assertTrue(any(a['started_ns']<b['started_ns']<a['finished_ns'] for a in rows for b in rows if a['cpus']!=b['cpus']))
            self.assertEqual(len(list((out/'jobs').iterdir())),14)
            self.assertTrue(all(sha(out/n)==h for n,h in json.loads((out/'resolved.json').read_text())['files'].items()))
