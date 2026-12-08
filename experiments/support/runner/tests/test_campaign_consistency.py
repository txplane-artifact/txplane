"""One resource policy and exact plan-derived views; no paper workload execution."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import campaign_policy as policy
import campaign_recommend as recommend
import campaign_resource_identity as identity
import campaign_schedule as schedule
import campaign_views as views
from component_reuse import sha, write


class ConsistencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.base=Path(cls.tmp.name)
        cls.host=policy.host_topology(sorted(os.sched_getaffinity(0)))
        cls.value=recommend.recommend(cls.base/'resources')
        cls.resource=cls.base/'resources/resource-proposal.json'
        cls.e04=recommend.recommend(cls.base/'e04',scope='e04-only')
        cls.e04_resource=cls.base/'e04/resource-proposal.json'

    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def command_plan(self):
        # These inert commands are inspection fixtures only, never published as
        # executable paper commands or used to collect qualification evidence.
        return dict(schema='txplane.branch-campaign.v1',profile='paper',environment={},
            jobs=[dict(id=n,argv=['true'],timeout_seconds=60) for n in
                  ('e01-build','e01-functional','e01-verify','e10-exclusive')])

    def test_current_resource_markdown_identifies_its_exact_json(self):
        identity.validate(self.value,self.host)
        text=(self.resource.parent/'resource-recommendations.md').read_text()
        self.assertIn(sha(self.resource),text)
        self.assertIn('inner-first',text)

    def test_resource_proposal_and_schedule_skip_disk_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            commands = self.command_plan()
            commands['storage_roots'] = [tmp]
            write(root / 'commands.json', commands)
            output = root / 'inspection'
            with patch.dict(os.environ, TXPLANE_STORAGE_SELECTION='legacy', TXPLANE_CACHE_ROOT=tmp), \
                    patch('os.statvfs', side_effect=AssertionError('unexpected disk capacity probe')):
                proposal = recommend.recommend(root / 'resources')
                schedule.inspect_plan(root / 'commands.json', output,
                                      proposal_path=root / 'resources/resource-proposal.json')
            state = json.loads((output / 'schedule-state.json').read_text())
            event = json.loads((output / 'schedule-events.jsonl').read_text().splitlines()[-1])
            for record in (proposal, state, event):
                self.assertIn('available_memory_bytes', record['host'])
                self.assertNotIn('disks', record['host'])
                self.assertNotIn('next_task_storage', record['host'])
            self.assertNotIn('storage path', (output / 'schedule.md').read_text())

    def test_e04_catalog_covers_reuse_and_complete_native_lifecycle(self):
        rows={j['id']:j for j in self.e04['jobs']}
        self.assertEqual({j['experiment'] for j in rows.values()},{'E04'})
        self.assertNotIn('E04',{j['experiment'] for j in self.value['jobs']})
        self.assertEqual({j['experiment'] for j in self.value['jobs']+self.e04['jobs']},
                         {f'E{i:02}' for i in range(1,11)})
        e04={n:j for n,j in rows.items() if j['experiment']=='E04'}
        self.assertEqual(set(e04),{'e04-reuse','e04-prepare','e04-strict','e04-run','e04-verify'})
        self.assertEqual(e04['e04-reuse']['depends_on'],[])
        self.assertEqual(e04['e04-run']['depends_on'],['e04-prepare','e04-strict'])
        for row in e04.values():
            self.assertLessEqual(row['intra']['workers'],4)
            self.assertEqual(row['intra']['timing_policy'],'serial')
        # run still builds FAMILY/mutants: up to four independent compiler
        # pools, but normal/science remain at their native four-worker limit.
        from campaign_intra import contract
        run=e04['e04-run'];frozen=contract(run,self.host)
        self.assertEqual(run['phase'],'functional')
        self.assertEqual(run['build_jobs'],min(4,len(run['cpus'])))
        self.assertLessEqual(len(frozen['build_pools']),4)
        self.assertTrue(all(len(pool)<=4 for pool in frozen['build_pools']))
        self.assertEqual(frozen['functional_pools'],[[c] for c in run['cpus'][:4]])

    def test_e04_reuse_can_bind_without_any_execution_or_regression_node(self):
        plan=self.command_plan()
        plan['jobs']=[dict(id=n,argv=['true'],timeout_seconds=60)
                      for n in ('e04-reuse',)]
        resolved=recommend.bind(plan,self.e04_resource,self.host)
        self.assertEqual({j['id'] for j in resolved['jobs']},{'e04-reuse'})
        self.assertEqual(resolved['jobs'][0]['depends_on'],[])
        identity.check_plan(resolved,self.host)

    def test_e04_frozen_views_match_cpu_budget_and_missing_prerequisites_fail(self):
        plan=self.command_plan()
        names=('e04-prepare','e04-strict','e04-run','e04-verify')
        plan['jobs']=[dict(id=n,argv=['true'],timeout_seconds=60) for n in names]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);write(root/'commands.json',plan)
            # Inspection must never execute E04 or strict regressions.
            with patch('subprocess.Popen',side_effect=AssertionError('inspection launched a workload')):
                frozen=schedule.inspect_plan(root/'commands.json',root/'resolved',proposal_path=self.e04_resource)
            projection=json.loads((root/'resolved/bindings.json').read_text())
            self.assertEqual(projection['scope'],'e04-only')
            self.assertIn('e04-only',(root/'resolved/schedule.md').read_text())
            self.assertIn('e04-only',(root/'resolved/cpu-bindings.svg').read_text())
            self.assertEqual({j['id']:j['cpus'] for j in projection['jobs']},
                             {j['id']:j['cpus'] for j in frozen['jobs']})
            self.assertEqual(frozen['jobs'][-1]['depends_on'],['e04-run'])
            views.verify(root/'resolved/schedule-plan.json',required=True)
        plan['jobs']=[j for j in plan['jobs'] if j['id']!='e04-strict']
        with self.assertRaisesRegex(ValueError,'prerequisites'):
            recommend.bind(plan,self.e04_resource,self.host)

    def test_e04_scope_cannot_mix_with_or_reuse_main_resources(self):
        with self.assertRaisesRegex(ValueError,'scope'):
            identity.validate(self.e04,self.host,scope='main')
        plan=self.command_plan()
        plan['jobs'].append(dict(id='e04-reuse',argv=['true'],timeout_seconds=60))
        for resource in (self.resource,self.e04_resource):
            with self.assertRaisesRegex(ValueError,'absent'):
                recommend.bind(plan,resource,self.host)
        explicit=dict(profile='paper',jobs=[dict(experiment=e,argv=['true']) for e in ('E01','E04')])
        with self.assertRaisesRegex(ValueError,'separate campaign'):
            policy.resolve(explicit,set(self.host),{})

    def test_old_or_mixed_resources_cannot_silently_replace_current_policy(self):
        old=copy.deepcopy(self.value);old.pop('policy_revision')
        with self.assertRaisesRegex(ValueError,'historical'):identity.validate(old,self.host)
        old=copy.deepcopy(self.value);old['policy_revision']='txplane.campaign-resources.v2'
        with self.assertRaisesRegex(ValueError,'historical'):identity.validate(old,self.host)
        mixed=copy.deepcopy(self.value);mixed['strategy']='mixed'
        with self.assertRaisesRegex(ValueError,'strategy'):identity.validate(mixed,self.host)
        changed=copy.deepcopy(self.value);changed['jobs'][0]['cpus']=changed['jobs'][0]['cpus'][:4]
        with self.assertRaisesRegex(ValueError,'catalog'):identity.validate(changed,self.host)

    def test_archive_marker_prevents_reusing_even_a_same_revision_resource(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);write(root/'resource-proposal.json',self.value);write(root/'HISTORY.json',{})
            with self.assertRaisesRegex(ValueError,'historical bundle'):
                recommend.recommend(root/'new',reuse=root/'resource-proposal.json')

    def test_mixed_table_is_rejected_and_views_contain_only_selected_plan_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);write(root/'resource-proposal.json',self.value)
            for name in ('resource-recommendations.md','resource-bundle.json'):
                (root/name).write_bytes((self.resource.parent/name).read_bytes())
            (root/'resource-recommendations.md').write_text('CPU 999; deliberately wrong fixture')
            write(root/'commands.json',self.command_plan())
            with self.assertRaisesRegex(ValueError,'bundle mismatch'):
                schedule.inspect_plan(root/'commands.json',root/'must-not-resolve',proposal_path=root/'resource-proposal.json')
            self.assertFalse((root/'must-not-resolve').exists())
            (root/'resource-recommendations.md').write_bytes((self.resource.parent/'resource-recommendations.md').read_bytes())
            plan=schedule.inspect_plan(root/'commands.json',root/'resolved',proposal_path=root/'resource-proposal.json')
            projection=json.loads((root/'resolved/bindings.json').read_text())
            self.assertEqual([j['id'] for j in projection['jobs']],[j['id'] for j in plan['jobs']])
            self.assertEqual(len(projection['jobs']),4)
            self.assertEqual(projection['jobs'][0]['cpus'],self.value['jobs'][0]['cpus'])
            self.assertEqual(projection['authority']['sha256'],sha(root/'resolved/schedule-plan.json'))
            e10 = plan['jobs'][-1]
            self.assertEqual(e10['depends_on'],[])
            self.assertEqual(set(e10['wait_for']),{j['id'] for j in plan['jobs'][:-1]})
            with patch('campaign_intra.contract',side_effect=AssertionError('view must not allocate')):
                views.write_views(root/'resolved',plan)
                views.verify(root/'resolved/schedule-plan.json',required=True)

    def test_changed_graph_or_plan_cannot_be_mistaken_for_matching_views(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);write(root/'commands.json',self.command_plan())
            plan=schedule.inspect_plan(root/'commands.json',root/'resolved',proposal_path=self.resource)
            path=root/'resolved/schedule-plan.json';drawing=root/'resolved/cpu-bindings.svg'
            drawing.write_text(drawing.read_text()+'<!-- edited -->')
            with self.assertRaisesRegex(ValueError,'view changed'):views.verify(path,required=True)
            views.write_views(path.parent,plan)
            changed=copy.deepcopy(plan);changed['jobs'][0]['cpus'].reverse();write(path,changed)
            with self.assertRaisesRegex(ValueError,'identity mismatch'):views.verify(path,required=True)
            with self.assertRaisesRegex(ValueError,'resource row changed'):identity.check_plan(changed,self.host)
            changed=copy.deepcopy(plan);changed['jobs'][0]['intra']['worker_memory_bytes']=1
            with self.assertRaisesRegex(ValueError,'inner resource overrides'):identity.check_plan(changed,self.host)


if __name__=='__main__':unittest.main()
