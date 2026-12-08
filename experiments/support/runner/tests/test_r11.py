"""Reject ambiguous, corrupted or nonnumeric publication references."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import r11
import release_index as index


class PublicationLineage(unittest.TestCase):
    @staticmethod
    def entry(case, profile='quick'):
        return dict(experiment_id=case[:3], case_id=case, profile=profile)

    def test_index_itself_must_freeze_requested_paper_base_before_archive_replay(self):
        base = 'a' * 40
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy = root / index.POLICY
            policy.parent.mkdir(parents=True)
            policy.write_bytes((Path(index.__file__).resolve().parents[3] / index.POLICY).read_bytes())
            index.init(root, 'unbound')
            index.init(root, 'different', paper_base='b' * 40)
            index.init(root, 'bound', paper_base=base)
            with patch.object(index, 'check_index', side_effect=AssertionError('unexpected archive read')):
                for release in ('unbound', 'different'):
                    with self.subTest(release=release), self.assertRaisesRegex(ValueError, 'did not freeze'):
                        r11.frozen_release(root, release, base)
            with self.assertRaisesRegex(ValueError, 'archive or evidence is incomplete'):
                r11.frozen_release(root, 'bound', base)

    def test_paired_claim_uses_its_own_formal_samples_and_permits_scoped_diagnostics(self):
        claim = dict(id='E03', scope_status='SUPPORTED_WITHIN_DECLARED_SCOPE', original_full_status='NOT_VERIFIED')
        e06 = self.entry('E06-STAGES')
        for entry in (self.entry('E03-DOMAIN'), self.entry('E03-DOMAIN', 'perf'), self.entry('E10-SCALING', 'paper')):
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, 'own formal performance'):
                r11.check_claim_sources(claim, [e06, entry])
        r11.check_claim_sources(claim, [e06, self.entry('E03-DOMAIN', 'paper')])
        r11.check_claim_sources(dict(claim, scope_status='NOT_VERIFIED'), [e06])
        with self.assertRaisesRegex(ValueError, 'unverified claim'):
            r11.check_claim_sources(dict(claim, scope_status='NOT_VERIFIED', original_full_status='PASS'), [e06])
        self.assertEqual(r11.run_role(e06), 'diagnostic')
        self.assertEqual(r11.run_role(self.entry('E07-GRANT-SHAPE')), 'comparison')
        self.assertEqual(r11.run_role(self.entry('E10-EQUIVALENCE', 'paper')), 'functional')
        self.assertEqual(r11.run_role(self.entry('E08-F')), 'reproduction')

    def test_e03_local_gates_preserve_limited_results_without_granting_the_formal_claim(self):
        claim = dict(id='E03', scope_status='SUPPORTED_WITHIN_DECLARED_SCOPE', original_full_status='NOT_VERIFIED')
        paper = self.entry('E03-DOMAIN', 'paper')
        for gate in ('common-PAPER_BASE', 'E03-formal-statistics', 'E03-local-acceptance'):
            limited = dict(paper, external_gates=[dict(id=gate)])
            with self.subTest(gate=gate):
                self.assertEqual(r11.run_role(limited), 'comparison')
                with self.assertRaisesRegex(ValueError, 'own formal performance'):
                    r11.check_claim_sources(claim, [limited])
                r11.check_claim_sources(dict(claim, scope_status='NOT_VERIFIED'), [limited])
        self.assertIn('/result/measurement/e03_complete', r11.FORMAL_DECISIONS['E03-DOMAIN'])
        self.assertNotIn('/result/pilot/e03_complete', r11.FORMAL_DECISIONS['E03-DOMAIN'])

    def test_c4_composition_and_c3_governance_require_their_own_e05_evidence(self):
        claim = dict(scope_status='SUPPORTED_WITHIN_DECLARED_SCOPE', original_full_status='NOT_VERIFIED')
        comp = self.entry('E05-COMP')
        governance = self.entry('E05-EVOL-FUNC')
        self.assertEqual(r11.run_role(governance), 'functional')
        for name, invalid, valid in (
            ('C4', [self.entry('E06-STAGES'), self.entry('E08-F'), governance], comp),
            ('C3', [comp], governance),
            ('C1', [self.entry('E04-CONTROL')], self.entry('E02-BIND')),
            ('C2', [comp], self.entry('E04-CONTROL')),
        ):
            with self.subTest(claim=name):
                with self.assertRaisesRegex(ValueError, name + ' requires'):
                    r11.check_claim_sources(dict(claim, id=name), invalid)
                r11.check_claim_sources(dict(claim, id=name), invalid + [valid])

    def test_formal_sampling_proof_must_be_positive_native_and_for_the_selected_case(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            data = dict(functional=True, formal_sampling=False, formal_sampling_qualified=True, performance_accepted=True,
                        cases={'E09-COUNTER': dict(formal_sampling=True), 'E09-TRANSFER': dict(formal_sampling=True)})
            refs = []
            for name in ('acceptance.json', 'raw-only.json'):
                path = root / 'raw' / name
                path.parent.mkdir(exist_ok=True)
                path.write_text(json.dumps(data))
                refs.append(dict(path=f'raw/{name}', sha256=index.sha(path)))
            entry = dict(self.entry('E09-TRANSFER', 'paper'), raw=dict(path='raw',
                         files={Path(ref['path']).name: ref['sha256'] for ref in refs}),
                         evidence=dict(acceptance=dict(files=refs[:1]), statistics=dict(state='recorded')),
                         statistics_version='paired-v1', external_gates=[dict(id='portable-archive'), dict(id='full-C1')])
            def assertion(pointer, expected=True, ref=0):
                return dict(id='checked-field', run='run', file=refs[ref],
                            selector=dict(kind='json', pointer=pointer), equals=expected)
            for invalid in (assertion('/functional'), assertion('/formal_sampling', False),
                            assertion('/cases/E09-COUNTER/formal_sampling'),
                            assertion('/cases/E09-TRANSFER/formal_sampling', ref=1)):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'affirmative native'):
                    r11.check_assertions(root, [invalid], {'run':entry})
            valid = [assertion('/cases/E09-TRANSFER/formal_sampling')]
            r11.check_assertions(root, valid, {'run':entry})
            for case, field in [('E07-COST-ARTIFACT-CACHE', 'formal_sampling_qualified'),
                                ('E07-EXECUTION-ORGANIZATION', 'performance_accepted')]:
                native = dict(entry, **self.entry(case, 'paper'))
                r11.check_assertions(root, [assertion('/' + field)], {'run':native})
                with self.subTest(case=case), self.assertRaisesRegex(ValueError, 'affirmative native'):
                    r11.check_assertions(root, [assertion('/functional')], {'run':native})
            for gate in ('clean-PAPER_BASE', 'formal-sampling'):
                with self.subTest(gate=gate):
                    limited = dict(entry, external_gates=[dict(id=gate)])
                    self.assertEqual(r11.run_role(limited), 'comparison')
                    r11.check_assertions(root, [assertion('/functional')], {'run':limited})
            with self.assertRaisesRegex(ValueError, 'statistical method'):
                r11.check_assertions(root, valid, {'run':dict(entry, statistics_version=None)})
            with self.assertRaisesRegex(ValueError, 'statistical method'):
                r11.check_assertions(root, valid, {'run':dict(entry, evidence=dict(entry['evidence'],
                                           statistics=dict(state='not_applicable')))})
            r11.check_assertions(root, [assertion('/functional')], {'run':dict(entry, profile='quick')})

    def test_export_keeps_scoped_quick_roles_and_uses_the_r07_measurement(self):
        base = 'a' * 40
        cases = ['E01-SUCCESS', 'E02-BIND', 'E03-DOMAIN', 'E04-CONTROL', 'E05-COMP', 'E05-EVOL-FUNC',
                 'E06-STAGES', 'E07-G3', 'E08-F', 'E09-TRANSFER', 'E10-EQUIVALENCE']
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            entries, runs, assertions, proofs = [], [], [], {}
            for case in cases:
                entry = self.entry(case, 'paper' if case == 'E03-DOMAIN' else 'quick')
                directory = root / case
                directory.mkdir()
                data = dict(status='PASS', result={'measurement': {'e03_complete': True}}, number=9)
                if case == 'E08-F':
                    data.update(case_id=case, run_kind='production-real', source_build_reproduced=True,
                                mwe=dict(status='PASS', source_build_reproduced=True,
                                         final_clean_paper_source=True, clean_checkout_commit=base))
                files = {}
                for name, content in (('result.json', json.dumps(data)), ('matrix.csv', 'n\n9\n'),
                                      ('figure.svg', '<svg/>')):
                    (directory / name).write_text(content)
                    files[name] = index.sha(directory / name)
                proof = dict(path=f'{case}/result.json', sha256=files['result.json'])
                proofs[case] = proof
                entry.update(run_id=case, origin='current', source=dict(commit=base, dirty=False),
                    local_acceptance=dict(status='pass'), external_gates=[dict(id='portable-archive')],
                    raw=dict(path=case, files=files), statistics_version='paired-v1',
                    evidence=dict(acceptance=dict(files=[proof]), statistics=dict(state='recorded')))
                entries.append(entry)
                runs.append(dict(id=case, release_id='bundle', run_id=case, case_id=case,
                                 qualification='declared case scope', replay_command=['frozen-check', case]))
                pointer, expected = ('/result/measurement/e03_complete', True) if case == 'E03-DOMAIN' else ('/status', 'PASS')
                assertions.append(dict(id=case, run=case, file=proof, selector=dict(kind='json', pointer=pointer),
                                       equals=expected))
            native = {'E03':'E03-DOMAIN', 'C3':'E05-EVOL-FUNC', 'C4':'E05-COMP'}
            claims = [dict(id=name, original_full_status='NOT_VERIFIED', text='example', limits='declared case',
                           scope_status='SUPPORTED_WITHIN_DECLARED_SCOPE' if name in native else 'NOT_VERIFIED',
                           runs=[native.get(name, 'E06-STAGES')]) for name in r11.CLAIMS]
            fields = dict(schema='txplane.r11.publication-input.v1', paper_base=base, limitations=r11.LIMITATIONS,
                          runs=runs, claims=claims, assertions=assertions)
            numbers = [dict(id=case, label=case, unit='count', run=case, file=proofs[case],
                            selector=dict(kind='json', pointer='/number'), statistical_method='exact')
                       for case in ('E03-DOMAIN', 'E06-STAGES')]
            diag = 'E06-STAGES'
            def ref(name):
                return dict(path=f'{diag}/{name}', sha256=index.sha(root / diag / name))
            spec = dict(fields, numbers=numbers, figures=[dict(id='diag', run=diag, figure=ref('figure.svg'),
                                  tables=[ref('matrix.csv')], command=['frozen-plot'])],
                        mwe=dict(run='E08-F', file=proofs['E08-F']))
            release = dict(entries=entries, release_id='bundle', paper_base=base, policy=dict(sha256='0' * 64),
                           entry_sha256={})
            with patch.object(r11, 'frozen_release', return_value=release) as reader:
                publication = r11.derive(root, spec)
                reader.assert_called_once_with(root, 'bundle', base)
            self.assertEqual([row['run_role'] for row in publication['numbers']], ['formal-performance', 'diagnostic'])
            self.assertEqual(publication['figures'][0]['run_role'], 'diagnostic')
            roles = {run['id']:run['run_role'] for run in publication['selected_runs']}
            self.assertEqual(roles['E08-F'], 'reproduction')
            self.assertEqual(roles['E09-TRANSFER'], 'comparison')
            self.assertEqual(publication['selected_runs'][0]['external_gates'], [dict(id='portable-archive')])
            self.assertIn(b'formal-performance', r11.outputs(publication)['numbers.csv'])

    def test_table_selector_must_be_unique(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'numbers.csv'
            path.write_text('cell,tps\na,12.50\na,13.0\n')
            selector = dict(kind='csv', where={'cell':'a'}, column='tps')
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                r11.extract(path, selector)
            path.write_text('cell,tps\na,12.50\nb,13.0\n')
            self.assertEqual(r11.numeric(r11.extract(path, selector)), '12.50')

    def test_number_preserves_unavailable_and_rejects_fake_numeric(self):
        self.assertIsNone(r11.numeric(None))
        for value in (True, float('inf'), float('nan'), 'NaN', 'Infinity', '', 'PASS'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                r11.numeric(value)

    def test_json_pointer_selects_exact_member(self):
        value = {'cost/a': {'~b': [5, 7]}}
        self.assertEqual(r11.pointer(value, '/cost~1a/~0b/1'), 7)
        with self.assertRaisesRegex(ValueError, 'array index'):
            r11.pointer(value, '/cost~1a/~0b/01')

    def test_changed_or_unindexed_number_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            name = 'experiments/results/E03/perf/run/summary.json'
            path = root/name;path.parent.mkdir(parents=True)
            path.write_text(json.dumps({'median':17}))
            ref = dict(path=name, sha256=index.sha(path))
            entry = dict(raw=dict(path=str(Path(name).parent), files={'summary.json':ref['sha256']}), evidence={})
            self.assertEqual(r11.checked_file(root, entry, ref), path)
            path.write_text(json.dumps({'median':19}))
            with self.assertRaisesRegex(ValueError, 'checksum'):
                r11.checked_file(root, entry, ref)
            with self.assertRaisesRegex(ValueError, 'not indexed'):
                r11.checked_file(root, entry, dict(path=name, sha256=index.sha(path)))


if __name__ == '__main__':
    unittest.main()
