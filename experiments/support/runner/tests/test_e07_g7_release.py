import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e07_g2_build import host_dependencies
from e07_g7_build import cargo_evidence
from e07_g7_contract import features
from e07_g7_experiment import request_for
from e07_g7_semantics import (SEMANTIC_CONTRACT, compare, jobs, required_coverage,
                             require_semantic_coverage, request_for as semantic_request)


class ReleaseEvidenceTests(unittest.TestCase):
    def test_only_emitted_cargo_products_contribute_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);target=root/'target';deps=target/'release/deps'
            deps.mkdir(parents=True)
            (root/'current.rs').touch();(root/'old.rs').touch()
            library=deps/'libcache-abc.rlib';metadata=library.with_suffix('.rmeta')
            library.touch();metadata.touch()
            current=deps/'cache-abc.d'
            current.write_text('target/release/deps/libcache-abc.rlib: current.rs\n')
            (deps/'old-abc.d').write_text('target/release/deps/libold-abc.rlib: old.rs\n')
            message=dict(reason='compiler-artifact',target=dict(name='cache',kind=['lib']),
                         filenames=[str(library),str(metadata)],executable=None)
            log=root/'cargo.jsonl';log.write_text(json.dumps(message)+'\n')
            record={}
            self.assertEqual(host_dependencies(root,target,{'current.rs':'test'},cargo_output=log,registry_record=record),['current.rs'])
            self.assertEqual(set(record['active_depfiles']),{'release/deps/cache-abc.d'})
            current.write_text('target/release/deps/libcache-abc.rlib: current.rs old.rs\n')
            with self.assertRaisesRegex(ValueError,'old.rs'):
                host_dependencies(root,target,{'current.rs':'test'},cargo_output=log)
            current.unlink()
            with self.assertRaisesRegex(ValueError,'Missing or ambiguous'):
                host_dependencies(root,target,{'current.rs':'test'},cargo_output=log)

    def cargo(self, mode='T', probe='off'):
        selected = set(features(mode,probe)) | {'software-mmu','e07-execution','e07-reference-paths','e07-cleanup-dirty-pages'}
        graph = dict(txplane_chain=sorted(selected|{'riscv32-vm'}),
            riscv32_vm=sorted(selected|{'e07-execution-boundaries'}),txplane_abi=['default','stable-v1'],
            chain_vm_api=[])
        records = [dict(reason='compiler-artifact',target=dict(name=name),features=value,
            profile=dict(opt_level='3',debug_assertions=False,test=False)) for name,value in graph.items()]
        records.append(dict(reason='compiler-artifact',target=dict(name='txplane-contract-runner'),
            features=[],profile=dict(opt_level='3',debug_assertions=False,test=False),executable='/frozen/driver'))
        return records

    def test_verbose_cargo_stream_is_strict_and_rejects_foreign_features_or_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'cargo.jsonl'
            def store(records):
                path.write_text('[rust_bpa_pack 0.1.0] cargo:rerun-if-changed=build.rs\n'+
                    '\n'.join(json.dumps(r) for r in records)+'\n')
            store(self.cargo())
            self.assertEqual(cargo_evidence(path,'T','off')[1],Path('/frozen/driver'))
            for mutation in ('foreign-feature','observer','wrong-profile','malformed'):
                records=self.cargo()
                if mutation=='foreign-feature':records[0]['features'].append('e07-ipc-copy')
                elif mutation=='observer':records[2]['features'].append('host-cost-observation')
                elif mutation=='wrong-profile':records[0]['profile']['opt_level']='0'
                else:records.append(dict(reason='unknown-event'))
                store(records)
                with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                    cargo_evidence(path,'T','off')
            store(self.cargo())
            with path.open('a') as stream:stream.write('[unexpected text]\n')
            with self.assertRaises(ValueError):cargo_evidence(path,'T','off')

    def test_resource_api_is_bound_to_the_v2_build_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'cargo.jsonl'
            records=self.cargo()
            def save():path.write_text('\n'.join(json.dumps(r) for r in records)+'\n')
            save()
            with self.assertRaisesRegex(ValueError,'API feature'):
                cargo_evidence(path,'T','off',include_api=True)
            records[3]['features']=['e07-execution-resources'];save()
            actual,_=cargo_evidence(path,'T','off',include_api=True)
            self.assertEqual(actual['chain_vm_api'],['e07-execution-resources'])
            with self.assertRaisesRegex(ValueError,'API feature'):
                cargo_evidence(path,'T','off')
            records[3]['features'].append('foreign-resource-policy');save()
            with self.assertRaisesRegex(ValueError,'API feature'):
                cargo_evidence(path,'T','off',include_api=True)

    def test_v3_transaction_path_excludes_user_resource_api(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'cargo.jsonl'
            for mode in ('T','F','P','H'):
                records=self.cargo(mode)
                records[3]['features']=[] if mode=='T' else ['e07-execution-resources']
                def save():path.write_text('\n'.join(json.dumps(r) for r in records)+'\n')
                save()
                actual,_=cargo_evidence(path,mode,'off',include_api=True,split_api=True)
                self.assertEqual(actual['chain_vm_api'],records[3]['features'])
                records[3]['features']=['e07-execution-resources'] if mode=='T' else []
                save()
                with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'API feature'):
                    cargo_evidence(path,mode,'off',include_api=True,split_api=True)

    def test_v4_transaction_has_no_resumable_boundary_feature(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'cargo.jsonl'
            for mode in ('T','F','P','H'):
                records=self.cargo(mode)
                records[3]['features']=[] if mode=='T' else ['e07-execution-resources']
                if mode=='T':records[1]['features'].remove('e07-execution-boundaries')
                def save():path.write_text('\n'.join(json.dumps(r) for r in records)+'\n')
                save()
                cargo_evidence(path,mode,'off',include_api=True,split_api=True,split_boundaries=True)
                if mode=='T':records[1]['features'].append('e07-execution-boundaries')
                else:records[1]['features'].remove('e07-execution-boundaries')
                save()
                with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'resolved features'):
                    cargo_evidence(path,mode,'off',include_api=True,split_api=True,split_boundaries=True)

    def test_relocated_archive_checks_original_requests_against_local_artifact_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary);recorded='/original/frozen/run'
            (directory/'run.json').write_text(json.dumps(dict(recorded_directory=recorded)))
            for name in ('build/kernel/kernel.elf','build/guest/guest.bpa','fixture/guest.bpa',
                         'fixture/effect_guard.txar','fixture/call_guard.txar'):
                path=directory/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(name.encode())
            job=dict(id='scale-1',input=dict(calls=1),warmup=0,steady=1)
            manifest=directory/'build/manifest.json'
            manifest.write_text(json.dumps(dict(schema='txplane.e07.g7.build.v5')))
            self.assertEqual(request_for(directory,job)['schema'],'txplane.execution-organization.request.v1')
            manifest.write_text(json.dumps(dict(schema='txplane.e07.g7.build.v6')))
            normal=request_for(directory,job)
            self.assertEqual(normal['schema'],'txplane.execution-organization.request.v2')
            self.assertEqual(normal['kernel']['path'],recorded+'/build/kernel/kernel.elf')
            request=semantic_request(directory,dict(family='lifecycle',case=10))
            self.assertEqual(request['bpa'],recorded+'/fixture/guest.bpa')
            self.assertEqual(request['effect_guard']['path'],recorded+'/fixture/effect_guard.txar')
            denied=semantic_request(directory,dict(family='lifecycle',case=12))
            self.assertEqual(denied['call_guard']['path'],recorded+'/fixture/call_guard.txar')
            self.assertNotIn('effect_guard',denied)
            before=request['bpa_sha256'];(directory/'fixture/guest.bpa').write_bytes(b'tampered')
            self.assertNotEqual(semantic_request(directory,dict(family='lifecycle',case=10))['bpa_sha256'],before)

    def test_release_semantic_inventory_covers_each_capacity_and_lifecycle_on_all_builds(self):
        rows=jobs()
        self.assertEqual(len(rows),468)
        self.assertEqual(len({j['id'] for j in rows}),468)
        for mode in ('T','F','P','H'):
            for probe in ('off','count','trace'):
                group=[j for j in rows if (j['mode'],j['probe'])==(mode,probe)]
                self.assertEqual({j['case'] for j in group if j['family']=='lifecycle'},set(range(13)))
                normal={j['case'] for j in group if j['family']=='organization'}
        from e07_g7_contract import CAPACITY
        self.assertTrue({'scale-64','rw-max-32','depth-4','frame-limit','grant-'+str(CAPACITY['grants']),
                         'grant-limit','frame-reuse','grant-reuse'}<=normal)

    def test_admission_rejects_legacy_missing_duplicate_and_relabelled_required_coverage(self):
        checks=[dict(job=j) for j in jobs()]
        def result(rows):
            return dict(status='PASS',semantic_matrix_pass=True,semantic_contract=SEMANTIC_CONTRACT,
                        tested_sequences=len(rows),checks=rows,required_coverage=required_coverage(checks))
        self.assertEqual(len(require_semantic_coverage(result(checks))['call-enter-deny']),12)
        legacy=[c for c in checks if c['job']['family']!='lifecycle' or c['job']['case']<11]
        with self.assertRaisesRegex(ValueError,'contract incomplete'):
            require_semantic_coverage(result(legacy))
        for case in (11,12):
            for mode in ('T','F','P','H'):
                for probe in ('off','count','trace'):
                    # Preserve total and a claimed complete summary; replace
                    # one required job with another already-passing job.
                    bad=[c if (c['job']['family'],c['job']['case'],c['job']['mode'],c['job']['probe'])
                         != ('lifecycle',case,mode,probe) else checks[0] for c in checks]
                    with self.subTest(case=case,mode=mode,probe=probe),self.assertRaisesRegex(ValueError,'coverage missing'):
                        require_semantic_coverage(result(bad))
        bad=result(checks);bad['required_coverage']={}
        with self.assertRaisesRegex(ValueError,'declaration differs'):require_semantic_coverage(bad)

    def test_count_and_trace_must_agree_on_resource_counts_without_comparing_timings(self):
        references={};job=dict(id='test',family='organization',case='scale-64',mode='F',probe='off')
        compare(job,{'receipt':'same'},{},references)
        resource=dict(count_signature=[dict(role='cold',counts={'user.construct':65},peak={'user':2})])
        compare(job|dict(probe='count'),{'receipt':'same'},resource,references)
        compare(job|dict(probe='trace'),{'receipt':'same'},resource,references)
        with self.assertRaisesRegex(ValueError,'resource mismatch'):
            compare(job|dict(probe='trace'),{'receipt':'same'},dict(count_signature=[]),references)
        with self.assertRaisesRegex(ValueError,'semantic mismatch'):
            compare(job|dict(mode='T'),{'receipt':'different'},{},references)


if __name__=='__main__':unittest.main()
