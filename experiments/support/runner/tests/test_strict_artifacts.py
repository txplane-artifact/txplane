import copy
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from strict_artifacts import compare_retained, verify


class RetainedStrictArtifactsTests(unittest.TestCase):
    def test_relocated_inventory_rejects_tampering_omissions_and_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            def save(name,value):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(json.dumps(value));return path
            artifact=root/'retained/artifact';artifact.parent.mkdir();artifact.write_bytes(b'fixture artifact')
            digest=hashlib.sha256(artifact.read_bytes()).hexdigest()
            old='/absent/original-strict'
            kernel = old + '/foundation-results/kernel-stable-v1.elf'
            save('foundation-results/artifact-manifest.json', dict(kernel=dict(path=kernel, sha256=digest)))
            save('t6-t8-results/runs/stable-final/artifact-manifest.json',{})
            a=dict(bpa_sha256=digest,kernel_sha256=digest,fault_probe_sha256=digest,
                security_modules_sha256={},lifecycle_observation_sources_sha256={},
                type_projection_sources_sha256={},performance_workloads_sha256={})
            save('t9-results/run-fixture/acceptance.json',dict(overall_status='PASS',artifacts=a))
            save('t9-results/run-fixture/performance.json',dict(artifacts=dict(kernel_sha256=digest),samples=[dict(bpa_sha256=digest)]))
            refs=[('foundation-results/artifact-manifest.json','/kernel',kernel)]
            refs.extend(('t9-results/run-fixture/acceptance.json','/artifacts/'+key,old+'/a')
                        for key in ('bpa_sha256','kernel_sha256','fault_probe_sha256'))
            refs.extend(('t9-results/run-fixture/performance.json',pointer,old+'/a')
                        for pointer in ('/artifacts/kernel_sha256','/samples/*/bpa_sha256'))
            records=[dict(origin=o,pointer=p,original_path=n,retained_path='retained/artifact',
                sha256=digest,bytes=artifact.stat().st_size) for o,p,n in refs]
            value=dict(schema='txplane.strict-artifact-retention.v1',status='PASS',failures=[],
                strict_root=old,records=records,external_toolchain_identities=[])
            manifest=save('retained/manifest.json',value)
            self.assertEqual(verify(root,manifest)['references'],6)
            self.assertTrue(compare_retained(root, root, 'retained')['equal'])
            with tempfile.TemporaryDirectory() as second:
                other = Path(second)
                shutil.copytree(root, other, dirs_exist_ok=True)
                data = b'another kernel'
                changed_digest = hashlib.sha256(data).hexdigest()
                (other / 'retained/kernel').write_bytes(data)
                changed_manifest = copy.deepcopy(value)
                changed_manifest['records'][0].update(retained_path='retained/kernel',
                    sha256=changed_digest, bytes=len(data))
                (other / 'retained/manifest.json').write_text(json.dumps(changed_manifest))
                (other / refs[0][0]).write_text(json.dumps(dict(kernel=dict(path=kernel, sha256=changed_digest))))
                self.assertEqual(compare_retained(root, other, 'retained')['changed_roles'],
                                 ['foundation-results/artifact-manifest.json#/kernel'])
            for change in ('missing','duplicate','escaped','digest','external','wrong-root'):
                changed=copy.deepcopy(value)
                if change=='missing':changed['records'].pop()
                elif change=='duplicate':changed['records'].append(changed['records'][0])
                elif change=='escaped':changed['records'][0]['retained_path']='../../outside'
                elif change=='digest':changed['records'][0]['sha256']='0'*64
                elif change=='wrong-root':changed['strict_root']='/different/run'
                else:changed['external_toolchain_identities']=[dict(origin='invented',pointer='',sha256=digest,path='/outside')]
                save('retained/manifest.json',changed)
                with self.subTest(change=change),self.assertRaises(ValueError):verify(root,manifest)
            save('retained/manifest.json',value)
            artifact.write_bytes(b'changed artifact')
            with self.assertRaisesRegex(ValueError,'bytes differ'):verify(root,manifest)


if __name__=='__main__':unittest.main()
