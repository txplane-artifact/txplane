"""Archived R09 population checks; mock observations are not experiment evidence."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import e09_admission as gates

class AdmissionTests(unittest.TestCase):
    def test_formal_requires_independent_complete_native_blocks(self):
        with tempfile.TemporaryDirectory() as temporary:
            run=Path(temporary);(run/'config').mkdir();(run/'raw').mkdir()
            config=dict(case=dict(id='E09-TRANSFER'),profile=dict(name='paper',seeds=list(range(10)),repetitions=1,warmup=0),e09={})
            (run/'config/effective.json').write_text(json.dumps(config))
            records={}
            for block in range(10):
                side=run/'raw'/str(block);side.mkdir();(side/'result.json').write_text('{}')
                records[str(block)]=(dict(seed=block,iteration=0),dict(semantic_sha256='same',performance=dict(
                    committed=100,attempts=100,cold=1,warmup=2,service_samples_ns=[100]*100,
                    service_median_ns=100,success_tps=1000,steady_seconds=.1,scope='batch',service_scope='service')),
                    dict(process=dict(boot_id='fixture',pid=100+block,start_ticks=str(block))))
            def verify(run,config,manifest,sample):return records[sample.name]
            runner=SimpleNamespace(integrity=lambda run:None)
            with patch.object(gates,'artifacts_for',return_value=(run,dict(options=dict(vm_pgo={'fixture':True})))),patch.object(gates,'verify_sample',side_effect=verify):
                result=gates.statistics(run,runner)
                self.assertEqual(result['rows'][0]['steady_transactions'],1000)
                self.assertEqual(result['rows'][0]['block_success_tps']['independent_blocks'],10)
                self.assertEqual(result, json.loads(json.dumps(result)))
                self.assertEqual(set(result['blocks']), {str(seed) for seed in range(10)})
                saved=deepcopy(records)
                for fault in ('process-reuse','missing','sample-count','duplicate-block'):
                    records.clear();records.update(deepcopy(saved))
                    if fault=='process-reuse':records['1'][2]['process']=deepcopy(records['0'][2]['process'])
                    elif fault=='missing':(run/'raw/9/result.json').rename(run/'raw/9/incomplete.json')
                    elif fault=='sample-count':records['0'][1]['performance']['committed']=99
                    else:records['1'][0]['seed']=0
                    with self.subTest(fault=fault),self.assertRaises(ValueError):gates.statistics(run,runner)
                    if fault=='missing':(run/'raw/9/incomplete.json').rename(run/'raw/9/result.json')
if __name__=='__main__':unittest.main()
