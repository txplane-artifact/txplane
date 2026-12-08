"""Small raw-replay fixtures for independent G4 cell identities."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import e07_g4_sampling as sampling
from e07_g4_catalog import registration


def write(path, value):
    path.write_text(json.dumps(value))


def replay_coin(cell, *args, **kwargs):
    raw = json.loads((cell/'raw.json').read_text())
    return dict(status='PASS', raw_sha256=sampling.sha(cell/'raw.json'), results=raw['results'])


class RawReplayTests(unittest.TestCase):
    def test_each_block_requires_its_own_directory_raw_and_oracle_verdict(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            build = root/'build'; build.mkdir()
            write(build/'resolved.json', {})
            plan = registration('paper')
            point = plan['coin'][0]
            plan.update(coin=[point], synthetic=[], roles=['cold','measure'], independent_blocks=2)
            plan['placement_order'] = plan['placement_order'][:2]
            write(root/'plan.json', dict(plan, build=str(build), build_sha256=sampling.sha(build/'resolved.json'), selected=[point]))
            write(root/'host.json', {})
            write(root/'statistics.json', {'coin': [], 'synthetic_function': []})
            rows = []
            for block, order in enumerate(plan['placement_order']):
                for place in order:
                    route = next(r for r,v in sampling.ROUTES.items() if v == place)
                    rel = f'block-{block:02}/{point["id"]}/{route}'
                    cell = root/rel; cell.mkdir(parents=True)
                    write(cell/'request.json', dict(operation=1,count=1,measured_transactions=1,warmup_transactions=0))
                    results = [dict(role=r, classification='Committed', service_ns=100, objects=[], result_hex='')
                               for r in plan['roles']]
                    write(cell/'raw.json', dict(sequence=rel, results=results))
                    write(cell/'verification.json', replay_coin(cell))
                    rows.append(dict(point=point['id'],route=route,block=block,directory=rel,
                        verification_sha256=sampling.sha(cell/'verification.json'),host_before={},host_after={},
                        classification='Committed',steady_ns=[100],median_ns=100,cold_ns=100))
            write(root/'progress.json', rows)
            with patch.object(sampling,'registration',return_value=plan), \
                    patch.object(sampling,'build_manifest',return_value={'compiled_probe':'off'}), \
                    patch.object(sampling,'verify_coin',side_effect=replay_coin), \
                    patch.object(sampling,'statistics_for',return_value=[]):
                self.assertEqual(sampling.verify_sample(build,root)['cells'],6)
                first, second = [i for i,r in enumerate(rows) if r['route']=='A']
                aliased = deepcopy(rows)
                aliased[second]['directory'] = rows[first]['directory']
                write(root/'progress.json', aliased)
                with self.assertRaisesRegex(ValueError,'block/point/route'):
                    sampling.verify_sample(build,root)
                src, dst = root/rows[first]['directory'], root/rows[second]['directory']
                verdict = replay_coin(dst)
                write(dst/'verification.json', dict(verdict,status='FAIL'))
                rows[second]['verification_sha256'] = sampling.sha(dst/'verification.json')
                write(root/'progress.json', rows)
                with self.assertRaisesRegex(ValueError,'verdict differs'):
                    sampling.verify_sample(build,root)
                for name in ('raw.json','verification.json'):
                    (dst/name).write_bytes((src/name).read_bytes())
                rows[second]['verification_sha256'] = sampling.sha(dst/'verification.json')
                write(root/'progress.json', rows)
                with self.assertRaisesRegex(ValueError,'raw reused'):
                    sampling.verify_sample(build,root)
