"""Regression cases for accidentally comparing a hot CoW trace as a general case."""
import copy
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_g2_locality as loc
from e07_g2_object_scale import reference_fixed_work, verify
from e07_g2_causal import sha
from e07_g2_execution_slot import SCHEME, paired_request_bytes
from e07_g2_locality_plot import read_count_evidence, verify_count_request
from e07_g2_transport_plot import control_file


class GeometryTests(unittest.TestCase):
    def test_transport_figure_rejects_mixed_interpreter_builds(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            blocks = folder / 'blocks.csv'
            blocks.write_text('block\n0\n')
            result = dict(semantic_verification='PASS', profile='quick', clock_counts_verified=True,
                          artifacts={'blocks.csv': sha(blocks)})
            (folder / 'verification.json').write_text(json.dumps(result))
            binaries = {mode: {'sha256': mode + '-count'} for mode in loc.MODES}
            schedules = {'count': ('count-spec', binaries), 'off': ('off-spec', {})}
            counts = {('cow' if k == 'cow' else 'rw-' + k): dict(v) for k, v in binaries.items()}
            plan = dict(layout_scope='one audited interpreter per semantic group',
                        source_specs={'write-locality-rw-count': 'count-spec', 'write-locality-rw-off': 'off-spec'},
                        hosts={'count': counts}, metric='crossing and deferred first-write clocks')
            manifest = folder / 'manifest.json'
            manifest.write_text(json.dumps(plan))
            self.assertEqual(control_file(folder, blocks.name, 'quick', schedules, phase=True), blocks)
            counts['rw-copy']['sha256'] = 'copy-from-a-different-build'
            manifest.write_text(json.dumps(plan))
            with self.assertRaisesRegex(ValueError, 'different transport build'):
                control_file(folder, blocks.name, 'quick', schedules, phase=True)

    def test_count_export_accepts_the_registered_request_naming_scheme(self):
        inputs = dict(seed=1, scenario='normal', pattern=loc.PATTERN,
                      warmup_transactions=2, measured_transactions=3)
        job = dict(inputs, id='b00-c00-cow')
        legacy = dict(inputs, sequence_id=job['id'])
        verify_count_request(job, None, legacy, json.dumps(legacy).encode())
        data = paired_request_bytes(inputs)
        canonical = json.loads(data)
        verify_count_request(job, SCHEME, canonical, data)
        with self.assertRaisesRegex(ValueError, 'noncanonical'):
            verify_count_request(job, SCHEME, legacy, json.dumps(legacy).encode())
        with self.assertRaisesRegex(ValueError, 'historical'):
            verify_count_request(job, None, canonical, data)
        with self.assertRaisesRegex(ValueError, 'wrong count receipt'):
            verify_count_request(dict(job, seed=2), SCHEME, canonical, data)

    def test_each_changed_byte_and_tail_with_an_independent_simulation(self):
        size = loc.MIB
        seed, transaction = 3, 2
        data = bytes(256)*4096
        for windows in (8,4,1):
            width = 16*1024
            request = dict(pattern=loc.PATTERN, size=size, seed=seed, calls=8, write_bytes=width, distinct_windows=windows)
            result, tail = reference_fixed_work(data,request,transaction)
            base = 3 * loc.BANK
            touches = set()
            visits = []
            expected = bytearray(data)
            step = 1+((17*transaction^seed)&255)
            for r in range(8):
                start = base+(r%windows)*width
                end = start+width
                pages = list(range(start//4096,end//4096))
                touches.update(pages);visits.extend(pages)
                for pos in range(start,end,4):
                    old = int.from_bytes(expected[pos:pos+4],'little')
                    expected[pos:pos+4]=(old+step).to_bytes(4,'little')
            self.assertEqual((result,tail),(expected,int.from_bytes(expected[end-4:end],'little')))
            self.assertEqual((len(touches),len(visits)-len(touches)),(windows*4,32-windows*4))

    def test_invalid_geometry(self):
        for windows in (0,3,9):
            with self.assertRaises(ValueError):
                loc.geometry(loc.MIB,8,16384,windows,1,1)
        with self.assertRaises(ValueError):
            loc.geometry(65536,8,16384,8,1,1)

    def test_registered_design_is_complete(self):
        self.assertEqual(len(loc.cells()),10)
        self.assertEqual({k[3] for k in loc.series()['locality']},{1,4,8})
        self.assertEqual({n*w for _,n,w,_ in loc.series()['calls']},{loc.BANK})


@unittest.skipUnless(os.environ.get('G2_LOCALITY_BATCH'), 'requires a completed locality batch')
class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory=Path(os.environ['G2_LOCALITY_BATCH']).resolve()/'rw-count'
        self.spec=json.loads((self.directory/'spec.json').read_text())

    def test_reject_selective_schedule_and_unmatched_input(self):
        loc.validate_schedule(self.spec)
        for field, value in [('seed',36),('distinct_windows',1)]:
            changed=copy.deepcopy(self.spec)
            j=next(x for x in changed['jobs'] if x['scenario']=='normal' and x['distinct_windows']==8)
            j[field]=value
            with self.assertRaises(ValueError):
                loc.validate_schedule(changed)
        changed=copy.deepcopy(self.spec)
        changed['jobs']=[j for j in changed['jobs'] if j['distinct_windows']!=4]
        with self.assertRaises(ValueError):
            loc.validate_schedule(changed)

    def test_reject_false_reuse_and_changed_untouched_byte(self):
        j=next(j for j in self.spec['jobs'] if j['scenario']=='normal' and j['variant']=='cow'
               and loc.key(j)==loc.series()['locality'][0])
        p=self.directory/'raw'/j['id']
        with gzip.open(p/'result.json.gz','rt') as f: raw=json.load(f)
        req=json.loads((p/'request.json').read_text())
        verify(raw,req,workload=loc.WORKLOAD)
        c=raw['transactions'][-1]['probe']['counts']
        c['cow_split_pages']-=1;c['cow_unique_pages']+=1
        with self.assertRaisesRegex(ValueError,'split/unique'):
            verify(raw,req,workload=loc.WORKLOAD)
        c['cow_split_pages']+=1;c['cow_unique_pages']-=1
        state=raw['transactions'][-1]['state']
        data=bytearray.fromhex(state['data_hex']);data[-1]^=1;state['data_hex']=data.hex()
        with self.assertRaisesRegex(ValueError,'full object bytes'):
            verify(raw,req,workload=loc.WORKLOAD)

    def test_deferred_readbacks_cover_each_real_before_and_after_state(self):
        job = next(j for j in self.spec['jobs'] if j['size']==65536 and j['scenario']=='normal')
        directory = self.directory/'raw'/job['id']
        with gzip.open(directory/'result.json.gz', 'rt') as stream:
            raw = json.load(stream)
        request = json.loads((directory/'request.json').read_bytes())
        raw['state_readback_encoding'] = 'full-before-after-deferred-hex-v1'
        raw['state_readback_bytes'] = (1+2*(len(raw['transactions'])-2))*request['size']
        raw['invocation_receipt_encoding'] = 'after-final-service-v1'
        verify(raw, request, workload=loc.WORKLOAD)
        raw['invocation_receipt_encoding'] = 'unknown'
        with self.assertRaisesRegex(ValueError, 'receipt encoding schedule'):
            verify(raw, request, workload=loc.WORKLOAD)
        del raw['invocation_receipt_encoding']
        raw['state_readback_bytes'] -= request['size']
        with self.assertRaisesRegex(ValueError, 'incomplete deferred'):
            verify(raw, request, workload=loc.WORKLOAD)
        del raw['state_readback_encoding']
        with self.assertRaisesRegex(ValueError, 'incomplete deferred'):
            verify(raw, request, workload=loc.WORKLOAD)

    def check_rejected_count_change(self, edit, error):
        jobs = [j for j in self.spec['jobs'] if j['scenario']=='normal' and j['size']==65536]
        self.assertEqual(len(jobs),3)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory/'raw').mkdir()
            for job in jobs:
                source = self.directory/'raw'/job['id']
                dest = directory/'raw'/job['id']
                if job['variant'] != 'handoff':
                    dest.symlink_to(source)
                    continue
                dest.mkdir()
                for name in ('request.json','verification.json'):
                    (dest/name).symlink_to(source/name)
                with gzip.open(source/'result.json.gz','rt') as stream:
                    raw = json.load(stream)
                edit(raw['transactions'][-1]['probe'])
                (dest/'result.json.gz').write_bytes(gzip.compress(json.dumps(raw).encode()))
                rec = json.loads((source/'record.json').read_text())
                rec['files']['result.json.gz'] = sha(dest/'result.json.gz')
                (dest/'record.json').write_text(json.dumps(rec))
            with self.assertRaisesRegex(ValueError,error):
                read_count_evidence(directory,dict(self.spec,jobs=jobs))

    def test_reject_one_arm_skipping_ledger_import(self):
        self.check_rejected_count_change(
            lambda p: p['counts'].update(source_cache_copy_bytes=4096), 'ledger import differs')

    def test_export_uses_sealed_request_identity_and_registered_input(self):
        jobs = [j for j in self.spec['jobs'] if j['scenario']=='normal' and j['size']==65536]
        counts, receipts = read_count_evidence(self.directory, dict(self.spec,jobs=jobs))
        self.assertEqual(len(counts), 3)
        self.assertEqual(set(receipts), {j['id'] for j in jobs})
        changed = [dict(jobs[0],seed=jobs[0]['seed']+1), *jobs[1:]]
        with self.assertRaisesRegex(ValueError, 'wrong count receipt'):
            read_count_evidence(self.directory, dict(self.spec,jobs=changed))

    def test_reject_noop_rebuilding_a_page_list(self):
        if self.spec.get('transport_planning') != loc.ON_DEMAND:
            self.skipTest('requires current on-demand transport binaries')
        self.check_rejected_count_change(
            lambda p: p['opt008']['counts'].update(prepared_list_rebuilds=1), 'direct handoff rebuilt')
