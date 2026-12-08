"""Crossover work conservation, detached oracle and protocol regression."""
import copy
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e08_crossover import expected_digest, plan, request_for, semantic_rows, interval


class CrossoverTests(unittest.TestCase):
    def test_partition_preserves_every_read_modify_write(self):
        # Deliberately non-divisible work exercises quotient/remainder and the
        # continuing cursor, including power-of-two page wrap and word wrap.
        for pages in (1,4,16,256):
            req=dict(memory_ops=20006,active_pages=pages,mapped_pages=256,seed=193)
            initial=bytearray().join(struct.pack('<I',(((i+1)*0x9e3779b9)&0xffffffff)^193)
                                    for i in range(256*1024))
            for calls in (1,3,8,32):
                data=bytearray(initial); cursor=0
                for _ in range(2):
                    cursor=0
                    for part in range(calls):
                        n=10003//calls+(part<10003%calls)
                        for index in range(cursor,cursor+n):
                            page=(index*17+193)%pages
                            offset=page*4096+((index//pages)%1024)*4
                            word=struct.unpack_from('<I',data,offset)[0]
                            struct.pack_into('<I',data,offset,(word+1)&0xffffffff)
                        cursor+=n
                    self.assertEqual(cursor,10003)
                self.assertEqual(hashlib.sha256(data).hexdigest(),expected_digest(req,2))

    def test_page_scan_holds_mapped_extent_and_work_fixed(self):
        points=plan('paper')['points']
        page=[p for p in points if p['axis']=='P']
        self.assertEqual({p['mapped_pages'] for p in page},{256})
        self.assertEqual({p['memory_ops'] for p in page},{2_000_000})
        calls=[p for p in points if p['axis']=='V']
        self.assertEqual({(p['memory_ops'],p['active_pages'],p['mapped_pages']) for p in calls},
                         {(2_000_000,16,16)})

    def test_protocol_is_bounded_and_no_desired_speedup(self):
        paper=plan('paper'); quick=plan('quick')
        self.assertEqual((len(paper['points']),paper['blocks'],paper['measured']),(22,12,3))
        self.assertEqual((len(quick['points']),quick['blocks'],quick['measured']),(10,3,1))
        self.assertFalse(paper['automatic_expansion'])
        self.assertEqual(interval([1.2]*12),[1.2,1.2])
        with self.assertRaises(ValueError): plan('paper',15)

    def fixture(self):
        protocol=plan('quick'); req=request_for(protocol,protocol['points'][0],0)
        rows=[]
        for i in range(3):
            rows.append(dict(role=('cold','warmup','measure')[i],service_ns=10,
                receipt=dict(status='Committed',cross_domain_calls=1,changed=[101],created=[],
                             deleted=[],events=[],failure=None,gas=50,
                             transaction=2+i,fee=dict(amount=50,gas=50,object=90),
                             trace=['txplane-suite4-result-v1;returned='+struct.pack('<I',req['memory_ops']//2).hex(),
                                    'txplane-suite4-cache-v1;cache_hits=2;parse_ns=10;prelink_ns=20']),
                object=dict(version=i+1,bytes=65536,owner='account:42',sha256=expected_digest(req,i+1)),
                gas=dict(balance=1000-i*50),transaction_sha256='f'*64,full_body_checked=True))
        return req,dict(transactions=rows)

    def test_full_body_digest_change_rejected(self):
        req,raw=self.fixture()
        semantic_rows(raw,req)
        raw['transactions'][1]['object']['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'oracle failed'): semantic_rows(raw,req)

    def test_missing_and_wrong_call_results_rejected(self):
        req,raw=self.fixture()
        broken=copy.deepcopy(raw); broken['transactions'].pop()
        with self.assertRaisesRegex(ValueError,'missing'): semantic_rows(broken,req)
        raw['transactions'][0]['receipt']['cross_domain_calls']=0
        with self.assertRaisesRegex(ValueError,'oracle failed'): semantic_rows(raw,req)

    def test_fee_difference_is_not_normalized_away(self):
        req,raw=self.fixture(); other=copy.deepcopy(raw)
        other['transactions'][0]['receipt']['gas']+=1
        self.assertNotEqual(semantic_rows(raw,req),semantic_rows(other,req))

    def test_wall_clock_trace_is_not_a_semantic_mismatch(self):
        req,raw=self.fixture(); other=copy.deepcopy(raw)
        other['transactions'][0]['receipt']['trace'][1]='txplane-suite4-cache-v1;cache_hits=5;parse_ns=99;prelink_ns=100'
        other['transactions'][0]['receipt']['trace'].append('diagnostic physical slot differs')
        self.assertEqual(semantic_rows(raw,req),semantic_rows(other,req))
        other['transactions'][0]['receipt']['trace'][0]='txplane-suite4-result-v1;returned=00000000'
        with self.assertRaisesRegex(ValueError,'return cursor'): semantic_rows(other,req)


if __name__=='__main__': unittest.main()
