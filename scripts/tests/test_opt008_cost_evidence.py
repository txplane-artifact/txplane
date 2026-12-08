"""Validate frozen attribution data and reject wrong stage/feature evidence.

Usage: python3 scripts/tests/test_opt008_cost_evidence.py FROZEN_BATCH
"""
import copy,json,sys
from pathlib import Path

import script_test_paths
ROOT=script_test_paths.ROOT
sys.path.insert(0,str(ROOT/'experiments/support/runner'))
from stage_stats import validate_stages
from performance.quick_perf_driver import check_diagnostic_features

def reject(f):
    try: f()
    except (ValueError,AssertionError,RuntimeError): return
    raise AssertionError('tampered evidence accepted')

def main(batch):
    count=0
    for backend in ['software-mmu','host-mmu']:
        features=json.loads((batch/'aligned-probes'/backend/'identity.json').read_text())['features']
        check_diagnostic_features(features,backend)
        bad=copy.deepcopy(features);bad['riscv32_vm'].remove(backend+'-only')
        reject(lambda:check_diagnostic_features(bad,backend))
        bad=copy.deepcopy(features);bad['riscv32_vm'].append('host-mmu' if backend=='software-mmu' else 'software-mmu')
        reject(lambda:check_diagnostic_features(bad,backend))
        for p in (batch/'coarse'/backend).glob('*/sequence.json'):
            s=json.loads(p.read_text());validate_stages(s);count+=1
        s=json.loads((batch/'coarse'/backend/'lookup-lifecycle/sequence.json').read_text())
        tx=next(t for t in s['host_stages']['transactions'] if any(x['name']=='ledger.publish_business' for x in t['spans']))
        child=next(x for x in tx['spans'] if x['name']=='ledger.publish_business')
        root=next(x for x in tx['spans'] if x['name']=='chain.transaction')
        old=copy.deepcopy(child)
        child['parent_span_id']=root['span_id']
        reject(lambda:validate_stages(s))
        child.clear();child.update(old);child['name']='ledger.unrecognized'
        reject(lambda:validate_stages(s))
        child.clear();child.update(old);child['end_ns']=tx['service_end_ns']+1
        reject(lambda:validate_stages(s))
    print(json.dumps({'valid_sequences':count,'stage_tamper_rejections':6,'feature_tamper_rejections':4}))
if __name__=='__main__':main(Path(sys.argv[1]).resolve())
