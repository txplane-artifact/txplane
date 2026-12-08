import copy
from pathlib import Path
import tempfile
import unittest

import script_test_paths
from performance.perf_variant_report import percent, same_conditions, review, write, sha, analyze_sweep
from performance.install_perf_variant_report import adapt, MARKER

class VariantComparisonTests(unittest.TestCase):
    def test_direction_and_zero(self):
        self.assertEqual(percent(150,100),50)
        self.assertAlmostEqual(percent(100,150),-100/3)
        self.assertIsNone(percent(3,0))

    def test_reject_different_conditions(self):
        row=dict(cpu=3,cpu_topology={'policy':'fixed'},cpu_conditioning={'milliseconds':250},repetitions=3,
                 sampling={'warm':[4,5,6,7,8]},definitions={'window':'service'},panel_version='v1',
                 vm_pgo={'enabled':False},host={'cpu_model':'same'},memory_backend='software-mmu')
        row['definitions']['build']='timed: software-mmu-only, no compiled observers; independent workload-measurement diagnostics excluded'
        same_conditions(row,copy.deepcopy(row))
        host=copy.deepcopy(row);host['memory_backend']='host-mmu'
        host['definitions']['build']=host['definitions']['build'].replace('software-mmu-only','host-mmu-only')
        same_conditions(row,host)
        host['definitions']['window']='different'
        with self.assertRaises(ValueError):same_conditions(row,host)
        for key,value in [('cpu',4),('cpu_conditioning',{'milliseconds':0}),('vm_pgo',{'enabled':True}),
                          ('sampling',{'warm':[1]}),('repetitions',1)]:
            other=copy.deepcopy(row);other[key]=value
            with self.assertRaises(ValueError):same_conditions(row,other)

    def test_sweep_does_not_turn_median_wins_or_one_endpoint_into_persistent_advantage(self):
        points = {f'a{a}-r{r}':{'assets':a,'reuse_count':r,'valuation_reads':a*r*1024,
                  'snapshot_writes':32768} for a in (1,2) for r in (1,2,4)}
        result={'manifest':{'baseline':'soft','variants':[{'id':'soft'},{'id':'host'}],
            'cases':list(points),'sweep':{'baseline':'soft','candidate':'host','points':points,
            'grid_assets':[1,2],'grid_reuses':[1,2,4],'equal_reads':2048}},'data':{'soft':{},'host':{}}}
        for case, point in points.items():
            h={1:(80,75,85),2:(110,100,120),4:(130,125,135)}[point['reuse_count']]
            for backend,values in [('soft',(100,95,105)),('host',h)]:
                result['data'][backend][case]={'metrics':{'warm_tps':dict(zip(('median','min','max'),values))}}
        analysis=analyze_sweep(result)
        self.assertEqual(analysis['persistent_host_at_tested_reuses'],[])
        self.assertEqual(analysis['confirmed_grid_regions'],[])
        self.assertEqual({r['range_result'] for r in analysis['rows'] if r['reuse_count']==2},{'Overlap'})
        for case,point in points.items():
            if point['reuse_count']==2:
                result['data']['host'][case]['metrics']['warm_tps'].update(median=130,min=125,max=135)
        analysis=analyze_sweep(result)
        self.assertEqual([r['first_tested_reuse'] for r in analysis['persistent_host_at_tested_reuses']],[2,2])
        self.assertEqual([(r['assets_from'],r['reuse_from']) for r in analysis['confirmed_grid_regions']],[(1,2)])
        self.assertTrue(all(r['minimum_ratio_envelope']>1 for r in analysis['confirmed_grid_regions']))
        bad=copy.deepcopy(result);bad['manifest']['sweep']['grid_reuses'].append(8)
        with self.assertRaisesRegex(ValueError,'Incomplete main grid'):analyze_sweep(bad)

    def test_growth_crossing_uses_brackets_and_keeps_overlap(self):
        points={f'r{r}':{'assets':4,'reuse_count':r,'valuation_reads':4096*r} for r in (1,2,3,4)}
        result={'manifest':{'baseline':'soft','variants':[{'id':'soft'},{'id':'host'}],
                'cases':list(points),'sweep':{'baseline':'soft','candidate':'host','points':points,
                                            'presentation':'growth-lines'}},'data':{'soft':{},'host':{}}}
        for case,point in points.items():
            h={1:(90,85,95),2:(102,99,106),3:(120,115,125),4:(135,130,140)}[point['reuse_count']]
            for backend,values in [('soft',(100,98,104)),('host',h)]:
                result['data'][backend][case]={'metrics':{'warm_tps':dict(zip(('median','min','max'),values))}}
        a=analyze_sweep(result);cross=a['crossings'][0]
        self.assertEqual(cross['median_crossing_brackets'][0]['left_reuse'],1)
        self.assertEqual(cross['median_crossing_brackets'][0]['right_reuse'],2)
        self.assertEqual(cross['first_observed_nonoverlap_host'],3)
        self.assertEqual(cross['persistent_from'],3)
        result['data']['host']['r4']['metrics']['warm_tps'].update(median=90,min=85,max=95)
        self.assertIsNone(analyze_sweep(result)['crossings'][0]['persistent_from'])

    def test_review_rejects_modified_chart(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);(d/'chart.png').write_bytes(b'original')
            write(d/'completion.json',{'files':{'chart.png':sha(d/'chart.png')},'comparison_sha256':'data','charts':{'chart.png':sha(d/'chart.png')}})
            (d/'chart.png').write_bytes(b'changed')
            with self.assertRaises(ValueError):review(d,'reviewer')

    def test_review_updates_completion(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);(d/'chart.png').write_bytes(b'original')
            write(d/'completion.json',{'status':'DATA_VALIDATED_PENDING_VISUAL_REVIEW','files':{'chart.png':sha(d/'chart.png')},'comparison_sha256':'data','charts':{'chart.png':sha(d/'chart.png')}})
            self.assertEqual(review(d,'reviewer')['status'],'VISUALLY_REVIEWED')
            import json
            completion=json.loads((d/'completion.json').read_text())
            self.assertEqual(completion['status'],'VISUALLY_REVIEWED')
            self.assertEqual(completion['visual_review_sha256'],sha(d/'visual-review.json'))

    def test_installer_idempotent_and_requires_anchors(self):
        with self.assertRaises(ValueError):adapt('def main(): pass\n')
        self.assertEqual(adapt(MARKER),MARKER)

if __name__=='__main__':unittest.main()
