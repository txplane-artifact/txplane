"""Publication rendering must reproduce bytes across independent processes."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import e10_contract
import e10_reports


class ReportReproduction(unittest.TestCase):
    def test_fixture_tables_and_figures_reproduce_in_separate_processes(self):
        # These are renderer fixtures, not experimental observations or oracle
        # expectations for a measured E10 execution.
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            for profile in ('quick','paper'):
                protocol=e10_contract.plan(profile)
                observations=[]
                for cell in protocol['cells']:
                    value=float(1000*cell['cores'])
                    observations.append(dict(cell=cell['id'],tps=dict(estimate=value,
                        ci95=[value*.9,value*1.1] if profile=='paper' else None,
                        independent_pairs=protocol['blocks'])))
                result=dict(cells=observations,comparisons=[dict(cell=protocol['cells'][1]['id'],
                    reference=protocol['cells'][0]['id'],ratio=dict(estimate=4.,ci95=[3.9,4.1] if profile=='paper' else None))])
                fixture=root/(profile+'.json');fixture.write_text(json.dumps([protocol,result]))
                outputs=[]
                for number in (1,2):
                    destination=root/(profile+str(number));destination.mkdir()
                    cache=root/('mpl-'+profile+str(number));cache.mkdir()
                    code=('import importlib.util,json,sys;'
                          's=importlib.util.spec_from_file_location("reports",sys.argv[1]);'
                          'm=importlib.util.module_from_spec(s);s.loader.exec_module(m);'
                          'p,r=json.load(open(sys.argv[2]));m.export(sys.argv[3],p,r)')
                    subprocess.run([sys.executable,'-IB','-c',code,e10_reports.__file__,str(fixture),str(destination)],
                        env=dict(os.environ,MPLCONFIGDIR=str(cache),PYTHONHASHSEED=str(number)),check=True,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    outputs.append({p.name:p.read_bytes() for p in destination.iterdir()})
                self.assertEqual(set(outputs[0]),{'cells.csv','comparisons.csv','scaling-minimal.svg',
                    'scaling-minimal.png','scaling-object-update.svg','scaling-object-update.png','contention.svg','contention.png'})
                self.assertEqual({n:hashlib.sha256(v).hexdigest() for n,v in outputs[0].items()},
                                 {n:hashlib.sha256(v).hexdigest() for n,v in outputs[1].items()})
                self.assertEqual(len(list(csv.DictReader(io.StringIO(outputs[0]['cells.csv'].decode())))),42)
                for name,data in outputs[0].items():
                    if name.endswith('.svg'):self.assertNotIn(b'<dc:date>',data)


if __name__=='__main__':unittest.main()
