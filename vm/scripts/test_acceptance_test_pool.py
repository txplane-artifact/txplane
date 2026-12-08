#!/usr/bin/env python3
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT=Path(__file__).with_name('acceptance-test-pool.py')
spec=importlib.util.spec_from_file_location('pool',SCRIPT)
pool=importlib.util.module_from_spec(spec);spec.loader.exec_module(pool)
PASS="print('test result: ok. 1 passed; 0 failed; 0 ignored;')"


class PoolTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def job(self,name,code=PASS,**extra):
        return dict(id=name,argv=[sys.executable,'-c',code],cwd=str(self.root),
                    log=str(self.root/(name+'.log')),**extra)

    def run_pool(self,jobs,workers=4):
        code=pool.run_jobs(jobs,workers,self.root/'pool')
        return code,json.loads((self.root/'pool/summary.json').read_text())

    def test_bounded_overlap_and_private_tmp(self):
        jobs=[self.job(str(i),'import time,os;print(os.environ["TMPDIR"]);time.sleep(.15);'+PASS) for i in range(7)]
        rc,report=self.run_pool(jobs,3)
        self.assertEqual(rc,0)
        events=sorted([(j['started_ns'],1) for j in report['jobs']]+[(j['ended_ns'],-1) for j in report['jobs']])
        live=peak=0
        for _,delta in events:live+=delta;peak=max(peak,live)
        self.assertEqual(peak,3)
        self.assertEqual(len({Path(j['log']).read_text().splitlines()[0] for j in report['jobs']}),7)

    def test_zero_duplicate_summary_and_failure_never_pass(self):
        jobs=[self.job('zero',PASS.replace('1 passed','0 passed')),
              self.job('duplicate',PASS+';'+PASS),self.job('exit','raise SystemExit(7)'),self.job('ok')]
        rc,report=self.run_pool(jobs)
        self.assertEqual(rc,1)
        self.assertEqual([j['status'] for j in report['jobs']],['FAIL']*3+['PASS'])

    def test_missing_stale_and_duplicate_outputs_rejected(self):
        for jobs in ([],[self.job('same'),self.job('same')],
                     [self.job('a',evidence=str(self.root/'same')),self.job('b',evidence=str(self.root/'same'))]):
            with self.assertRaises(ValueError):pool.validate_jobs(jobs)
        stale=self.root/'old.json';stale.write_text('{}')
        with self.assertRaises(ValueError):pool.validate_jobs([self.job('stale',evidence=str(stale))])
        rc,_=self.run_pool([self.job('missing',evidence=str(self.root/'missing.json'))])
        self.assertEqual(rc,1)

    def test_timeout_kills_descendants(self):
        marker=self.root/'escaped'
        child=f'import time;from pathlib import Path;time.sleep(.8);Path({str(marker)!r}).touch()'
        code=f'import subprocess,sys,time;subprocess.Popen([sys.executable,"-c",{child!r}]);time.sleep(10)'
        rc,report=self.run_pool([self.job('timeout',code,timeout_seconds=.1)])
        self.assertEqual(rc,1);self.assertEqual(report['jobs'][0]['reason'],'timeout')
        time.sleep(.9);self.assertFalse(marker.exists())

    def test_cancel_records_unstarted_and_reaps_children(self):
        jobs=[self.job(str(i),'import time;time.sleep(10);'+PASS) for i in range(4)]
        path=self.root/'jobs.json';path.write_text(json.dumps(jobs))
        process=subprocess.Popen([sys.executable,str(SCRIPT),'--jobs-file',str(path),'--workers','1','--output-dir',str(self.root/'pool')])
        try:
            deadline=time.monotonic()+5
            while not (self.root/'0.log').exists() and time.monotonic()<deadline:time.sleep(.01)
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=5),143)
            report=json.loads((self.root/'pool/summary.json').read_text())
            self.assertEqual(len(report['jobs']),4)
            self.assertEqual([r['status'] for r in report['jobs']],['FAIL']+['NOT_RUN']*3)
        finally:
            if process.poll() is None:process.kill();process.wait()

    def test_cargo_executable_is_copied_and_ambiguity_rejected(self):
        message=dict(reason='compiler-artifact',target={'name':'fixture'},profile={'test':True},executable='/bin/true')
        path=self.root/'cargo.json';path.write_text(json.dumps(message)+'\n')
        binary=pool.freeze_executable(path,'fixture',self.root/'binary')
        self.assertEqual(binary.read_bytes(),Path('/bin/true').read_bytes())
        message['executable']='/bin/false';path.write_text(path.read_text()+json.dumps(message)+'\n')
        with self.assertRaises(ValueError):pool.freeze_executable(path,'fixture',self.root/'other')

    def test_worker_range(self):
        for value in (0,5,-1,'bad'):
            with self.assertRaises(ValueError):pool.workers(value)
        for value in (0, -1, float('inf'), float('nan'), 'bad'):
            with self.assertRaises(ValueError):pool.validate_jobs([self.job('timeout', timeout_seconds=value)])


if __name__=='__main__':unittest.main()
