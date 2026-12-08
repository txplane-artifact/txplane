"""Semantic mutation audit of real G3 v2 records, with recomputed seals.

Never edits original transcripts. Every mutation must reach its named assertion;
parser failures or missing keys are test errors, not successful rejection.
"""
import argparse, hashlib, json, shutil, tempfile
from pathlib import Path
from e07_security import sha
from e07_security_v2 import verify, verify_job


def audit(build, raw, output):
    build, raw = Path(build).resolve(), Path(raw).resolve()
    baseline = verify(build, raw)
    if baseline['stage'] != 'acceptance':
        raise ValueError('acceptance stage required')
    jobs = json.loads((raw/'plan.json').read_text())['jobs']
    outcomes = []

    def exercise(name, variant, kind, mutate, reason, probe='trace'):
        job = next(j for j in jobs if j['variant']==variant and j['kind']==kind
                   and j['probe']==probe and j['root']=='e07_a' and j['op'] in (1,100))
        source = raw/job['id']
        with tempfile.TemporaryDirectory(prefix='e07-v2-mutation-') as temporary:
            target = Path(temporary)
            for file in ('commands.json','request.json','raw.jsonl'):
                shutil.copyfile(source/file,target/file)
            rows = [json.loads(line) for line in (target/'raw.jsonl').read_text().splitlines()]
            mutate(rows[1]['executions'])
            lines = [(json.dumps(row,separators=(',',':'))+'\n').encode() for row in rows[:-1]]
            rows[-1]['transcript_sha256'] = hashlib.sha256(b''.join(lines)).hexdigest()
            (target/'raw.jsonl').write_bytes(b''.join(lines)+(json.dumps(rows[-1])+'\n').encode())
            try:
                verify_job(build,target,job)
            except ValueError as error:
                if str(error) != reason:
                    raise AssertionError(f'{name}: wrong rejection: {error}') from error
            else:
                raise AssertionError(f'oracle accepted {name}')
            outcomes.append(dict(name=name,job=job['id'],source_sha256=sha(source/'raw.jsonl'),
                                 rejection=reason,footer_recomputed=True,rejected=True))

    def change_return(xs):
        e=xs[0]['execution']
        e['receipt']['trace']=[line.replace('returned=07000000','returned=deadbeef') for line in e['receipt']['trace']]
    exercise('wrong business result','kernel-bound','equivalence',change_return,'business result differs')
    exercise('wrong rejection class','kernel-bound','reentry',lambda xs:xs[0]['execution']['receipt'].update(status='Rejected(VmExecutionFailed)'),'wrong policy/library rejection')
    exercise('wrong policy code','host-reference','reentry',lambda xs:xs[0]['execution']['receipt']['failure'].update(code=78),'wrong policy/library rejection')
    exercise('wrong root attribution','kernel-bound','reentry',lambda xs:xs[0]['execution']['receipt']['failure'].update(frame=1),'reentry rejection is not the selected root')
    exercise('lost injection hit','kernel-bound','runtime-context',lambda xs:xs[0].update(fault_hits=0),'injection did not hit exactly once')
    exercise('fee on trusted fault','kernel-bound','runtime-context',lambda xs:xs[0]['execution']['receipt'].update(gas=1),'expected trusted execution fault')
    exercise('wrong missing-context code','static-missing','security-context',lambda xs:xs[0]['execution']['receipt']['failure'].update(code=77),'wrong policy/library rejection')
    def forge(xs):
        traps=[t for m in xs[0]['execution']['observations']['meters'] for t in m['traps'] if t['gpr'][17]==0x707]
        traps[1]['gpr'][10]=0
    exercise('forged target never delivered','static-forge','security-context',forge,'forged target never reached checked KCALL')
    def extra_publish(xs):
        events=xs[0]['execution']['observations']['vm']
        events.append(next(dict(v) for v in events if v['kind']=='MemoryPublished' and v['owner'] is not None))
    exercise('extra target View','contract-static','reentry',extra_publish,'reentry intervention differs')
    def hide_call(xs):
        trap=next(t for m in xs[0]['execution']['observations']['meters'] for t in m['traps'] if t['gpr'][17]==1)
        trap['gpr'][17]=0
    exercise('missing business CALL','contract-static','equivalence',hide_call,'business KCALL count differs')
    exercise('off diagnostic contamination','kernel-bound','equivalence',lambda xs:xs[0]['execution']['observations'].update(host=[{}]),'off emitted diagnostics',probe='off')
    exercise('incorrect fee amount','kernel-bound','equivalence',lambda xs:xs[0]['execution']['receipt']['fee'].update(amount=1),'fee does not match gas')
    exercise('recovery did not commit','static-bypass','bypass',lambda xs:xs[1]['execution']['receipt'].update(status='Rejected(InvalidEffect)'),'business result differs')
    result=dict(status='PASS',baseline_checks=baseline['checks'],mutation_count=len(outcomes),
                build=str(build),raw=str(raw),build_sha256=sha(build/'resolved.json'),
                oracle_sha256=sha(Path(__file__).with_name('e07_security_v2.py')),
                audit_sha256=sha(Path(__file__)),mutations=outcomes)
    Path(output).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',mutations=len(outcomes),output=str(output))))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--build',required=True);p.add_argument('--raw',required=True);p.add_argument('--output',required=True)
    args=p.parse_args();audit(args.build,args.raw,args.output)
