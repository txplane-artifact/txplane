"""Mutation checks on a real sealed G3 transcript; originals remain read-only."""
import hashlib,json,shutil,sys,tempfile
from pathlib import Path
from e07_security_oracle import verify,VARIANTS

def main(raw):
    raw=Path(raw).resolve()
    if verify(raw)['status']!='PASS':raise ValueError('selftest needs a verified real batch')
    outcomes=[]
    def exercise(name,variant,vector,mutate):
        with tempfile.TemporaryDirectory(prefix='e07-oracle-test-') as temporary:
            out=Path(temporary)
            shutil.copyfile(raw/'build-reference.json',out/'build-reference.json')
            for v in VARIANTS:
                for suffix in ('.jsonl','-request.json'):shutil.copyfile(raw/(v+suffix),out/(v+suffix))
            p=out/(variant+'.jsonl');rows=[json.loads(line) for line in p.read_text().splitlines()]
            target=next(row for row in rows if row.get('vector_id')==vector)['executions'][0]['execution']
            mutate(target)
            lines=[(json.dumps(row,separators=(',',':'))+'\n').encode() for row in rows[:-1]]
            rows[-1]['transcript_sha256']=hashlib.sha256(b''.join(lines)).hexdigest()
            p.write_bytes(b''.join(lines)+(json.dumps(rows[-1])+'\n').encode())
            try:rejected=verify(out)['status']=='FAIL'
            except (ValueError,KeyError,TypeError):rejected=True
            if not rejected:raise AssertionError('oracle accepted mutation: '+name)
            outcomes.append(dict(mutation=name,rejected=True,footer_recomputed=True))
    def wrong_result(e):
        e['receipt']['trace']=[('txplane-suite4-result-v1;returned=deadbeef' if line.startswith('txplane-suite4-result-v1;returned=') else line) for line in e['receipt']['trace']]
    exercise('wrong business return','kernel-bound','op-1',wrong_result)
    exercise('wrong policy error','host-reference','op-100',lambda e:e['receipt']['failure'].update(code=79))
    def hide_publication(e):
        events=e['observations']['vm'];i=next(i for i,v in enumerate(events) if v['kind']=='MemoryPublished' and v['owner']==2);del events[i]
    exercise('hide static target publication','contract-static','op-100',hide_publication)
    exercise('omit reclaim','kernel-unbound','op-8',lambda e:e['observations'].update(vm=[v for v in e['observations']['vm'] if v['kind']!='Reclaimed']))
    exercise('charge trusted resource fault','kernel-bound','op-64',lambda e:e['receipt'].update(gas=1))
    print(json.dumps(dict(status='PASS',mutations=outcomes),indent=2))
if __name__=='__main__':main(sys.argv[1])
