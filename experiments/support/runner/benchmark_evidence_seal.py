"""Synthetic engineering check of sealing I/O; never E06 measurement evidence."""
import argparse
import json
from pathlib import Path
import tempfile
import time
from unittest.mock import patch

import main as legacy
from evidence_seal import EvidenceSeal


def benchmark(sequences=15, sample_bytes=4*1024**2):
    results, seals = {}, []
    payload = b'x'*sample_bytes
    with tempfile.TemporaryDirectory(prefix='e06-seal-benchmark-') as tmp:
        for mode in ('legacy', 'incremental'):
            root = Path(tmp)/mode
            for name in ('config','raw','events'): (root/name).mkdir(parents=True)
            (root/'run.json').write_text('{}\n')
            (root/'config/input').write_bytes(b'frozen input\n'*100)
            count = {'bytes':0, 'reads':0, 'seconds':0.0}
            digest = legacy.digest
            def measured_digest(path):
                count['bytes'] += path.stat().st_size; count['reads'] += 1
                return digest(path)
            def timed(action):
                started=time.perf_counter()
                try: return action()
                finally: count['seconds'] += time.perf_counter()-started
            sealer = EvidenceSeal(root)
            with patch.object(legacy,'digest',side_effect=measured_digest):
                timed(lambda: legacy.seal(root) if mode=='legacy' else sealer.checkpoint())
                for index in range(sequences):
                    # Emulate a long capture's metadata age, outside the timed
                    # sealing work. No fake clocks or changed checksum functions.
                    time.sleep(1.05)
                    timed(lambda: legacy.integrity(root,readonly=True) if mode=='legacy' else sealer.verify())
                    before = legacy.read(root/'checksums.json')['files']
                    sample = root/'raw'/f'{index:04}'; sample.mkdir()
                    (sample/'sequence.json').write_bytes(payload)
                    if mode=='legacy':
                        timed(lambda: legacy.unchanged(root,before))
                        timed(lambda: legacy.seal(root))
                    else: timed(lambda: sealer.checkpoint())
                if mode=='legacy':
                    timed(lambda: legacy.unchanged(root,legacy.read(root/'checksums.json')['files']))
                    timed(lambda: legacy.seal(root))
                else:
                    timed(lambda: sealer.checkpoint(full=True))
                    count.update(bytes=sealer.hashed_bytes, reads=sealer.hash_reads)
            legacy.integrity(root,readonly=True)
            seals.append(legacy.read(root/'checksums.json'))
            results[mode]=count
    assert seals[0]==seals[1], 'legacy and incremental seals differ'
    return {'schema':'txplane.sealing-engineering-comparison.v1', 'science_pass':False,
            'sequences':sequences,'sample_bytes':sample_bytes,'results':results,
            'identical_seals':True,'scope':'synthetic sealing only; excludes capture waits, report and archive validation'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sequences',type=int,default=15)
    parser.add_argument('--sample-mib',type=int,default=4)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if not 1<=args.sequences<=100 or not 1<=args.sample_mib<=64:
        parser.error('use 1..100 sequences and 1..64 MiB samples')
    result=benchmark(args.sequences,args.sample_mib*1024**2)
    with args.output.open('x') as stream: json.dump(result,stream,indent=2); stream.write('\n')
    print(json.dumps(result))
