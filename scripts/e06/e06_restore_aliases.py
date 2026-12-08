#!/usr/bin/env python3
"""Restore missing aliases of original sealed images without moving image roots."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time


def sha(path):
    value=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(8*1024*1024),b''):value.update(chunk)
    return value.hexdigest()


def restore_aliases(config,store):
    import e06_image_disks as disks
    disks.validate(config)
    run=Path(config['run']);store=Path(store)
    disks.require(not disks.is_mount(run),'result view must be stopped and unmounted')
    phase=disks.detect(config)
    disks.require(phase in ('ssd','nvme'),'expected existing image root')
    pointer=disks.read(Path(config['logical'])/'current-store.json')
    disks.require(pointer['store']==str(store) and pointer['source']==str(run),'current store differs')
    origins=disks.layer_origins(config,disks.latest_pivot(config))
    disks.require(store.parent==Path(config['logical']),'store is outside logical image root')
    original_store=Path(origins.get(store.name,str(Path(config[phase])/store.name)))
    record=disks.read(original_store/'mounted.json')
    disks.require(record['source']==str(run),'wrong source in image record')
    repaired=[]
    for name,source in origins.items():
        origin=Path(source)
        disks.require(origin.name==name and origin.parent in (Path(config['ssd']),Path(config['nvme'])),
                      'unexpected original image location')
        disks.require((origin/'evidence.squashfs').is_file(),'original image missing')
        targets=(Path(config[phase])/name,Path(config['logical'])/name)
        if any(not (target/'evidence.squashfs').exists() for target in targets):
            # Older overmounted roots can leave a hidden lower at the same
            # logical pathname. Mount at the original physical pathname and
            # rbind its lower with the alias, avoiding libmount's false
            # "already mounted" match against that hidden logical pathname.
            # restore_mount verifies every sealed image before exposing run.
            if not os.path.ismount(origin/'lower'):
                disks.mount('-t','squashfs','-o','loop,ro',origin/'evidence.squashfs',origin/'lower')
        for target in targets:
            image=target/'evidence.squashfs'
            if image.exists():
                disks.require(os.path.samefile(image,origin/'evidence.squashfs'),'existing alias points at different image')
                continue
            disks.require(target.is_dir() and not any(target.iterdir()) and not disks.is_mount(target),
                          'missing alias target is not an empty directory')
            # Preserve an existing verified lower mount on the physical layer;
            # a plain bind would hide it and make loop setup try mounting twice.
            disks.mount('--rbind',origin,target);disks.mount('--make-rprivate',target)
            disks.require(os.path.samefile(image,origin/'evidence.squashfs'),'rebound image differs')
            repaired.append(str(target))
    return disks.event(config,'original-aliases-restored',repaired=repaired,store=str(store))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--operator',type=Path,required=True)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--repository',type=Path,required=True)
    parser.add_argument('--audit',type=Path,required=True)
    parser.add_argument('--expected-complete',type=int,required=True)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    manifest=json.loads((args.operator/'operator.json').read_text())
    if not all(sha(args.operator/name)==checksum for name,checksum in manifest['files'].items()):
        raise ValueError('operator changed')
    sys.path.insert(0,str(args.repository/'experiments/support/runner'))
    sys.path.insert(0,str(args.operator))
    import e06_image_disks as disks
    import e06_compact as compact
    import fcntl
    config=disks.read(args.config);run=Path(config['run'])
    store=Path(disks.read(Path(config['logical'])/'current-store.json')['store'])
    record=disks.read(store/'mounted.json');upper=Path(record['overlay_store'])/'upper'
    progress=disks.read(upper/'progress.json')
    disks.require(progress['entries_complete']==args.expected_complete and not progress.get('active'),
                  'unexpected saved collection progress')
    controls={str(p.relative_to(upper)):sha(p) for p in [upper/'progress.json',*list((upper/'continuations').glob('*.json'))]}
    if args.check:
        print(json.dumps({'status':'RESTORE_PREFLIGHT_PASS','retained_complete':args.expected_complete,'science_pass':False}))
        return
    with compact.measurement_lock(args.repository):
        with (Path(config['audit'])/'placement.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            restored=restore_aliases(config,store)
            print('ORIGINAL_ALIASES_RESTORED; verifying sealed images and restoring result view',flush=True)
            result=compact.restore_mount(store)
            disks.require(all(sha(run/name)==checksum for name,checksum in controls.items()),'saved control records changed')
            live=disks.read(run/'progress.json')
            disks.require(live['entries_complete']==args.expected_complete and not live.get('active'),'restored progress differs')
            proof={'status':'ORIGINAL_VIEW_RESTORED','science_pass':False,'time_unix_ns':time.time_ns(),
                   'retained_complete':args.expected_complete,'store':str(store),'aliases':restored,
                   'view':result,'control_sha256':controls,'operator_sha256':sha(args.operator/'operator.json')}
            args.audit.write_text(json.dumps(proof,indent=2)+'\n')
            print(json.dumps({k:proof[k] for k in ('status','retained_complete','science_pass')}),flush=True)


if __name__=='__main__':main()
