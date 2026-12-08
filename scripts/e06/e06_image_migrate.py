#!/usr/bin/env python3
"""Move sealed image layers to SSD during a stopped collection.

The CLI holds both measurement and placement locks. Copy and verify before
unmounting. Publish recoverable origins before restoring the view. Release only
verified source images after the new view and control records are checked.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time
import e06_compact as compact
import e06_image_disks as disks

require=disks.require
read=disks.read


class PreflightRefusal(ValueError):
    """Migration has not modified any mounted mapping or source image."""


def digest(path):
    value=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(8*1024*1024),b''):value.update(chunk)
    return value.hexdigest()


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def copy_layer(source,destination):
    source,destination=Path(source),Path(destination)
    require(not destination.exists(),'migration destination already exists')
    destination.mkdir()
    for item in source.iterdir():
        target=destination/item.name
        if item.name in ('lower','integrity-view'):
            target.mkdir();continue
        require(item.is_file() and not item.is_symlink(),'unexpected layer member')
        signature=lambda p: tuple(getattr(p.stat(),k) for k in
            ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode'))
        before=signature(item)
        shutil.copy2(item,target)
        with target.open('rb') as f:os.fsync(f.fileno())
        require(signature(item)==before,'source metadata changed during migration')
    proof=read(destination/'verified.json')
    require(digest(destination/'evidence.squashfs')==proof['verification']['archive_sha256'],
            'copied image hash differs; originals retained')
    for item in source.iterdir():
        if item.name not in ('lower','integrity-view','evidence.squashfs'):
            require(digest(item)==digest(destination/item.name),'copied metadata hash differs')
    sync_dir(destination)
    return proof['verification']['archive_sha256']


def foreign_references(config,*,inspect=False):
    audit=Path(config['audit']);audit.mkdir(parents=True,exist_ok=True)
    config_path=audit/('unmount-config-'+str(time.time_ns())+'.json')
    config_path.write_text(json.dumps(config))
    # A previous private pivot may have left shared-parent copies in system
    # service namespaces. Release only this campaign's lower aliases first.
    try:
        subprocess.run(['sudo','-n','/usr/bin/python3',str(Path(__file__).with_name('e06_mount_cleanup.py')),
                        '--config',str(config_path)]+(['--inspect'] if inspect else []),check=True)
    except subprocess.CalledProcessError as error:
        if inspect:raise PreflightRefusal('foreign mount inspection refused; placement unchanged') from error
        raise


def unmount_mapping(config):
    """Only mounts inside this campaign's three image mapping directories."""
    foreign_references(config)
    roots=[Path(config[k]) for k in ('logical','ssd','nvme')]
    parking=Path(config['audit'])/'mount-unwind'
    roots.append(parking)
    previous=None
    stalled=None
    while True:
        points=set()
        identities=set()
        counts={}
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            p=Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),line.split()[4]))
            if p==roots[0] or any(p!=root and p.is_relative_to(root) for root in roots):
                points.add(p);identities.add(line.split()[0])
                counts[p]=counts.get(p,0)+1
        if not points:return
        if identities==previous:
            # An overmounted image directory can hide a lower mount whose loop
            # backing file pins that directory. Expose it without detaching a
            # busy filesystem: move only the top private bind to a named slot.
            if counts.get(roots[0],0)<=1:
                # SquashFS releases its loop backing file asynchronously after
                # the last lower mount goes away. Retry for a bounded interval;
                # never detach a busy mapping or discard its original image.
                if stalled is None:stalled=time.monotonic()
                if time.monotonic()-stalled>=10:
                    loops={}
                    for item in Path('/sys/block').glob('loop*/loop/backing_file'):
                        try:
                            backing=item.read_text().strip()
                            if any(str(root) in backing for root in roots):
                                loops[str(item.parent.parent)]=backing
                        except FileNotFoundError:pass
                    raise ValueError(f'image mappings remain busy; originals retained: { {str(k):v for k,v in counts.items()} }; loop_backing={loops}')
                time.sleep(.1)
                previous=None
                continue
            parking.mkdir(parents=True,exist_ok=True)
            slot=parking/str(time.time_ns());slot.mkdir()
            disks.mount('--move',roots[0],slot)
            previous=None
            stalled=None
            continue
        previous=identities
        # Loop backing files pin the logical image directory until ALL aliases
        # of their lower mounts are gone. A busy root is retried only after
        # another mapping has actually been released; never use lazy unmount.
        for p in sorted(points,key=lambda p:(p.name!='lower',-len(p.parts),str(p))):
            result=subprocess.run(['sudo','-n','umount','-R',str(p)],stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL,check=False)
            if result.returncode:
                # util-linux recursive traversal can stop at a child hidden by
                # an overmount. Ordinary unmount safely exposes that child;
                # the kernel still rejects any genuinely busy mount.
                subprocess.run(['sudo','-n','umount',str(p)],stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,check=False)


def empty_directory(path):
    """Remove only empty alias directories; never recursively delete evidence."""
    if not path.exists():return
    require(path.is_dir() and not path.is_symlink(),'destination is not an empty directory')
    for child in path.iterdir():empty_directory(child)
    path.rmdir()


def controls(run):
    files=[run/name for name in ('campaign.json','progress.json','interrupted.json')]
    files += list((run/'attempts').glob('*.json'))+list((run/'continuations').glob('*.json'))
    return {str(p.relative_to(run)):digest(p) for p in files if p.is_file()}


def migrate(config,store,names,*,minimum_free_bytes):
    disks.validate(config)
    run,store=Path(config['run']),Path(store)
    progress=read(run/'progress.json')
    require(not progress.get('active') and progress.get('status') not in ('RUNNING','RESUME_VALIDATING'),
            'collection must be stopped before migration')
    require(disks.is_mount(run),'result view must be mounted')
    layers,pointer=disks.image_entries(config)
    phase=disks.detect(config)
    require(phase=='ssd','route new images to SSD before migration')
    origins=disks.layer_origins(config,disks.latest_pivot(config))
    for layer in layers:origins.setdefault(layer.name,str(Path(config[phase])/layer.name))
    require(names and len(names)==len(set(names)) and set(names)<=set(origins),'invalid selected layers')
    for name in names:
        require(origins[name]==str(Path(config['nvme'])/name),'selected image is not NVMe-owned')
    mount_record=read(store/'mounted.json')
    require(mount_record['source']==str(run),'wrong result mount')
    size=sum((Path(origins[name])/'evidence.squashfs').stat().st_size for name in names)
    require(minimum_free_bytes>=64*2**30,'migration must preserve image safety floor')
    require(shutil.disk_usage(config['ssd']).free>=size+minimum_free_bytes+2**30,
            'SSD lacks migration and next-image reserve')
    foreign_references(config,inspect=True)
    before=controls(run)
    stamp=str(time.time_ns()); staging=Path(config['ssd']).parent/('image-migration-'+stamp)
    staging.mkdir()
    checks={}
    for name in names:
        origin=Path(origins[name]);disks.same_layer_files(Path(config['logical'])/name,origin)
        checks[name]=copy_layer(origin,staging/name)
    require(controls(run)==before,'control records changed while copying')
    foreign_references(config,inspect=True)
    disks.event(config,'migration-prepared',layers=names,staging=str(staging),hashes=checks,
                original_origins=origins,store=str(store),source_bytes=size)
    updated=dict(origins)
    switched=False
    moved=[]
    try:
        compact.unmount(run)
        unmount_mapping(config)
        for name in names:
            target=Path(config['ssd'])/name
            empty_directory(target)
            (staging/name).rename(target)
            moved.append(name)
            sync_dir(target.parent)
            updated[name]=str(target)
        # All copies are durable before the restore journal can point to them.
        disks.event(config,'pivot',phase=phase,previous_phase=phase,layers=[p.name for p in layers],
                    origins=updated,migration=True,control_files_sha256={
                    'current-store.json':hashlib.sha256(pointer).hexdigest()} if pointer else {})
        switched=True
        disks.restore(config)
        compact.restore_mount(store)
        require(controls(run)==before,'control records differ after migration')
    except BaseException:
        disks.event(config,'migration-recovery-required',staging=str(staging),published=switched,
                    store=str(store),originals_retained=True)
        # No source image is removed before the view is restored and checked.
        if not disks.is_mount(run):
            restored=False
            if not switched and not moved:
                try:
                    compact.restore_mount(store)
                    restored=True
                except BaseException:pass
            try:
                if not restored:
                    unmount_mapping(config)
                    for name in moved:
                        target=Path(config['ssd'])/name
                        target.rename(staging/name);target.mkdir()
                    disks.event(config,'pivot',phase=phase,previous_phase=phase,
                                layers=[p.name for p in layers],origins=origins,
                                migration_rollback=True)
                    disks.restore(config);compact.restore_mount(store)
            except BaseException:pass
        raise
    released=0
    # Keep source metadata beside its original pool: rename cannot cross disks.
    # Establish this destination before releasing any source image.
    metadata=Path(config['nvme']).parent/('image-migration-metadata-'+stamp)
    metadata.mkdir()
    require(metadata.stat().st_dev==Path(config['nvme']).stat().st_dev,
            'source metadata backup is not on the source disk')
    for name in names:
        old=Path(origins[name]);target=Path(updated[name])
        require(not disks.is_mount(old) and not disks.is_mount(old/'lower'),'source layer still mounted')
        require(os.path.samefile(store.parent/name/'evidence.squashfs',target/'evidence.squashfs'),
                'restored image is not the verified destination')
        image=old/'evidence.squashfs'
        # restore_mount just verified the destination against the original seal.
        released+=image.stat().st_size
        image.unlink();sync_dir(old)
        old.rename(metadata/name);old.mkdir()
        disks.mount('--rbind',store.parent/name,old);disks.mount('--make-rprivate',old)
    sync_dir(metadata)
    return disks.event(config,'migration-complete',layers=names,released_bytes=released,
                       hashes=checks,metadata_backup=str(metadata),store=str(store))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--store',type=Path,required=True)
    parser.add_argument('--repository',type=Path,required=True)
    parser.add_argument('--layer',action='append',required=True)
    parser.add_argument('--minimum-free-gib',type=int,default=144)
    args=parser.parse_args();config=read(args.config)
    with compact.measurement_lock(args.repository):
        with (Path(config['audit'])/'placement.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            migrate(config,args.store,args.layer,minimum_free_bytes=args.minimum_free_gib*2**30)

if __name__=='__main__':main()
