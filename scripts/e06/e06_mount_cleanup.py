#!/usr/bin/env python3
"""Release only this campaign's SquashFS lower aliases in foreign namespaces.

Shared-parent bind publication can leave copies in system service namespaces
after the host mapping becomes private. Never change those services or use
forced/lazy unmount. The host result view must already be unmounted.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re


def records_text(text):
    for line in text.splitlines():
        fields=line.split();separator=fields.index('-')
        yield {'id':fields[0], 'device':fields[2], 'path':Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),fields[4])),
               'type':fields[separator+1]}


def selected(rows,roots):
    return [r for r in rows if r['path'].name=='lower' and re.fullmatch(r'layer-[0-9]+',r['path'].parent.name)
            and r['path'].parent.parent in roots]


def cleanup(config,inspect=False):
    if os.geteuid()!=0:raise ValueError('mount reference cleanup requires root')
    data=json.loads(config.read_text()); roots=[Path(data[k]) for k in ('logical','ssd','nvme')]
    if any(not p.is_absolute() or p.resolve()!=p or len(p.parts)<4 for p in roots):
        raise ValueError('unsafe campaign mount root')
    run=Path(data['run'])
    if not inspect and any(row['path']==run for row in records_text(Path('/proc/self/mountinfo').read_text())):
        raise ValueError('unmount the host result view before releasing aliases')
    # Bind each allowed loop to an actual image inode in these exact pools.
    images={(p.stat().st_dev,p.stat().st_ino) for root in roots for p in root.glob('layer-*/evidence.squashfs')}
    devices=set()
    for backing in Path('/sys/block').glob('loop*/loop/backing_file'):
        try:
            p=Path(backing.read_text().strip());s=p.stat()
            if (s.st_dev,s.st_ino) in images:devices.add((backing.parent.parent/'dev').read_text().strip())
        except FileNotFoundError:continue
    own=os.open('/proc/self/ns/mnt',os.O_RDONLY);cwd=os.open('.',os.O_RDONLY)
    own_user=Path('/proc/self/ns/user').stat().st_ino
    seen={os.fstat(own).st_ino};released=[]
    libc=ctypes.CDLL(None,use_errno=True)
    def call(result):
        if result!=0:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit():continue
        namespace=info=foreign_root=None
        try:
            namespace=os.open(proc/'ns/mnt',os.O_RDONLY)
            identity=os.fstat(namespace).st_ino
            if identity in seen:continue
            seen.add(identity)
            # Keep both FDs open: PID reuse cannot redirect setns, and service
            # namespaces may hide /proc/self. Read their live map via this FD.
            info=(proc/'mountinfo').open()
            foreign_root=os.open(proc/'root',os.O_RDONLY|os.O_DIRECTORY)
            if (proc/'ns/mnt').stat().st_ino!=identity:raise ValueError('namespace changed while opening root')
            rows=selected(records_text(info.read()),roots)
            if not rows:continue
            if any(r['type']!='squashfs' or r['device'] not in devices for r in rows):
                raise ValueError('unexpected filesystem in campaign lower alias')
            if (proc/'ns/user').stat().st_ino!=own_user:
                raise ValueError('foreign user namespace retains image aliases; retry after its command exits')
            if inspect:continue
            call(libc.setns(namespace,0))
            try:
                # setns does not change the caller's root/cwd descriptors.
                # Resolve relative to the pinned target root, not the host root.
                os.fchdir(foreign_root)
                for row in rows:
                    info.seek(0);current=list(records_text(info.read()))
                    if not any(r==row for r in current):raise ValueError('lower mount identity changed')
                    relative=str(row['path']).lstrip('/')
                    result=libc.umount2(os.fsencode(relative),0)
                    if result!=0:
                        s=os.stat(relative)
                        raise OSError(ctypes.get_errno(),f'namespace={identity} pid={proc.name} row={row} resolved_device={os.major(s.st_dev)}:{os.minor(s.st_dev)}')
            finally:
                call(libc.setns(own,0));os.fchdir(cwd)
            released.append({'namespace_inode':identity,'pid':int(proc.name),'released_lower_aliases':len(rows)})
        except (FileNotFoundError,ProcessLookupError):continue
        finally:
            if namespace is not None:os.close(namespace)
            if info is not None:info.close()
            if foreign_root is not None:os.close(foreign_root)
    os.close(own);os.close(cwd)
    return {'foreign_namespaces':released}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--inspect',action='store_true')
    args=parser.parse_args()
    print(json.dumps(cleanup(args.config.resolve(),args.inspect)))
