"""Watch sealed campaign inputs without hashing the repository during sampling.

Full content, layout and native-proof replay still bracket the campaign. Linux
notifications detect changes to those existing inputs between dispatches; they
are not a substitute for the final full inventory (including new source files).
"""
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
import struct


class InputWatch:
    def __init__(self,paths):
        self.libc=ctypes.CDLL(None,use_errno=True)
        self.libc.inotify_init1.argtypes=[ctypes.c_int]
        self.libc.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
        self.fd=self.libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        if self.fd<0:raise OSError(ctypes.get_errno(),'cannot watch frozen campaign inputs')
        self.watches={};self.changed=None
        try:
            directories={}
            for original in sorted(set(map(str,paths))):
                path=Path(original).absolute()
                for entry in {path,path.resolve()}:
                    self.add(entry,None)
                    while entry!=entry.parent:
                        directories.setdefault(entry.parent,set()).add(entry.name)
                        entry=entry.parent
            for directory,names in directories.items():self.add(directory,names)
        except BaseException:
            self.close();raise

    def add(self,path,names):
        # MODIFY/ATTRIB/CLOSE_WRITE/rename/create/delete/self-change/unmount.
        wd=self.libc.inotify_add_watch(self.fd,os.fsencode(path),0x2|0x4|0x8|0x40|0x80|0x100|0x200|0x400|0x800|0x2000)
        if wd<0:raise OSError(ctypes.get_errno(),'cannot watch frozen input: '+str(path))
        previous=self.watches.get(wd)
        if previous and previous[1] is not None and names is not None:names=previous[1]|names
        self.watches[wd]=(str(path),names)

    def check(self):
        if self.changed:raise ValueError(self.changed)
        while True:
            try:data=os.read(self.fd,65536)
            except BlockingIOError:return
            if not data:return
            offset=0
            while offset<len(data):
                wd,mask,_,size=struct.unpack_from('iIII',data,offset)
                name=os.fsdecode(data[offset+16:offset+16+size].split(b'\0',1)[0]);offset+=16+size
                path,names=self.watches.get(wd,('watch queue',None))
                if mask & (0x400|0x800|0x2000|0x4000|0x8000) or names is None or name in names:
                    self.changed='frozen campaign input changed or watch overflowed: '+str(Path(path)/name)
                    raise ValueError(self.changed)

    def close(self):
        if self.fd>=0:os.close(self.fd);self.fd=-1


def protected_paths(root,source,plan,plan_path):
    paths={str(Path(root)/name) for name in source['files']}
    paths.update(plan.get('input_files',{}));paths.add(str(plan_path))
    if plan.get('resource_proposal'):paths.add(plan['resource_proposal']['path'])
    for job in plan['jobs']:
        for ref in job.get('intra',{}).get('controls',[]):
            paths.add(ref['path'])
        for ref in job.get('intra',{}).get('qualifications',[]):
            path=Path(ref['path']);paths.add(str(path))
            for name in json.loads(path.read_text())['evidence']:
                if Path(name).is_absolute() or '..' in Path(name).parts:
                    raise ValueError('inner evidence escaped its sealed directory')
                paths.add(str(path.parent/name))
    if plan.get('qualification'):
        path=Path(plan['qualification']);paths.add(str(path))
        proof=json.loads(path.read_text())
        def visit(value):
            if isinstance(value,dict):
                if value.get('policy')=='txplane.complete-block-windows.v1' and 'path' in value:
                    paths.add(value['path'])
                if 'sha256' in value and 'launch' in value:
                    paths.update(value[k] for k in ('path','launch','exit','stdout','stderr') if k in value)
                for item in value.values():visit(item)
            elif isinstance(value,list):
                for item in value:visit(item)
        visit(proof)
    return paths


@contextmanager
def watch(root,source,plan,plan_path):
    guard=InputWatch(protected_paths(root,source,plan,plan_path))
    try:yield guard
    finally:guard.close()
