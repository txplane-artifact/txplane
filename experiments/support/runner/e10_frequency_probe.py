"""Five-second pinned scalar workers for the independent E10 cycles/task-clock check."""
import json
import os
import sys
import time


def main():
    cpus = list(map(int,sys.argv[1].split(',')))
    read_fd, write_fd = os.pipe()
    children = []
    for cpu in cpus:
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            os.sched_setaffinity(0,[cpu])
            started = time.monotonic()
            value = cpu + 1
            while time.monotonic() - started < 5:
                for i in range(2048):
                    value = (value * 1664525 + i + 1013904223) & 0xffffffff
            row = dict(cpu=cpu,affinity=sorted(os.sched_getaffinity(0)),seconds=time.monotonic()-started,
                       checksum=value,uid=os.getuid())
            os.write(write_fd,(json.dumps(row)+'\n').encode())
            os._exit(0)
        children.append(pid)
    os.close(write_fd)
    with os.fdopen(read_fd) as stream:
        rows = [json.loads(s) for s in stream]
    if any(os.waitpid(pid,0)[1] for pid in children):
        raise RuntimeError('a pinned frequency-probe worker failed')
    print(json.dumps(sorted(rows,key=lambda r:r['cpu'])))


if __name__ == '__main__':
    main()
