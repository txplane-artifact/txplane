"""Do not free a campaign lane while an exited job still has group workers."""
from pathlib import Path


def remaining_group(process):
    remaining=[]
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            state,_,group,*_=path.read_text().rsplit(') ',1)[1].split()
            if int(group)==process.pid and state!='Z':remaining.append(int(path.parent.name))
        except (OSError,ValueError,IndexError):
            continue
    return sorted(remaining)


def finish(process):
    """Called after poll/wait has reaped the leader. Return failure evidence."""
    from process_budget import terminate_group
    remaining=remaining_group(process)
    if remaining:
        terminate_group(process)
        if remaining_group(process):raise ValueError('campaign process group did not release its lane')
    return remaining
