"""Bounded backfill during storage draining; forecasts never alter admission.

Historical maxima are scheduling hints, not performance observations for the
new campaign. Unknown jobs wait. CPU lanes, queue order and hard guards stay
unchanged. A lane can backfill only once in each latched drain cycle.
"""
import argparse
from contextlib import contextmanager
import json
import math
import os
import stat
import time
from pathlib import Path

from t6_scan import encoded, read, require, sha, write_new

SCHEMA = 'txplane.storage-estimates.v1'


def observed_bytes(folder):
    """Metadata only; count each inode once across hard links/atomic renames."""
    seen=set();size=0
    for path in Path(folder).rglob('*'):
        try:info=path.lstat()
        except FileNotFoundError:continue
        identity=(info.st_dev,info.st_ino)
        if stat.S_ISREG(info.st_mode) and identity not in seen:
            seen.add(identity);size+=info.st_size
    return size


class WrittenBytesCache:
    def __init__(self):self.entries={}

    def get(self,key,folder,*,fresh=False):
        now=time.monotonic();cached=self.entries.get(key)
        if fresh or cached is None or now-cached[0]>=60:
            cached=(now,observed_bytes(folder));self.entries[key]=cached
        return cached[1]


class StartBudgetGate:
    """Cache only refusals; an actual launch always gets a fresh space check."""
    def __init__(self):self.refused={}

    def check(self,index,cpu,active,evaluate):
        identities=tuple(sorted((lane,row['entry'],row['attempt']) for lane,row in active.items()))
        key=(index,cpu,identities);now=time.monotonic()
        cached=self.refused.get(key)
        if cached and now-cached[0]<60:return cached[1]
        decision=evaluate()
        if decision['allowed']:self.refused.pop(key,None)
        else:self.refused[key]=(now,decision)
        return decision


def estimate_key(entry):
    return sha(encoded({'plan_sha256':entry['plan_sha256'], 'comparison':entry['comparison']}))


def estimate_runs(roots):
    estimates, sources = {}, []
    for root in map(Path, roots):
        campaign = read(root/'campaign.json')
        sources.append({'root':str(root.resolve()), 'campaign_sha256':sha(encoded(campaign))})
        for path in sorted((root/'attempts').glob('*.json')):
            row = read(path)
            if row.get('capture') != 'COMPLETE': continue
            entry = campaign['entries'][row['entry']]
            run = root/row['run']
            require(run.resolve().is_relative_to(root.resolve()) and not run.is_symlink(), 'estimate run outside source')
            seconds = (row['finished_unix_ns']-row['started_unix_ns'])/1e9
            size = sum(p.stat().st_size for p in run.rglob('*') if p.is_file())
            key = estimate_key(entry)
            prior = estimates.get(key, {'seconds':0, 'bytes':0})
            estimates[key] = {'seconds':max(prior['seconds'], seconds), 'bytes':max(prior['bytes'], size)}
    MaintenanceSchedule([], estimates)  # Validate before publishing the catalogue.
    return {'schema':SCHEMA, 'estimates':estimates, 'sources':sources, 'science_pass':False}


class MaintenanceSchedule:
    def __init__(self, entries, estimates, *, duration_factor=1.5, bytes_factor=2):
        for value in estimates.values():
            require(set(value) == {'seconds','bytes'} and type(value['seconds']) in (int,float)
                    and math.isfinite(value['seconds']) and value['seconds'] > 0
                    and type(value['bytes']) is int and value['bytes'] >= 0, 'invalid storage estimate')
        require(type(duration_factor) in (int,float) and math.isfinite(duration_factor) and duration_factor >= 1
                and type(bytes_factor) in (int,float) and math.isfinite(bytes_factor) and bytes_factor >= 1,
                'invalid estimate safety factor')
        self.entries, self.estimates = entries, estimates
        self.duration_factor, self.bytes_factor = duration_factor, bytes_factor
        self.reset()

    def reset(self):
        self.draining = False; self.drain_target = None; self.used_lanes = set()

    def estimate(self, index):
        value = self.estimates.get(estimate_key(self.entries[index]))
        return None if value is None else {'seconds':value['seconds']*self.duration_factor,
                                          'bytes':math.ceil(value['bytes']*self.bytes_factor)}

    def observe(self, index, *, seconds, size):
        require(type(seconds) in (int,float) and math.isfinite(seconds) and seconds>0
                and type(size) is int and size>=0, 'invalid completed storage observation')
        key=estimate_key(self.entries[index])
        prior=self.estimates.get(key,{'seconds':0,'bytes':0})
        self.estimates[key]={'seconds':max(prior['seconds'],seconds),'bytes':max(prior['bytes'],size)}

    def byte_estimate(self, index):
        exact=self.estimate(index)
        if exact is not None:return exact['bytes']
        entry=self.entries[index]
        group=lambda value: encoded({k:value.get(k) for k in ('plan_sha256','cells','sampling')})
        peers=[self.estimates[estimate_key(peer)]['bytes'] for peer in self.entries
               if group(peer)==group(entry) and estimate_key(peer) in self.estimates]
        # Same frozen workload only; extra factor covers paired lifecycle modes.
        # Peer sizes never invent a duration for bounded drain backfill.
        return math.ceil(max(peers)*self.bytes_factor*2) if peers else None

    def budget(self, policy, active, candidates, *, free, separate_image_disk):
        lanes=len(policy['cpus'])
        headroom=lanes*policy['reserve_per_worker_bytes']
        baseline=policy['minimum_start_free_bytes']+headroom+64*2**30
        threshold=baseline; reason='same_disk_image_reserve'
        indices=[row['entry'] for row in active.values()]+list(candidates)
        sizes=[self.byte_estimate(index) for index in indices]
        if separate_image_disk:
            reason='unknown_estimate'
            if sizes and all(size is not None for size in sizes):
                # Count complete active-attempt budgets, not an optimistic
                # elapsed-time fraction. Keep all frozen start/run reserves.
                threshold=min(baseline,max(policy['minimum_start_free_bytes']+headroom,
                    policy['minimum_run_free_bytes']+headroom+sum(sizes)))
                reason='known_workload_budget'
        return {'needed':self.draining or free<threshold, 'reason':reason,
                'threshold_bytes':threshold, 'legacy_threshold_bytes':baseline,
                'budget_entries':indices, 'estimated_bytes':sizes,
                'latched':self.draining, 'separate_image_disk':separate_image_disk}

    def remaining_budget(self, policy, active, candidates, *, written, free, separate_image_disk):
        """Account for bytes already on disk; queued jobs are gated individually.

        written is a metadata snapshot, never elapsed-time progress. Launch
        decisions must refresh it because crossing the forecast changes reserve.
        If a forecast is exceeded, reserve another whole observed output instead
        of treating the remainder as zero. Unknown active jobs keep the old floor.
        """
        headroom=len(policy['cpus'])*policy['reserve_per_worker_bytes']
        legacy=policy['minimum_start_free_bytes']+headroom+64*2**30
        remaining=[]
        for cpu,row in active.items():
            size=written.get(cpu,0)
            require(type(size) is int and size>=0,'invalid written-byte observation')
            estimate=self.byte_estimate(row['entry'])
            remaining.append(None if estimate is None else
                             (max(estimate,size) if size>=estimate and size else estimate-size))
        known=all(value is not None for value in remaining)
        threshold=max(policy['minimum_start_free_bytes']+headroom,
                      policy['minimum_run_free_bytes']+headroom+sum(v or 0 for v in remaining))
        reason='remaining_active_budget'
        if not separate_image_disk or not known:
            threshold=max(threshold,legacy)
            reason='unknown_active_estimate' if not known else 'same_disk_image_reserve'
        needed=self.draining or free<threshold
        if not active and candidates and not needed:
            # No running job can free a lane: compact rather than spin forever
            # when every queue head is independently blocked for space.
            needed=not any(self.start_budget(i,policy,active,written=written,free=free,
                          separate_image_disk=separate_image_disk)['allowed'] for i in candidates)
            if needed:reason='all_queue_heads_space_blocked'
        return {'needed':needed,'reason':reason,'threshold_bytes':threshold,
                'legacy_threshold_bytes':legacy,'budget_entries':[r['entry'] for r in active.values()],
                'remaining_bytes':remaining,'queued_entries':list(candidates),
                'latched':self.draining,'separate_image_disk':separate_image_disk}

    def start_budget(self, index, policy, active, *, written, free, separate_image_disk):
        current=self.remaining_budget(policy,active,[],written=written,free=free,
                                      separate_image_disk=separate_image_disk)
        estimate=self.byte_estimate(index)
        remaining=current['remaining_bytes']
        headroom=len(policy['cpus'])*policy['reserve_per_worker_bytes']
        required=max(current['threshold_bytes'],policy['minimum_run_free_bytes']+headroom
                     +sum(v or 0 for v in remaining)+(estimate or 0))
        if estimate is None:required=max(required,current['legacy_threshold_bytes'])
        return {'allowed':free>=required,'reason':'start_budget' if estimate is not None else 'unknown_start_estimate',
                'entry':index,'required_free_bytes':required,'estimated_bytes':estimate}

    def pressure(self, active, *, now):
        if self.draining: return
        self.draining = True
        estimates = [(row, self.estimate(row['entry'])) for row in active.values()]
        if estimates and all(e is not None for _,e in estimates):
            self.drain_target = max(row['started_unix_ns']/1e9+e['seconds'] for row,e in estimates)

    def started(self, cpu):
        self.used_lanes.add(cpu)

    def allow(self, index, cpu, active, *, now, free, deadline, policy):
        def decision(reason, allowed=False, **extra):
            return {'allowed':allowed, 'reason':reason, 'entry':index, 'cpu':cpu,
                    'drain_target':self.drain_target, **extra}
        if not self.draining: return decision('no_storage_pressure', True)
        if cpu in self.used_lanes: return decision('lane_backfill_used')
        estimate = self.estimate(index)
        others = [self.estimate(row['entry']) for row in active.values()]
        if self.drain_target is None or estimate is None or any(e is None for e in others):
            return decision('unknown_estimate')
        finish = now + estimate['seconds']
        if finish >= deadline: return decision('deadline')
        if finish > self.drain_target: return decision('would_extend_drain')
        reserve = max(policy['minimum_start_free_bytes'] + (len(active)+1)*policy['reserve_per_worker_bytes'],
                      policy['minimum_run_free_bytes'] + sum(e['bytes'] for e in others) + estimate['bytes'])
        if free < reserve: return decision('space_reserve', required_free_bytes=reserve)
        return decision('bounded_backfill', True, expected_finish=finish, required_free_bytes=reserve)


@contextmanager
def maintenance_affinity(cpus):
    """Caller must hold the collection lock and have no live measurement workers."""
    wanted = set(cpus)
    require(wanted and all(type(cpu) is int and cpu >= 0 for cpu in wanted), 'invalid maintenance CPU set')
    previous = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, wanted)
        require(os.sched_getaffinity(0) == wanted, 'maintenance CPU set unavailable')
        yield
    finally:
        os.sched_setaffinity(0, previous)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    write_new(args.output, estimate_runs(args.run))
    print(json.dumps({'output':str(args.output), 'science_pass':False}))
