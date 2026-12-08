"""Rebuild the paired G2 locality figure and size/call sweeps from verified sequences."""
import csv
import gzip
import json
from statistics import median
from pathlib import Path

import e07_g2_locality as loc
from e05_experiment import require
from e07_g2_causal import digest, sha, write
from e07_g2_execution_slot import SCHEME, paired_request_bytes
from e07_g2_object_scale import verify
import e07_g2_scale_plot as scale_plot
from e07_g2_scale_plot import COLORS, LABELS, read, rows



def save_csv(path, records):
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def plot_native_comparisons(out, comparisons, *, common_core=False):
    """Show every measured point and all three signed pairings, including reversals."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.colors import Normalize
    import numpy as np

    points = sorted({tuple(r['point']) for r in comparisons},
                    key=lambda p:(p[0]!='write-locality', p[1]!='rw', *p[2:]))
    lookup = {(tuple(r['point']),r['baseline'],r['target']):r for r in comparisons}
    labels = []
    values = np.full((len(points),3), np.nan)
    for i,point in enumerate(points):
        study,semantic,size,calls,width,distinct = point
        workload = 'Fixed work' if study=='write-locality' else 'Full read'
        suffix = f', {distinct} regions' if distinct else ''
        labels.append(f'{workload} {semantic.upper()}   {size//1024} KiB × {calls}   write {width//1024} KiB{suffix}')
        for j,(base,target) in enumerate(scale_plot.RW_PAIRS):
            if semantic=='ro':
                if j: continue
                target='share'
            values[i,j] = lookup[point,base,target]['saved_pct']
    fig,ax = plt.subplots(figsize=(9.2, max(2.8,1.8+.29*len(points))),layout='constrained')
    extent = max(1.,float(np.nanmax(np.abs(values))))
    norm = Normalize(vmin=-extent,vmax=extent)
    cmap = plt.get_cmap('RdBu').copy()
    cmap.set_bad('#f0f0f0')
    ax.imshow(values,cmap=cmap,norm=norm,aspect='auto')
    ax.set_xticks(range(3),['Zero-copy vs Copy','Handoff vs CoW','CoW vs Copy'])
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(points)),labels,fontsize=8)
    for i,row in enumerate(values):
        for j,v in enumerate(row):
            valid = np.isfinite(v)
            ax.text(j,i,f'{v:+.2f}%' if valid else '—',ha='center',va='center',
                    color='white' if valid and abs(v)>.65*extent else '#172b43',fontsize=8)
    scope = 'Matched interpreter' if common_core else 'Native builds'
    ax.set_title(f'{scope} · paired warm transaction time saved (%)',pad=28)
    ax.set_xlabel('Positive = first named path faster. Read-only zero-copy uses sharing.')
    fig.savefig(out/'pairwise-ordering.png',dpi=180)
    fig.savefig(out/'pairwise-ordering.pdf',metadata={'CreationDate':None,'ModDate':None})
    plt.close(fig)


def plot_crossing_costs(out, measurements):
    """Plot the same fixed-work sweeps using disjoint, count-verified page-work timers."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    samples = {}
    for row in measurements:
        if row['study'] == 'write-locality' and row['semantic'] == 'rw':
            key = loc.key(row), row['mode']
            # Copy materializes ledger pages at the boundary; CoW and Handoff can
            # defer that work into the guest's first write. Charge both once.
            cost = sum(row[k] for k in ('crossing_ms', 'deferred_cow_ms', 'source_first_write_ms'))
            samples.setdefault(key, []).append(cost)
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.3), layout='constrained')
    sweeps = loc.series()
    for ax, dimension in zip(axes, ('size', 'calls')):
        points = sweeps[dimension]
        for mode in ('copy', 'cow', 'handoff'):
            blocks = [samples[point, mode] for point in points]
            ax.plot(range(len(points)), [median(values) for values in blocks],
                    marker='o', color=COLORS[mode], label=LABELS[mode])
            for x, values in enumerate(blocks):
                ax.scatter([x]*len(values), values, s=10, color=COLORS[mode], alpha=.32)
        ax.set_xticks(range(len(points)), [p[0]//1024 if dimension=='size' else p[1] for p in points])
        ax.set_xlabel('Object size (KiB)' if dimension=='size' else 'Calls per transaction')
        ax.set_title('8 calls, 8 KiB read and written per call' if dimension=='size'
                     else '1 MiB object, 128 KiB read and written per transaction', fontsize=10)
        ax.set_ylabel('Page work per warm transaction (ms)')
        ax.set_ylim(bottom=0)
        ax.grid(axis='y', alpha=.2)
    axes[0].legend(frameon=False)
    fig.suptitle('Cross-domain handoff and deferred page materialization')
    fig.savefig(out/'crossing-costs.png', dpi=180)
    fig.savefig(out/'crossing-costs.pdf', metadata={'CreationDate':None, 'ModDate':None})
    plt.close(fig)



def verify_count_request(job, scheme, request, submitted):
    if scheme == SCHEME:
        require(submitted == paired_request_bytes(request), 'noncanonical paired count request')
    elif scheme is None:
        require(request['sequence_id'] == job['id'], 'wrong historical count request')
    else:
        raise ValueError('unsupported G2 count launch scheme')
    fields = ('seed','scenario','pattern','warmup_transactions','measured_transactions')
    require(all(request[k] == job[k] for k in fields), 'wrong count receipt')


def read_count_evidence(directory, spec):
    counts, imports, hashes = {}, {}, {}
    require(spec.get('transport_planning') == loc.ON_DEMAND, 'unexpected page planning policy')
    scheme = spec.get('launch_scheme')
    for job in spec['jobs']:
        if job['scenario'] != 'normal':
            continue
        path = directory/'raw'/job['id']
        files = read(path/'record.json')['files']
        names = ('request.json','result.json.gz','verification.json')
        require(all(sha(path/name) == files[name] for name in names), 'count receipt changed')
        req_bytes = (path/'request.json').read_bytes()
        request = json.loads(req_bytes)
        verify_count_request(job, scheme, request, req_bytes)
        with gzip.open(path/'result.json.gz', 'rt') as stream:
            raw = json.load(stream)
        binary = spec['binaries'][job['variant']]
        require(loc.key(raw) == loc.key(job)
                and raw['compiled']['probe_mode'] == 'count' and raw['compiled']['transport_mode'] == binary['compiled_transport']
                and raw['driver_sha256'] == binary['sha256']
                and all(request[k] == v for k,v in spec['fixture'].items()), 'wrong count receipt')
        proof = verify(raw,request,request_bytes=req_bytes,workload=loc.WORKLOAD)
        require(digest(proof['normalized']) == read(path/'verification.json')['normalized_sha256'], 'unverified count receipt')
        cell = loc.key(job)
        for t in raw['transactions'][2:]:
            c = t['probe']['counts']
            # Same input version/cache state in the three arms. A retained
            # version may legitimately cost zero bytes to prepare again.
            history = (t['before']['version'], c['source_cache_copy_bytes'], c['logical_clone_bytes'], c['source_fork_pages'])
            slot = (cell,t['role'],t['transaction_index'])
            require(imports.setdefault(slot,history) == history, 'ledger import differs across transports')
            require(c['logical_clone_bytes'] == job['size'] and c['source_fork_pages'] == job['size']//loc.PAGE,
                    'incomplete logical input body')
            if t['role'] == 'cold':
                require(c['source_cache_copy_bytes'] == job['size'], 'fresh CREATE input did not prepare the full source')
            loc.verify_page_work(t['probe'],job['variant'],job['size'])
            if t['role'] == 'measure':
                counts[cell,job['variant']] = dict(c, **loc.page_planning(t['probe']))
        hashes[job['id']] = {name:files[name] for name in names}
    return counts, hashes


def draw_locality_figures(out, profile, repeats, block_rows, pairs, latencies, counts):
    """Draw the two native panels from their measured inputs."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    curves = loc.series()
    fig,(lat,effect,mech) = plt.subplots(1,3,figsize=(12.8,3.7),layout='constrained')
    xs = range(3)
    for mode in loc.MODES:
        lat.plot(xs,[latencies[cell,mode] for cell in curves['locality']],marker='o',
                 color=COLORS[mode],label=LABELS[mode])
    lat.set_ylabel('Warm service time (ms / tx)')
    lat.legend(frameon=False,fontsize=8)
    for ref in ('copy','cow'):
        contrast = [next(r for r in pairs if loc.key(r)==cell and r['baseline']==ref and r['target']=='handoff')
                    for cell in curves['locality']]
        ys = [r['saving_pct'] for r in contrast]
        effect.plot(xs,ys,color=COLORS[ref],marker='o',label=f'Handoff vs {LABELS[ref]}')
        if profile=='paper':
            bounds = [(r['ci_low_pct'],r['ci_high_pct']) for r in contrast]
            effect.vlines(list(xs),[a for a,_ in bounds],[b for _,b in bounds],color=COLORS[ref])
    effect.axhline(0,color='0.4',linewidth=.8)
    effect.set_ylabel('Paired service time saved (%)')
    effect.legend(frameon=False,fontsize=8)
    priv = [int(counts[cell,'cow']['source_first_write_pages']) for cell in curves['locality']]
    reuse = [int(counts[cell,'cow']['cow_unique_pages']) for cell in curves['locality']]
    mech.bar(xs,priv,color='#50799c',label='First write copies source page (both paths)')
    mech.bar(xs,reuse,bottom=priv,color='#dfb46e',label='CoW reuses an exclusive page')
    for i,(a,b) in enumerate(zip(priv,reuse)):
        mech.text(i,a/2,str(a),ha='center',va='center',color='white')
        if b: mech.text(i,a+b/2,str(b),ha='center',va='center')
    mech.set_ylim(0,42);mech.set_ylabel('Pages written, summed over eight calls');mech.legend(frameon=False,fontsize=8)
    for ax in (lat,effect,mech):
        ax.set_xticks(list(xs),['8 distinct','4 distinct','1 distinct']);ax.set_xlabel('16 KiB windows over eight calls')
    fig.suptitle(f'G2  |  A calls defining writer B eight times  |  1 MiB object, 128 KiB of guest writes per tx  |  {profile}, {repeats} paired blocks')
    scales,axes = plt.subplots(1,2,figsize=(10.1,4.5),layout='constrained')
    timings = scale_plot.block_times(block_rows,loc.CELL)
    contrasts = {(loc.key(r),r['baseline'],r['target']):r for r in pairs}
    for ax,axis,label in zip(axes,('size','calls'),('Object size (KiB)','Cross-domain calls')):
        cells = curves[axis]
        ticks = [size//1024 if axis=='size' else n for size,n,_,_ in cells]
        scale_plot.plot_paired(ax,cells,ticks,timings,contrasts,scale_plot.RW_PAIRS)
        ax.set_xlabel(label)
        ax.set_title('8 calls x 8 KiB, disjoint writes' if axis=='size' else '1 MiB object, 128 KiB updated once')
    scales.suptitle(f'Fixed business work  |  Positive = first named path faster  |  {profile}, {repeats} paired blocks')
    for plot,name in ((fig,'locality'),(scales,'size-and-calls')):
        for ext in ('png','pdf'): plot.savefig(out/f'{name}.{ext}',dpi=180)
        plt.close(plot)


def render(batch, out):

    bundle = read(batch/'bundle.json')
    require(bundle['schema'] == 'txplane.g2.write-locality.v2', 'wrong figure protocol')
    require(set(bundle['plans']) == {'rw-off','rw-count'}, 'both count and off required')
    profile = bundle['profile']
    require(profile in ('quick','paper'), 'unknown profile')
    repeats = 6 if profile == 'quick' else 12
    sigs = set()
    planning = set()
    for name, kind in (('rw-count','check'), ('rw-off', profile)):
        spec = read(batch/name/'spec.json')
        loc.validate_schedule(spec)
        planning.add(spec['transport_planning'])
        summary = read(batch/name/'summary.json')
        require(spec['profile'] == kind and sha(batch/name/'spec.json') == bundle['plans'][name]['sha256'],
                'unregistered schedule')
        sigs.add(tuple(spec['fixture'][k]['sha256'] for k in ('bpa','kernel')) + (spec['cpu'],))
        require(summary['status'] == 'PASS' and summary['sequences'] == len(spec['jobs'])
                and 3*summary['semantic_comparisons'] == 2*len(spec['jobs']), 'missing three-way semantic proof')
        proof = summary['partition_equivalence']
        require(len(proof) == (1 if kind == 'check' else repeats) and
                all({tuple(x) for x in p['cells']} == {(n,m) for _,n,_,_ in loc.series()['calls']
                    for m in loc.MODES} for p in proof), 'call sweep must produce the same full state and return')
    require(len(sigs) == 1, 'guest, kernel or CPU differ between timing and counts')
    require(len(planning) == 1, 'timing and counts use different page planning')
    planning = planning.pop()

    points = [loc.key(c) for c in loc.cells()]
    block_rows = rows(batch/'rw-off/blocks.csv')
    blocks = {(loc.key(r),r['variant'],int(r['block'])):r for r in block_rows}
    required = {(cell,m,b) for cell in points for m in loc.MODES for b in range(repeats)}
    require(len(block_rows) == len(required) and set(blocks) == required, 'incomplete timing matrix')
    counts, count_hashes = read_count_evidence(batch/'rw-count',read(batch/'rw-count/spec.json'))
    require(set(counts) == {(c,m) for c in points for m in loc.MODES}, 'incomplete mechanism matrix')
    table = []
    latencies = {}
    for cell in points:
        size,calls,width,windows = cell
        pages = windows*width//loc.PAGE
        visits = calls*width//loc.PAGE
        for mode in loc.MODES:
            r = counts[cell,mode]
            expected = dict(crossings=2*calls,callee_read_bytes=calls*width,callee_write_bytes=calls*width,
                            dirty_pages=pages,ipc_copy_bytes=2*calls*size if mode=='copy' else 0,
                            source_first_write_bytes=0 if mode=='copy' else pages*loc.PAGE,
                            source_transport_copy_bytes=size if mode=='copy' else 0,
                            cow_split_pages=pages if mode=='cow' else 0,
                            cow_unique_pages=visits-pages if mode=='cow' else 0)
            require(all(int(r[k]) == value for k,value in expected.items()), 'wrong page/byte evidence')
            ms = median(float(blocks[cell,mode,b]['service_ms']) for b in range(repeats))
            latencies[cell,mode] = ms
            extra = r['cow_split_pages'] - r['source_first_write_pages'] if mode == 'cow' else 0
            require(extra >= 0, 'source and intermediate CoW copy counts disagree')
            accounting = {k:r[k] for k in ('source_cache_copy_bytes','source_fork_pages','logical_clone_bytes',
                          'initial_clone_bytes','source_first_write_pages','cow_armed_pages','cow_metadata_allocations','cow_ownership_checks',
                          'transport_pages','prepare_calls','prepared_list_rebuilds','physical_preflight_pages')}
            accounting['transport_operation_pages'] = r.get('transport_operation_pages')
            table.append(dict(zip(loc.CELL,cell),variant=mode,service_ms=ms,**{k:r[k] for k in expected},
                              **accounting,intermediate_cow_split_pages=extra))
    pairs = read(batch/'rw-off/paired.json')
    require(len(pairs)==3*len(points) and sum(r['claim_role']=='primary' for r in pairs)==6, 'missing paired contrast')
    for r in pairs:
        cell = loc.key(r)
        def saving(block):
            ref = blocks[cell,r['baseline'],block]
            tgt = blocks[cell,r['target'],block]
            return 100*(1-float(tgt['service_ms'])/float(ref['service_ms']))
        all_blocks = list(range(repeats))
        quiet = [b for b in all_blocks if blocks[cell,r['baseline'],b]['paired_group_contended']=='False']
        require(abs(median(saving(b) for b in all_blocks)-r['saving_pct'])<1e-8, 'paired savings differ')
        r.update(faster_blocks=sum(saving(b)>0 for b in all_blocks), quiet_blocks=len(quiet),
                 quiet_saving_pct=median(saving(b) for b in quiet) if quiet else None)

    out.mkdir(parents=True,exist_ok=False)
    save_csv(out/'measurements.csv',table)
    save_csv(out/'paired.csv',pairs)
    draw_locality_figures(out,profile,repeats,block_rows,pairs,latencies,counts)
    curves = loc.series()
    priv = [int(counts[cell,'cow']['source_first_write_pages']) for cell in curves['locality']]
    reuse = [int(counts[cell,'cow']['cow_unique_pages']) for cell in curves['locality']]
    identity=scale_plot.sample_identity(batch,{name:read(batch/name/'spec.json') for name in ('rw-off','rw-count')})
    lines=['# G2 Controlled Write Set Overlap Experiment','',scale_plot.sample_description(identity),'',
           'The RW latency in this report comes from the same interpreter core that supports CoW. The end-to-end results compiled independently by each transport are shown in native control.','',
           '“Window” refers to the continuous segment of bytes that B actually modifies in one call. A always provides a complete object. When eight calls use 8, 4, and 1 different segments, each segment is written 1, 2, and 8 times respectively. The size of the object and the number of calls result in non-overlapping sets of writes. Repeated use of 4 or 1 segment is only used to illustrate the impact of page reuse on latency.','',
           f'This batch is {profile}, Every point {repeats} One paired block. A calls the object type defined by B, B writes data, and A reads and updates the results after recovery. The average service latency for each block is taken, and the median value of each block is used in the table. The full text, responses, Gas consumption, failure rolls back, and individual probe counts are all checked individually.','',
           '| Each transaction has a different number of windows | First materialization of the ledger source page (both CoW and Handoff are supported) / Reuse exclusively through CoW (page-based)) | Copy (ms) | CoW (ms) | Handoff (ms) |',
           '| ---: | ---: | ---: | ---: | ---: |']
    for cell,a,b in zip(curves['locality'],priv,reuse):
        lines.append(f'| {cell[-1]} | {a} / {b} | ' + ' | '.join(f'{latencies[cell,m]:.3f}' for m in loc.MODES)+' |')
    lines += ['', '## Cross-domain transportation for fixed traffic volumes', '',
              'The first group consists of 8 fixed calls, each time reading or writing 8 KiB of different data. The only change is the size of the object being transferred. The second group uses a fixed 1 MiB object, with each call reading or writing non-overlapping 128 KiB of data. The only change is the number of calls. Each CALL and RETURN operation transfers the entire object.', '',
              '| scanning factors | Object KiB | call | Copy MiB | CoW Handover Processing Page | Handoff Transfer Page | CoW / Handoff initial write-off in KiB (each)) |',
              '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for axis, label in [('size','Object size'), ('calls','Number of calls')]:
        for cell in curves[axis]:
            size, calls, width, windows = cell
            copy, cow, handoff = (counts[cell,m] for m in ('copy','cow','handoff'))
            require(windows == calls and cow['cow_unique_pages'] == 0, 'primary sweep reused a written region')
            require(cow['source_first_write_bytes'] == handoff['source_first_write_bytes'] == width*calls,
                    'source materialization differs on disjoint writes')
            lines.append(f"| {label} | {size//1024} | {calls} | {copy['ipc_copy_bytes']/1048576:g} | "
                         f"{cow['transport_operation_pages']} | {handoff['transport_operation_pages']} | "
                         f"{handoff['source_first_write_bytes']//1024} |")
    lines += ['', 'Page operations count CALL and RETURN visits to the same page separately. CoW and Handoff both copy zero bytes across the boundary. Initial ledger-page materialization is reported separately. Interpret warm latency alongside these counts and within-block paired values.']
    lines += ['', 'The following table lists the actual input preparation bytes for metering transactions, as well as the number of additional copies required due to the persistence of existing private pages within the transaction due to old references. The first materialization and IPC transport are each measured separately.',
              '', '| Different number of windows | The three parties should prepare the source pages of the account books separately (in bytes)) | Number of pages for the complete object | CoW / Handoff Initial Objectification (Bytes)) | Additional division of old private pages within the transaction (CoW)) |',
              '| ---: | ---: | ---: | ---: | ---: |']
    for cell in curves['locality']:
        c=counts[cell,'cow']
        lines.append(f"| {cell[-1]} | {c['source_cache_copy_bytes']} | {c['source_fork_pages']} | {c['source_first_write_bytes']} | {c['cow_split_pages']-c['source_first_write_pages']} |")
    lines += ['', 'The objects in the three lines are all 1 MiB in size. Each of the eight CALL instructions reads and writes exactly 16 KiB of data. All results are explained by overlapping write sets. To generalize the multi-write domain topology, further authorization, business, and metering adjustments are required.',
              '', '![The latency and page count of different write sets](locality.png)', '', '![Object scale and call count](size-and-calls.png)',
              '', '[Point-to-point service latency and metering](measurements.csv) · [Overall pairing error and interference sensitivity](paired.csv)']
    lines += ['', 'The application for the transport page of Handoff, as well as the reconstruction and physical pre-check, have all reached zero. Copy and CoW have obtained the object page list during the actual cross-domain process.']
    if profile=='quick': lines += ['', 'Quick is used to verify the mechanism and local trends. The formal effect size is based on the sampling from the dedicated machine paper.']
    else: lines += ['', 'Six pre-registration comparison reports regarding Handoff to Copy, Handoff to CoW, and paired block admission are conducted within the same interval (Bonferroni, family confidence level 95%). The rest are described point by point.']
    (out/'README.md').write_text('\n'.join(lines)+'\n')
    write(out/'manifest.json',dict(workload=loc.WORKLOAD, profile=profile, transport_planning=planning, sampled_artifacts=identity, batch=str(batch.resolve()),
          topology='two domains, A calls defining writer B and reads after each return',
          plot_sha256=sha(Path(__file__)), paired_plot_sha256=sha(Path(scale_plot.__file__)), count_receipts=count_hashes, fixture_hashes_and_cpu=list(sigs.pop()),
          inputs={n:{f:sha(batch/n/f) for f in ('spec.json','summary.json','transactions.csv','blocks.csv','paired.json')}
                  for n in ('rw-off','rw-count')},
          artifacts={p.name:sha(p) for p in out.iterdir() if p.is_file()}))
